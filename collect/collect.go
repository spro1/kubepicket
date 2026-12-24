// Package collect reads a cluster into a snapshot. It only ever sends GET.
package collect

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/metadata"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	"k8s.io/client-go/tools/pager"
	"sigs.k8s.io/yaml"

	"github.com/spro1/kubepicket/snapshot"
)

// Guard is the transport-level read-only guarantee: anything but GET is refused,
// and Secrets may only be requested as metadata so their values never leave the API server.
// The one exception is the pod mode's question "what may I do", which the API only answers to a POST.
type Guard struct {
	RT           http.RoundTripper
	SelfReview   bool // pod mode
	AccessReview bool // --verify
}

const (
	selfReview   = "/apis/authorization.k8s.io/v1/selfsubjectrulesreviews"
	accessReview = "/apis/authorization.k8s.io/v1/subjectaccessreviews"
)

func (g Guard) RoundTrip(r *http.Request) (*http.Response, error) {
	// Reviews are questions: the API server answers them and stores nothing.
	if r.Method == http.MethodPost && ((g.SelfReview && r.URL.Path == selfReview) || (g.AccessReview && r.URL.Path == accessReview)) {
		return g.RT.RoundTrip(r)
	}
	if r.Method != http.MethodGet {
		return nil, fmt.Errorf("kubepicket is read-only: refused %s %s", r.Method, r.URL.Path)
	}
	if strings.Contains(r.URL.Path, "/secrets") && !strings.Contains(r.Header.Get("Accept"), "PartialObjectMetadata") {
		return nil, fmt.Errorf("kubepicket never reads Secret values: refused GET %s", r.URL.Path)
	}
	return g.RT.RoundTrip(r)
}

type step struct {
	coll     string
	optional bool // a CRD that may not be installed
	list     pager.ListPageFunc
	each     func(runtime.Object)
}

type collector struct {
	ctx               context.Context
	s                 *snapshot.Snapshot
	wl                map[string]*snapshot.Workload
	cp                map[string]bool   // control plane node names
	policies          map[string]int    // namespace -> network policies
	cluster           bool              // a cluster-wide network policy exists
	noToken           map[string]bool   // service accounts ("ns/name") with automountServiceAccountToken: false
	external          []external        // selectors of Services published outside the cluster
	ingress           map[string]string // "ns/service" -> the Ingress or route that sends outside traffic to it
	engines           []podPolicy       // enforcing Kyverno and Gatekeeper policies about node access
	vaps, vapBindings []map[string]any  // ValidatingAdmissionPolicy objects, resolved together once both are read
}

type external struct {
	ref, ns  string
	selector map[string]string
}

// Policy kinds that restrict pod traffic: namespaced ones count per namespace,
// cluster-wide ones make "no policy in this namespace" inconclusive.
// shortcut: versions are pinned; a cluster serving only a newer version reads as "not installed".
var (
	nsPolicies = []schema.GroupVersionResource{
		{Group: "networking.k8s.io", Version: "v1", Resource: "networkpolicies"},
		{Group: "cilium.io", Version: "v2", Resource: "ciliumnetworkpolicies"},
		{Group: "crd.projectcalico.org", Version: "v1", Resource: "networkpolicies"},
	}
	clusterPolicies = []schema.GroupVersionResource{
		{Group: "cilium.io", Version: "v2", Resource: "ciliumclusterwidenetworkpolicies"},
		{Group: "crd.projectcalico.org", Version: "v1", Resource: "globalnetworkpolicies"},
		{Group: "policy.networking.k8s.io", Version: "v1alpha1", Resource: "adminnetworkpolicies"},
	}
)

// requestTimeout bounds each API request. Lists are read in pages, so one request is never the
// whole cluster; without it an API server that stops answering hangs the scan for good.
const requestTimeout = time.Minute

// restConfig loads the kubeconfig (or, without one, the pod's service account) behind the guard g,
// and returns the context it resolved to.
func restConfig(kubeconfig, kctx string, g Guard) (*rest.Config, string, error) {
	rules := clientcmd.NewDefaultClientConfigLoadingRules()
	if kubeconfig != "" {
		rules.ExplicitPath = kubeconfig
	}
	cc := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(rules, &clientcmd.ConfigOverrides{CurrentContext: kctx})
	cfg, err := cc.ClientConfig()
	if err != nil {
		return nil, "", err
	}
	if kctx == "" {
		if raw, err := cc.RawConfig(); err == nil {
			kctx = raw.CurrentContext
		}
	}
	cfg.QPS, cfg.Burst = 50, 100 // the client default of 5 a second makes a scan take minutes
	cfg.Timeout = requestTimeout
	cfg.Wrap(func(rt http.RoundTripper) http.RoundTripper { g.RT = rt; return g })
	return cfg, kctx, nil
}

// Kubeconfig collects with the read-only auditor's view (get/list on the API server).
// nodeConfigz also reads each kubelet's live configuration through nodes/proxy, a permission
// the minimal ClusterRole deliberately lacks.
func Kubeconfig(ctx context.Context, kubeconfig, kctx string, includeSecrets, nodeConfigz bool) (*snapshot.Snapshot, error) {
	cfg, kctx, err := restConfig(kubeconfig, kctx, Guard{})
	if err != nil {
		return nil, err
	}
	if kctx == "" { // no kubeconfig at all: the pod's own service account (deploy/cronjob.yaml)
		kctx = "in-cluster"
	}
	// Deprecation notices about the APIs read are the cluster's business and would only clutter the report.
	cfg.WarningHandler = rest.NoWarnings{}
	// Protobuf is several times smaller and faster to decode than JSON; the pod list dominates a large cluster.
	cfg.ContentType, cfg.AcceptContentTypes = "application/vnd.kubernetes.protobuf", "application/vnd.kubernetes.protobuf,application/json"
	cs, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}
	mc, err := metadata.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}
	ver, err := cs.Discovery().ServerVersion()
	if err != nil {
		return nil, fmt.Errorf("connect: %w", err)
	}
	c := &collector{ctx: ctx, wl: map[string]*snapshot.Workload{}, cp: map[string]bool{}, policies: map[string]int{}, noToken: map[string]bool{}, ingress: map[string]string{},
		s: &snapshot.Snapshot{SchemaVersion: snapshot.SchemaVersion, ClusterVersion: ver.GitVersion, Context: kctx, Mode: "kubeconfig",
			CollectedAt: time.Now().UTC(), Collected: map[string]string{"secrets": snapshot.Skipped}}}
	core, rbac := cs.CoreV1(), cs.RbacV1()
	meta := func(gvr schema.GroupVersionResource) pager.ListPageFunc {
		return func(ctx context.Context, o metav1.ListOptions) (runtime.Object, error) {
			return mc.Resource(gvr).List(ctx, o)
		}
	}

	roles := map[string][]rbacv1.PolicyRule{}
	steps := []step{
		{coll: "namespaces", list: func(ctx context.Context, o metav1.ListOptions) (runtime.Object, error) {
			return core.Namespaces().List(ctx, o)
		}, each: c.namespace},
		{coll: "nodes", list: func(ctx context.Context, o metav1.ListOptions) (runtime.Object, error) {
			return core.Nodes().List(ctx, o)
		}, each: c.node},
		{coll: "workloads", list: func(ctx context.Context, o metav1.ListOptions) (runtime.Object, error) {
			return core.ServiceAccounts("").List(ctx, o)
		}, each: c.serviceAccount},
		// Service accounts, Ingresses and Services come before pods: a pod's token and exposure depend on them.
		{coll: "ingresses", list: func(ctx context.Context, o metav1.ListOptions) (runtime.Object, error) {
			return cs.NetworkingV1().Ingresses("").List(ctx, o)
		}, each: c.ingressRoutes},
		{coll: "services", list: func(ctx context.Context, o metav1.ListOptions) (runtime.Object, error) {
			return core.Services("").List(ctx, o)
		}, each: c.service},
		{coll: "workloads", list: func(ctx context.Context, o metav1.ListOptions) (runtime.Object, error) {
			return core.Pods("").List(ctx, o)
		}, each: c.pod},
		{coll: "grants", list: func(ctx context.Context, o metav1.ListOptions) (runtime.Object, error) {
			return rbac.ClusterRoles().List(ctx, o)
		},
			each: func(o runtime.Object) { r := o.(*rbacv1.ClusterRole); roles["ClusterRole/"+r.Name] = r.Rules }},
		{coll: "grants", list: func(ctx context.Context, o metav1.ListOptions) (runtime.Object, error) {
			return rbac.Roles("").List(ctx, o)
		},
			each: func(o runtime.Object) { r := o.(*rbacv1.Role); roles["Role/"+r.Namespace+"/"+r.Name] = r.Rules }},
		{coll: "grants", list: func(ctx context.Context, o metav1.ListOptions) (runtime.Object, error) {
			return rbac.ClusterRoleBindings().List(ctx, o)
		}, each: func(o runtime.Object) {
			b := o.(*rbacv1.ClusterRoleBinding)
			c.grants("ClusterRoleBinding/"+b.Name, "", b.ObjectMeta, b.RoleRef, b.Subjects, roles)
		}},
		{coll: "grants", list: func(ctx context.Context, o metav1.ListOptions) (runtime.Object, error) {
			return rbac.RoleBindings("").List(ctx, o)
		},
			each: func(o runtime.Object) {
				b := o.(*rbacv1.RoleBinding)
				c.grants("RoleBinding/"+b.Namespace+"/"+b.Name, b.Namespace, b.ObjectMeta, b.RoleRef, b.Subjects, roles)
			}},
	}
	for i, gvr := range nsPolicies {
		steps = append(steps, step{coll: "network", optional: i > 0, list: meta(gvr),
			each: func(o runtime.Object) { c.policies[o.(*metav1.PartialObjectMetadata).Namespace]++ }})
	}
	for _, gvr := range clusterPolicies {
		steps = append(steps, step{coll: "network", optional: true, list: meta(gvr), each: func(runtime.Object) { c.cluster = true }})
	}
	// Routes and policy engines are CRDs, read through the dynamic client.
	dc, err := dynamic.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}
	// Routes go first: like Ingresses, they must be known before the Services they point at.
	var routes []step
	for _, gvr := range routeKinds {
		routes = append(routes, step{coll: "routes", optional: true,
			list: func(ctx context.Context, o metav1.ListOptions) (runtime.Object, error) {
				return dc.Resource(gvr).List(ctx, o)
			},
			each: func(o runtime.Object) {
				ref, services := routeBackends(o.(*unstructured.Unstructured).Object)
				for _, s := range services {
					c.ingress[s] = ref
				}
			}})
	}
	steps = slices.Concat(routes, steps)
	engines := []schema.GroupVersionResource{
		{Group: "kyverno.io", Version: "v1", Resource: "clusterpolicies"},
		{Group: "kyverno.io", Version: "v1", Resource: "policies"},
		{Group: "policies.kyverno.io", Version: "v1", Resource: "validatingpolicies"},
		// Kyverno 1.14 and 1.15 serve only the earlier versions; a policy read twice counts once.
		{Group: "policies.kyverno.io", Version: "v1beta1", Resource: "validatingpolicies"},
		{Group: "policies.kyverno.io", Version: "v1alpha1", Resource: "validatingpolicies"},
		{Group: "policies.kyverno.io", Version: "v1", Resource: "namespacedvalidatingpolicies"},
		{Group: "policies.kyverno.io", Version: "v1beta1", Resource: "namespacedvalidatingpolicies"},
	}
	if l, err := cs.Discovery().ServerResourcesForGroupVersion("constraints.gatekeeper.sh/v1beta1"); err == nil {
		for _, r := range l.APIResources {
			if !strings.Contains(r.Name, "/") {
				engines = append(engines, schema.GroupVersionResource{Group: "constraints.gatekeeper.sh", Version: "v1beta1", Resource: r.Name})
			}
		}
	}
	for _, gvr := range engines {
		steps = append(steps, step{coll: "policies", optional: true,
			list: func(ctx context.Context, o metav1.ListOptions) (runtime.Object, error) {
				return dc.Resource(gvr).List(ctx, o)
			},
			each: func(o runtime.Object) {
				if p, ok := readPolicy(o.(*unstructured.Unstructured).Object); ok {
					c.engines = append(c.engines, p)
				}
			}})
	}
	// Kubernetes' own admission policies: a binding only means something next to its policy, so both are kept until the end.
	const adm = "admissionregistration.k8s.io"
	for resource, into := range map[string]*[]map[string]any{"validatingadmissionpolicies": &c.vaps, "validatingadmissionpolicybindings": &c.vapBindings} {
		steps = append(steps, step{coll: "policies", optional: true,
			list: func(ctx context.Context, o metav1.ListOptions) (runtime.Object, error) {
				return dc.Resource(schema.GroupVersionResource{Group: adm, Version: "v1", Resource: resource}).List(ctx, o)
			},
			each: func(o runtime.Object) { *into = append(*into, o.(*unstructured.Unstructured).Object) }})
	}
	if includeSecrets {
		delete(c.s.Collected, "secrets")
		steps = append(steps, step{coll: "secrets", list: meta(schema.GroupVersionResource{Version: "v1", Resource: "secrets"}), each: c.secret})
	}
	for _, st := range steps {
		err := pager.New(st.list).EachListItem(ctx, metav1.ListOptions{}, func(o runtime.Object) error { st.each(o); return nil })
		switch {
		case err == nil:
			if c.s.Collected[st.coll] == "" {
				c.s.Collected[st.coll] = snapshot.OK
			}
		case st.optional && apierrors.IsNotFound(err):
		case apierrors.IsForbidden(err):
			c.s.Collected[st.coll] = snapshot.Forbidden
		default:
			return nil, fmt.Errorf("collect %s: %w", st.coll, err)
		}
	}

	bound := map[string]int{}
	for _, g := range c.s.Grants {
		bound[g.Subject]++
	}
	for _, w := range c.wl {
		w.ServiceAccountGrants = bound["ServiceAccount/"+w.ServiceAccount]
		c.s.Workloads = append(c.s.Workloads, *w)
	}
	sort.Slice(c.s.Workloads, func(i, j int) bool { return c.s.Workloads[i].Ref < c.s.Workloads[j].Ref })
	home, legacyRuns := engineHomes(c.s.Workloads)
	c.engines = append(c.engines, readVAPs(c.vaps, c.vapBindings)...)
	if !legacyRuns {
		c.engines = slices.DeleteFunc(c.engines, func(p podPolicy) bool { return p.legacy })
	}
	for i := range c.s.Namespaces {
		n := &c.s.Namespaces[i]
		n.NetworkPolicies, n.ClusterPolicy = c.policies[n.Name], c.cluster
		if !home[n.Name] {
			n.PodPolicy = protects(c.engines, n.Name)
		}
		if n.PodPolicy != "" {
			n.AllowsPrivileged = false
		}
	}
	// Control plane flags are only visible where the components run as static pods (kubeadm, RKE2).
	for _, name := range []string{"kube-apiserver", "etcd"} {
		coll := strings.TrimPrefix(name, "kube-")
		c.s.Collected[coll] = c.s.Collected["workloads"]
		if c.s.Collected[coll] == snapshot.OK && !slices.ContainsFunc(c.s.Components, func(x snapshot.Component) bool { return x.Name == name }) {
			c.s.Collected[coll] = snapshot.Absent
		}
	}
	// kubeadm publishes the cluster-wide kubelet configuration; reading the live one would need nodes/proxy.
	cm, err := core.ConfigMaps("kube-system").Get(ctx, "kubelet-config", metav1.GetOptions{})
	switch {
	case err == nil:
		c.s.Collected["kubelet"] = snapshot.OK
		c.s.Components = append(c.s.Components, kubelet(cm.Data["kubelet"]))
	case apierrors.IsNotFound(err):
		c.s.Collected["kubelet"] = snapshot.Absent
	case apierrors.IsForbidden(err):
		c.s.Collected["kubelet"] = snapshot.Forbidden
	default:
		return nil, fmt.Errorf("collect kubelet: %w", err)
	}
	if nodeConfigz {
		// What each kubelet actually runs with beats the cluster-wide default published by kubeadm.
		names := make([]string, len(c.s.Nodes))
		for i, n := range c.s.Nodes {
			names[i] = n.Name
		}
		live, err := liveKubelets(ctx, names, nodeTimeout, func(ctx context.Context, node string) ([]byte, error) {
			return core.RESTClient().Get().Resource("nodes").Name(node).SubResource("proxy").Suffix("configz").DoRaw(ctx)
		})
		if err != nil {
			return nil, err
		}
		if len(live) > 0 {
			kept := c.s.Components[:0]
			for _, comp := range c.s.Components {
				if comp.Name != "kubelet" {
					kept = append(kept, comp)
				}
			}
			c.s.Components, c.s.Collected["kubelet"] = append(kept, live...), snapshot.OK
		}
	}
	return c.s, nil
}

func (c *collector) namespace(o runtime.Object) {
	n := o.(*corev1.Namespace)
	if n.Name == "kube-system" {
		c.s.ClusterUID = string(n.UID)
	}
	e := n.Labels["pod-security.kubernetes.io/enforce"]
	c.s.Namespaces = append(c.s.Namespaces, snapshot.Namespace{Name: n.Name, PSAEnforce: e,
		AllowsPrivileged: e == "" || e == "privileged", System: snapshot.SystemNamespace(n.Name)})
}

func (c *collector) node(o runtime.Object) {
	n := o.(*corev1.Node)
	_, cp := n.Labels["node-role.kubernetes.io/control-plane"]
	_, master := n.Labels["node-role.kubernetes.io/master"]
	c.cp[n.Name] = cp || master
	node := snapshot.Node{Name: n.Name, ControlPlane: cp || master, KubeletVersion: n.Status.NodeInfo.KubeletVersion}
	for _, a := range n.Status.Addresses {
		node.Addresses = append(node.Addresses, a.Address)
	}
	c.s.Nodes = append(c.s.Nodes, node)
}

func (c *collector) serviceAccount(o runtime.Object) {
	sa := o.(*corev1.ServiceAccount)
	c.s.ServiceAccounts = append(c.s.ServiceAccounts, sa.Namespace+"/"+sa.Name)
	if sa.AutomountServiceAccountToken != nil && !*sa.AutomountServiceAccountToken {
		c.noToken[sa.Namespace+"/"+sa.Name] = true
	}
}

func (c *collector) service(o runtime.Object) {
	sv := o.(*corev1.Service)
	s := snapshot.Service{Ref: "Service/" + sv.Namespace + "/" + sv.Name, Namespace: sv.Namespace, Name: sv.Name, Type: string(sv.Spec.Type),
		External: sv.Spec.Type == corev1.ServiceTypeNodePort || sv.Spec.Type == corev1.ServiceTypeLoadBalancer,
		System:   snapshot.SystemNamespace(sv.Namespace)}
	for _, p := range sv.Spec.Ports {
		s.Ports = append(s.Ports, int(p.Port))
	}
	c.s.Services = append(c.s.Services, s)
	if len(sv.Spec.Selector) == 0 {
		return
	}
	if s.External {
		c.external = append(c.external, external{s.Ref, sv.Namespace, sv.Spec.Selector})
	}
	if ing := c.ingress[sv.Namespace+"/"+sv.Name]; ing != "" {
		c.external = append(c.external, external{ing, sv.Namespace, sv.Spec.Selector})
	}
}

func (c *collector) ingressRoutes(o runtime.Object) {
	ing := o.(*networkingv1.Ingress)
	ref := "Ingress/" + ing.Namespace + "/" + ing.Name
	backends := []*networkingv1.IngressBackend{ing.Spec.DefaultBackend}
	for _, r := range ing.Spec.Rules {
		if r.HTTP != nil {
			for i := range r.HTTP.Paths {
				backends = append(backends, &r.HTTP.Paths[i].Backend)
			}
		}
	}
	for _, b := range backends {
		if b != nil && b.Service != nil {
			c.ingress[ing.Namespace+"/"+b.Service.Name] = ref
		}
	}
}

func (c *collector) secret(o runtime.Object) {
	m := o.(*metav1.PartialObjectMetadata)
	if sa := m.Annotations["kubernetes.io/service-account.name"]; sa != "" {
		c.s.Secrets = append(c.s.Secrets, snapshot.Secret{Ref: "Secret/" + m.Namespace + "/" + m.Name,
			Namespace: m.Namespace, ServiceAccount: m.Namespace + "/" + sa})
	}
}

func (c *collector) grants(ref, ns string, meta metav1.ObjectMeta, rr rbacv1.RoleRef, subjects []rbacv1.Subject, roles map[string][]rbacv1.PolicyRule) {
	role := "ClusterRole/" + rr.Name
	if rr.Kind == "Role" {
		role = "Role/" + ns + "/" + rr.Name
	}
	// Bindings shipped by Kubernetes (labelled) or by an installer.
	// They are suppressed as findings but still produce graph edges.
	system := meta.Labels["kubernetes.io/bootstrapping"] == "rbac-defaults" || snapshot.SystemBinding(meta.Name)
	for _, sub := range subjects {
		subject := sub.Kind + "/" + sub.Name
		if sub.Kind == "ServiceAccount" {
			sns := sub.Namespace
			if sns == "" {
				sns = ns
			}
			subject = "ServiceAccount/" + sns + "/" + sub.Name
		}
		for _, r := range roles[role] {
			c.s.Grants = append(c.s.Grants, snapshot.Grant{Subject: subject, Namespace: ns, Binding: ref, Role: role, System: system,
				APIGroups: r.APIGroups, Resources: r.Resources, ResourceNames: r.ResourceNames, Verbs: r.Verbs, NonResourceURLs: r.NonResourceURLs,
				Wildcard: slices.Contains(r.Verbs, "*") && slices.Contains(r.Resources, "*") && slices.Contains(r.APIGroups, "*")})
		}
	}
}

func selects(selector, labels map[string]string) bool {
	for k, v := range selector {
		if labels[k] != v {
			return false
		}
	}
	return true
}

func (c *collector) pod(o runtime.Object) {
	p := o.(*corev1.Pod)
	if p.Namespace == "kube-system" && len(p.Spec.Containers) > 0 {
		switch p.Labels["component"] {
		case "kube-apiserver":
			c.s.Components = append(c.s.Components, apiServer(p.Spec.Containers[0]))
		case "etcd":
			c.s.Components = append(c.s.Components, etcd(p.Spec.Containers[0]))
		}
	}
	if p.Status.Phase == corev1.PodSucceeded || p.Status.Phase == corev1.PodFailed {
		return
	}
	kind, name := owner(p)
	ref := kind + "/" + p.Namespace + "/" + name
	w := c.wl[ref]
	if w == nil {
		w = workload(p)
		w.Ref, w.Kind, w.Name = ref, kind, name
		c.wl[ref] = w
	}
	if p.Spec.AutomountServiceAccountToken == nil && c.noToken[w.ServiceAccount] { // the pod's own setting wins
		w.AutomountToken = false
	}
	// shortcut: NodePort, LoadBalancer and Ingress count as exposure; Gateway API routes and hostPort are not followed.
	for _, e := range c.external {
		if e.ns == p.Namespace && !slices.Contains(w.ExposedBy, e.ref) && selects(e.selector, p.Labels) {
			w.ExposedBy = append(w.ExposedBy, e.ref)
		}
	}
	w.Pods = append(w.Pods, snapshot.Pod{Name: p.Name, Node: p.Spec.NodeName})
	w.OnControlPlane = w.OnControlPlane || c.cp[p.Spec.NodeName]
}

// owner resolves a pod to the object a human would edit.
// shortcut: a ReplicaSet is mapped to its Deployment by stripping the pod-template-hash
// instead of listing ReplicaSets; upgrade if bare ReplicaSets named "x-<hash>" get misattributed.
func owner(p *corev1.Pod) (kind, name string) {
	for _, o := range p.OwnerReferences {
		if o.Controller == nil || !*o.Controller || o.Kind == "Node" {
			continue
		}
		if h := p.Labels["pod-template-hash"]; o.Kind == "ReplicaSet" && h != "" && strings.HasSuffix(o.Name, "-"+h) {
			return "Deployment", strings.TrimSuffix(o.Name, "-"+h)
		}
		return o.Kind, o.Name
	}
	return "Pod", p.Name
}

func workload(p *corev1.Pod) *snapshot.Workload {
	sa := p.Spec.ServiceAccountName
	if sa == "" {
		sa = "default"
	}
	w := &snapshot.Workload{Namespace: p.Namespace, ServiceAccount: p.Namespace + "/" + sa,
		AutomountToken: p.Spec.AutomountServiceAccountToken == nil || *p.Spec.AutomountServiceAccountToken,
		HostPID:        p.Spec.HostPID, HostNetwork: p.Spec.HostNetwork, HostIPC: p.Spec.HostIPC,
		System: snapshot.SystemNamespace(p.Namespace)}
	scs := []*corev1.SecurityContext{}
	for _, ct := range p.Spec.InitContainers {
		scs = append(scs, ct.SecurityContext)
	}
	psc := p.Spec.SecurityContext
	for _, ct := range p.Spec.Containers {
		scs = append(scs, ct.SecurityContext)
		// Container settings override the pod's; what neither sets is left to the image.
		sc := ct.SecurityContext
		nonRoot, uid := (*bool)(nil), (*int64)(nil)
		if psc != nil {
			nonRoot, uid = psc.RunAsNonRoot, psc.RunAsUser
		}
		if sc != nil && sc.RunAsNonRoot != nil {
			nonRoot = sc.RunAsNonRoot
		}
		if sc != nil && sc.RunAsUser != nil {
			uid = sc.RunAsUser
		}
		w.RunsAsRoot = w.RunsAsRoot || !((nonRoot != nil && *nonRoot) || (uid != nil && *uid != 0))
		w.PrivilegeEscalation = w.PrivilegeEscalation || sc == nil || sc.AllowPrivilegeEscalation == nil || *sc.AllowPrivilegeEscalation
		if _, ok := ct.Resources.Limits[corev1.ResourceMemory]; !ok {
			w.NoLimits = true
		}
		for _, port := range ct.Ports {
			if port.HostPort != 0 {
				w.HostPorts = append(w.HostPorts, int(port.HostPort))
			}
		}
		if unpinned(ct.Image) && !slices.Contains(w.UnpinnedImages, ct.Image) {
			w.UnpinnedImages = append(w.UnpinnedImages, ct.Image)
		}
	}
	for _, l := range [][]corev1.Container{p.Spec.InitContainers, p.Spec.Containers} {
		for _, ct := range l {
			if !slices.Contains(w.Images, ct.Image) {
				w.Images = append(w.Images, ct.Image)
			}
		}
	}
	for _, ct := range p.Spec.EphemeralContainers {
		scs = append(scs, ct.SecurityContext)
	}
	for _, sc := range scs {
		if sc == nil {
			continue
		}
		w.Privileged = w.Privileged || (sc.Privileged != nil && *sc.Privileged)
		if sc.Capabilities != nil {
			for _, cp := range sc.Capabilities.Add {
				if v := strings.TrimPrefix(strings.ToUpper(string(cp)), "CAP_"); !slices.Contains(w.Capabilities, v) {
					w.Capabilities = append(w.Capabilities, v)
				}
			}
		}
	}
	for _, v := range p.Spec.Volumes {
		if v.HostPath == nil {
			continue
		}
		w.HostPaths = append(w.HostPaths, v.HostPath.Path)
		if snapshot.SensitiveHostPath(v.HostPath.Path) {
			w.SensitiveHostPaths = append(w.SensitiveHostPaths, v.HostPath.Path)
		}
	}
	return w
}

// apiServer keeps only the facts checks use; raw flags may hold paths and endpoints nobody needs in a snapshot.
func apiServer(ct corev1.Container) snapshot.Component {
	c := snapshot.Component{Name: "kube-apiserver"}
	for _, a := range append(append([]string{}, ct.Command...), ct.Args...) {
		k, v, _ := strings.Cut(a, "=")
		switch k {
		case "--authorization-mode":
			c.AuthorizationModes = strings.Split(v, ",")
		case "--audit-log-path", "--audit-webhook-config-file":
			c.AuditLog = c.AuditLog || v != ""
		case "--encryption-provider-config":
			c.EncryptionConfig = v != ""
		case "--enable-admission-plugins":
			c.AdmissionPlugins = strings.Split(v, ",")
		case "--token-auth-file":
			c.StaticTokenFile = v != ""
		}
	}
	return c
}

func etcd(ct corev1.Container) snapshot.Component {
	c := snapshot.Component{Name: "etcd"}
	for _, a := range append(append([]string{}, ct.Command...), ct.Args...) {
		if k, v, _ := strings.Cut(a, "="); k == "--client-cert-auth" {
			c.ClientCertAuth = v == "true"
		}
	}
	return c
}

// unpinned reports an image reference that can change under the same name: no tag, or latest, and no digest.
func unpinned(image string) bool {
	if strings.Contains(image, "@") {
		return false
	}
	name := image[strings.LastIndex(image, "/")+1:] // a colon before the last slash is a registry port
	_, tag, ok := strings.Cut(name, ":")
	return !ok || tag == "latest"
}

// nodeTimeout bounds one kubelet's answer: a node that is down must not hold the scan for the whole
// request timeout.
const nodeTimeout = 10 * time.Second

// liveKubelets reads each node's kubelet configuration through fetch, a few nodes at a time, and
// returns them in the order of nodes. A node that does not answer is left out: it says nothing
// about its configuration.
func liveKubelets(ctx context.Context, nodes []string, timeout time.Duration, fetch func(context.Context, string) ([]byte, error)) ([]snapshot.Component, error) {
	got := make([]*snapshot.Component, len(nodes))
	errs := make([]error, len(nodes))
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for i, node := range nodes {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer func() { <-sem; wg.Done() }()
			ctx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			raw, err := fetch(ctx, node)
			if err != nil {
				if apierrors.IsForbidden(err) {
					errs[i] = fmt.Errorf("--node-configz needs get on nodes/proxy: %w", err)
				}
				return
			}
			var doc struct {
				KubeletConfig json.RawMessage `json:"kubeletconfig"`
			}
			if json.Unmarshal(raw, &doc) != nil || len(doc.KubeletConfig) == 0 {
				return
			}
			k := kubelet(string(doc.KubeletConfig))
			k.Node = node
			got[i] = &k
		}()
	}
	wg.Wait()
	var live []snapshot.Component
	for i, k := range got {
		if errs[i] != nil {
			return nil, errs[i]
		}
		if k != nil {
			live = append(live, *k)
		}
	}
	return live, nil
}

// kubelet parses a KubeletConfiguration file. Unset fields keep the defaults a kubelet applies to a
// config file (k8s.io/kubelet/config/v1beta1): anonymous auth off, Webhook, read-only port off.
// The older flag defaults (anonymous on, AlwaysAllow) apply only to a kubelet started without a file.
func kubelet(doc string) snapshot.Component {
	var cfg struct {
		Authentication struct {
			Anonymous struct {
				Enabled bool `json:"enabled"`
			} `json:"anonymous"`
		} `json:"authentication"`
		Authorization struct {
			Mode string `json:"mode"`
		} `json:"authorization"`
		ReadOnlyPort int `json:"readOnlyPort"`
	}
	if yaml.Unmarshal([]byte(doc), &cfg) != nil { // an unparsable document reads as the unsafe settings
		return snapshot.Component{Name: "kubelet", AnonymousAuth: true, AuthorizationModes: []string{"AlwaysAllow"}}
	}
	c := snapshot.Component{Name: "kubelet", ReadOnlyPort: cfg.ReadOnlyPort, AuthorizationModes: []string{"Webhook"},
		AnonymousAuth: cfg.Authentication.Anonymous.Enabled}
	if cfg.Authorization.Mode != "" {
		c.AuthorizationModes = []string{cfg.Authorization.Mode}
	}
	return c
}
