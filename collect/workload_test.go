package collect

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/spro1/kubepicket/snapshot"
)

func ptr[T any](v T) *T { return &v }

func TestWorkload(t *testing.T) {
	hardened := &corev1.SecurityContext{RunAsNonRoot: ptr(true), AllowPrivilegeEscalation: ptr(false)}
	limits := corev1.ResourceRequirements{Limits: corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("64Mi")}}
	for name, c := range map[string]struct {
		spec corev1.PodSpec
		want snapshot.Workload
	}{
		"nothing set is root, may escalate, has a token": {
			corev1.PodSpec{Containers: []corev1.Container{{Image: "nginx"}}},
			snapshot.Workload{ServiceAccount: "shop/default", AutomountToken: true, RunsAsRoot: true, PrivilegeEscalation: true, NoLimits: true,
				UnpinnedImages: []string{"nginx"}, Images: []string{"nginx"}},
		},
		"hardened": {
			corev1.PodSpec{ServiceAccountName: "web", AutomountServiceAccountToken: ptr(false),
				Containers: []corev1.Container{{Image: "nginx:1.27.0", SecurityContext: hardened, Resources: limits}}},
			snapshot.Workload{ServiceAccount: "shop/web", Images: []string{"nginx:1.27.0"}},
		},
		"the container's user overrides the pod's": {
			corev1.PodSpec{SecurityContext: &corev1.PodSecurityContext{RunAsUser: ptr(int64(1000))},
				Containers: []corev1.Container{{Image: "a:1", SecurityContext: &corev1.SecurityContext{RunAsUser: ptr(int64(0)), AllowPrivilegeEscalation: ptr(false)}, Resources: limits}}},
			snapshot.Workload{ServiceAccount: "shop/default", AutomountToken: true, RunsAsRoot: true, Images: []string{"a:1"}},
		},
		"one unsafe container among safe ones, an init container's privileges, host access": {
			corev1.PodSpec{HostPID: true,
				InitContainers: []corev1.Container{{Image: "init:1", SecurityContext: &corev1.SecurityContext{Privileged: ptr(true),
					Capabilities: &corev1.Capabilities{Add: []corev1.Capability{"CAP_SYS_ADMIN", "sys_admin", "NET_RAW"}}}}},
				Containers: []corev1.Container{
					{Image: "a:1", SecurityContext: hardened, Resources: limits, Ports: []corev1.ContainerPort{{HostPort: 8080}}},
					{Image: "a:1", SecurityContext: &corev1.SecurityContext{RunAsNonRoot: ptr(true)}, Resources: limits}},
				Volumes: []corev1.Volume{{VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/var/run/docker.sock"}}}, {}}},
			snapshot.Workload{ServiceAccount: "shop/default", AutomountToken: true, HostPID: true, Privileged: true, PrivilegeEscalation: true,
				Capabilities: []string{"SYS_ADMIN", "NET_RAW"}, HostPorts: []int{8080}, Images: []string{"init:1", "a:1"},
				HostPaths: []string{"/var/run/docker.sock"}, SensitiveHostPaths: []string{"/var/run/docker.sock"}},
		},
	} {
		c.want.Namespace = "shop"
		if got := workload(&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "p"}, Spec: c.spec}); !reflect.DeepEqual(*got, c.want) {
			t.Errorf("%s:\n got %+v\nwant %+v", name, *got, c.want)
		}
	}
}

func TestOwner(t *testing.T) {
	ref := func(kind, name string, controller bool) metav1.OwnerReference {
		return metav1.OwnerReference{Kind: kind, Name: name, Controller: &controller}
	}
	for want, p := range map[string]*corev1.Pod{
		"Deployment/web":   {ObjectMeta: metav1.ObjectMeta{Name: "web-5d4f-x", Labels: map[string]string{"pod-template-hash": "5d4f"}, OwnerReferences: []metav1.OwnerReference{ref("ReplicaSet", "web-5d4f", true)}}},
		"ReplicaSet/bare":  {ObjectMeta: metav1.ObjectMeta{Name: "bare-x", OwnerReferences: []metav1.OwnerReference{ref("ReplicaSet", "bare", true)}}},
		"DaemonSet/agent":  {ObjectMeta: metav1.ObjectMeta{Name: "agent-x", OwnerReferences: []metav1.OwnerReference{ref("Other", "x", false), ref("DaemonSet", "agent", true)}}},
		"Pod/etcd-node1":   {ObjectMeta: metav1.ObjectMeta{Name: "etcd-node1", OwnerReferences: []metav1.OwnerReference{ref("Node", "node1", true)}}},
		"Pod/standalone-x": {ObjectMeta: metav1.ObjectMeta{Name: "standalone-x"}},
	} {
		if kind, name := owner(p); kind+"/"+name != want {
			t.Errorf("owner = %s/%s, want %s", kind, name, want)
		}
	}
}

func TestGrants(t *testing.T) {
	c := &collector{s: &snapshot.Snapshot{}}
	roles := map[string][]rbacv1.PolicyRule{
		"ClusterRole/admin": {{APIGroups: []string{"*"}, Resources: []string{"*"}, Verbs: []string{"*"}}},
		"Role/shop/reader":  {{APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: []string{"get", "*"}}, {APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get"}}},
	}
	// A RoleBinding to a ClusterRole grants it in the binding's namespace; a ServiceAccount subject without a namespace is the binding's.
	c.grants("RoleBinding/shop/b1", "shop", metav1.ObjectMeta{Name: "b1"}, rbacv1.RoleRef{Kind: "ClusterRole", Name: "admin"},
		[]rbacv1.Subject{{Kind: "ServiceAccount", Name: "ci"}, {Kind: "ServiceAccount", Name: "ops", Namespace: "infra"}, {Kind: "Group", Name: "devs"}}, roles)
	c.grants("RoleBinding/shop/b2", "shop", metav1.ObjectMeta{Name: "b2", Labels: map[string]string{"kubernetes.io/bootstrapping": "rbac-defaults"}},
		rbacv1.RoleRef{Kind: "Role", Name: "reader"}, []rbacv1.Subject{{Kind: "User", Name: "kim"}}, roles)
	c.grants("ClusterRoleBinding/b3", "", metav1.ObjectMeta{Name: "b3"}, rbacv1.RoleRef{Kind: "ClusterRole", Name: "missing"}, []rbacv1.Subject{{Kind: "User", Name: "lee"}}, roles)
	var got []string
	for _, g := range c.s.Grants {
		got = append(got, g.Subject+" "+g.Role+" ns="+g.Namespace)
		if wild, system := g.Role == "ClusterRole/admin", g.Binding == "RoleBinding/shop/b2"; g.Wildcard != wild || g.System != system {
			t.Errorf("%s via %s: wildcard=%v system=%v", g.Subject, g.Binding, g.Wildcard, g.System)
		}
	}
	want := []string{"ServiceAccount/shop/ci ClusterRole/admin ns=shop", "ServiceAccount/infra/ops ClusterRole/admin ns=shop", "Group/devs ClusterRole/admin ns=shop",
		"User/kim Role/shop/reader ns=shop", "User/kim Role/shop/reader ns=shop"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("grants:\n got %q\nwant %q", got, want)
	}
}

// A kubelet config file that leaves authentication and authorization out runs with the config-file
// defaults (anonymous off, Webhook), not the unsafe defaults of the old command-line flags.
func TestKubeletConfigDefaults(t *testing.T) {
	for doc, want := range map[string]snapshot.Component{
		"kind: KubeletConfiguration\n": {Name: "kubelet", AuthorizationModes: []string{"Webhook"}},
		"authentication: {anonymous: {enabled: true}}\nauthorization: {mode: AlwaysAllow}\nreadOnlyPort: 10255\n": {
			Name: "kubelet", AnonymousAuth: true, AuthorizationModes: []string{"AlwaysAllow"}, ReadOnlyPort: 10255},
		"authentication: {anonymous: {enabled: false}}\nauthorization: {mode: Webhook}\n": {Name: "kubelet", AuthorizationModes: []string{"Webhook"}},
		"{not yaml": {Name: "kubelet", AnonymousAuth: true, AuthorizationModes: []string{"AlwaysAllow"}},
	} {
		if got := kubelet(doc); !reflect.DeepEqual(got, want) {
			t.Errorf("%q:\n got %+v\nwant %+v", doc, got, want)
		}
	}
}

// Kubelets are read a few at a time: slow nodes cost one timeout together, not one each, a node
// that does not answer is left out, and the result keeps the order of the nodes.
func TestLiveKubeletsParallelAndOrdered(t *testing.T) {
	var nodes []string
	for i := range 24 {
		nodes = append(nodes, fmt.Sprintf("n%02d", i))
	}
	fetch := func(ctx context.Context, node string) ([]byte, error) {
		if n, _ := strconv.Atoi(node[1:]); n%3 == 0 { // every third node hangs until its deadline
			<-ctx.Done()
			return nil, ctx.Err()
		} else if n%2 == 0 {
			time.Sleep(time.Duration(24-n) * time.Millisecond) // later nodes answer first
		}
		return []byte(`{"kubeletconfig":{"readOnlyPort":10255}}`), nil
	}
	start := time.Now()
	live, err := liveKubelets(context.Background(), nodes, 200*time.Millisecond, fetch)
	if err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > time.Second { // one after another: 8 hung nodes x 200ms = 1.6s
		t.Errorf("took %v: nodes were not read in parallel", took)
	}
	var got []string
	for _, k := range live {
		got = append(got, k.Node)
		if k.ReadOnlyPort != 10255 {
			t.Errorf("%s: %+v", k.Node, k)
		}
	}
	if !slices.IsSorted(got) || len(got) != 16 {
		t.Errorf("nodes: %v", got)
	}
	forbidden := apierrors.NewForbidden(schema.GroupResource{Resource: "nodes"}, "n00", errors.New("no"))
	if _, err := liveKubelets(context.Background(), nodes, time.Second, func(context.Context, string) ([]byte, error) { return nil, forbidden }); err == nil {
		t.Error("a forbidden nodes/proxy must fail the scan")
	}
}
