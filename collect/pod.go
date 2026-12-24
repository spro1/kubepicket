package collect

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	authv1 "k8s.io/api/authorization/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	"github.com/spro1/kubepicket/snapshot"
)

const (
	saDir    = "/var/run/secrets/kubernetes.io/serviceaccount/"
	selfNode = "(this pod's node)"
	// A namespace that does not exist: rules reported for it can only come from cluster-wide bindings.
	probeNamespace = "kubepicket-cluster-scope-probe"
)

// Pod collects from inside a compromised pod: what its token may do, whether the container
// can reach its node, and what it can reach on the network. It normalizes itself into the
// same collections the kubeconfig collector fills, so the same checks and graph apply.
func Pod(ctx context.Context, active bool, namespaces []string) (*snapshot.Snapshot, error) {
	cfg, err := rest.InClusterConfig()
	if err != nil {
		return nil, fmt.Errorf("--pod must run inside a pod with a mounted service account token: %w", err)
	}
	cfg.Timeout = requestTimeout
	cfg.Wrap(func(rt http.RoundTripper) http.RoundTripper { return Guard{RT: rt, SelfReview: true} })
	cs, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}
	token, _ := os.ReadFile(saDir + "token")
	nsb, _ := os.ReadFile(saDir + "namespace")
	ns, sa := strings.TrimSpace(string(nsb)), jwtServiceAccount(string(token))
	host, _ := os.Hostname()
	s := &snapshot.Snapshot{SchemaVersion: snapshot.SchemaVersion, Mode: "pod", Context: "pod " + ns + "/" + host,
		CollectedAt: time.Now().UTC(), Collected: map[string]string{"workloads": snapshot.OK, "endpoints": snapshot.OK, "grants": snapshot.OK},
		Nodes: []snapshot.Node{{Name: selfNode}}, ServiceAccounts: []string{sa}}
	if v, err := cs.Discovery().ServerVersion(); err == nil {
		s.ClusterVersion = v.GitVersion
	}

	// What may this token do? Ask once per namespace; the probe namespace isolates cluster-wide rules.
	// Rules are reviewed per namespace and a pod usually cannot list namespaces, so permissions in
	// a namespace nobody named stay invisible here. Merging with a kubeconfig snapshot closes that gap.
	review := append([]string{probeNamespace, ns, "kube-system", "default"}, namespaces...)
	if l, err := cs.CoreV1().Namespaces().List(ctx, metav1.ListOptions{Limit: 200}); err == nil {
		for _, n := range l.Items {
			review = append(review, n.Name)
		}
	}
	clusterWide, reviewed := map[string]bool{}, map[string]bool{}
	for _, n := range review {
		if reviewed[n] || n == "" {
			continue
		}
		reviewed[n] = true
		r, err := cs.AuthorizationV1().SelfSubjectRulesReviews().Create(ctx,
			&authv1.SelfSubjectRulesReview{Spec: authv1.SelfSubjectRulesReviewSpec{Namespace: n}}, metav1.CreateOptions{})
		if err != nil {
			s.Collected["grants"] = snapshot.Forbidden
			break
		}
		for _, rule := range r.Status.ResourceRules {
			key := fmt.Sprint(rule.Verbs, rule.APIGroups, rule.Resources, rule.ResourceNames)
			g := snapshot.Grant{Subject: "ServiceAccount/" + sa, Binding: "Binding/unknown", Role: "Role/unknown",
				APIGroups: rule.APIGroups, Resources: rule.Resources, ResourceNames: rule.ResourceNames, Verbs: rule.Verbs,
				Wildcard: slices.Contains(rule.Verbs, "*") && slices.Contains(rule.Resources, "*") && slices.Contains(rule.APIGroups, "*")}
			switch {
			case n == probeNamespace:
				clusterWide[key] = true
			case clusterWide[key]:
				continue
			default:
				g.Namespace = n
			}
			s.Grants = append(s.Grants, g)
		}
	}

	status, _ := os.ReadFile("/proc/self/status")
	last, _ := os.ReadFile("/proc/sys/kernel/cap_last_cap")
	lastCap, _ := strconv.Atoi(strings.TrimSpace(string(last)))
	kthreadd, _ := os.ReadFile("/proc/2/comm")
	mounts, _ := os.ReadFile("/proc/self/mountinfo")
	w := snapshot.Workload{Ref: "Pod/" + ns + "/" + host, Kind: "Pod", Namespace: ns, Name: host, ServiceAccount: sa,
		AutomountToken: len(token) > 0, Pods: []snapshot.Pod{{Name: host, Node: selfNode}},
		// In the host PID namespace PID 2 is the kernel's kthreadd; in a container it never is.
		HostPID: strings.TrimSpace(string(kthreadd)) == "kthreadd"}
	w.Privileged, w.Capabilities = capabilities(string(status), lastCap)
	w.HostPaths = hostMounts(string(mounts))
	for _, p := range w.HostPaths {
		if snapshot.SensitiveHostPath(p) || strings.HasSuffix(p, ".sock") {
			w.SensitiveHostPaths = append(w.SensitiveHostPaths, p)
		}
	}
	w.ServiceAccountGrants = len(s.Grants)
	s.Workloads = []snapshot.Workload{w}

	p := newProber(active)
	if p.open(ctx, "169.254.169.254", 80) {
		s.Endpoints = append(s.Endpoints, snapshot.Endpoint{Ref: "Endpoint/169.254.169.254:80", Host: "169.254.169.254", Port: 80, Kind: "metadata"})
	}
	route, _ := os.ReadFile("/proc/net/route")
	if gw := gateway(string(route)); gw != "" { // with most CNIs the default gateway is the node itself
		s.Endpoints = append(s.Endpoints, p.host(ctx, gw, []int{10250, 10255, 2379})...)
	}
	s.Requests = p.log
	return s, nil
}

// jwtServiceAccount reads "ns/name" from the token's own claims. It is our token: nothing to verify.
func jwtServiceAccount(token string) string {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 3 {
		return ""
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var c struct {
		Sub string `json:"sub"`
	}
	json.Unmarshal(b, &c)
	if f := strings.Split(c.Sub, ":"); len(f) == 4 && f[1] == "serviceaccount" {
		return f[2] + "/" + f[3]
	}
	return ""
}

var dangerousCaps = map[int]string{2: "DAC_READ_SEARCH", 12: "NET_ADMIN", 16: "SYS_MODULE", 19: "SYS_PTRACE", 21: "SYS_ADMIN", 39: "BPF"}

// capabilities reads the bounding set, which reflects the container's configuration even when
// the process runs as a non-root user. Every bit set means privileged (or capabilities: add ALL).
func capabilities(procStatus string, lastCap int) (privileged bool, added []string) {
	for _, line := range strings.Split(procStatus, "\n") {
		v, ok := strings.CutPrefix(line, "CapBnd:")
		if !ok {
			continue
		}
		bnd, err := strconv.ParseUint(strings.TrimSpace(v), 16, 64)
		if err != nil || lastCap <= 0 || lastCap > 63 {
			return false, nil
		}
		if all := uint64(1)<<(lastCap+1) - 1; bnd&all == all {
			return true, nil
		}
		for bit := 0; bit <= lastCap; bit++ {
			if name := dangerousCaps[bit]; name != "" && bnd&(1<<bit) != 0 {
				added = append(added, name)
			}
		}
	}
	return false, added
}

// hostMounts returns the host paths bind-mounted into this container, from /proc/self/mountinfo.
// A hostPath volume shows up with its host path as the mount's root; everything the kubelet
// and the runtime mount for every pod lives under their own state directories.
// shortcut: when the host path is on a separate partition the root is relative to that partition;
// upgrade by resolving the device if such mounts get misreported.
func hostMounts(mountinfo string) []string {
	var out, points []string
	for _, line := range strings.Split(mountinfo, "\n") {
		pre, post, ok := strings.Cut(line, " - ")
		f, g := strings.Fields(pre), strings.Fields(post)
		if !ok || len(f) < 5 || len(g) < 1 {
			continue
		}
		root, point, fstype := f[3], f[4], g[0]
		nested := false // a recursive bind drags the host's own mounts along; the top one says it all
		for _, p := range points {
			nested = nested || strings.HasPrefix(point, p+"/")
		}
		for _, p := range []string{"/sys/", "/proc/", "/dev/"} { // files the runtime overlays onto kernel filesystems
			nested = nested || strings.HasPrefix(point, p)
		}
		if nested || point == "/" {
			continue
		}
		sock := strings.HasSuffix(root, ".sock") || strings.HasSuffix(point, ".sock") // runtime sockets live on tmpfs
		switch fstype {
		case "proc", "sysfs", "tmpfs", "devpts", "mqueue", "cgroup", "cgroup2", "devtmpfs", "shm", "ramfs", "securityfs", "debugfs", "tracefs", "bpf", "nsfs":
			if !sock {
				continue
			}
		}
		if strings.Contains(root, "/kubelet/pods/") || strings.Contains(root, "/containerd/io.") || strings.Contains(root, "/docker/containers/") ||
			strings.Contains(root, "/containers/storage/") || strings.Contains(root, "/sandboxes/") {
			continue
		}
		out, points = append(out, root), append(points, point)
	}
	return out
}

// gateway returns the default gateway from /proc/net/route (little-endian hex).
func gateway(route string) string {
	for _, line := range strings.Split(route, "\n") {
		f := strings.Fields(line)
		if len(f) < 3 || f[1] != "00000000" || len(f[2]) != 8 {
			continue
		}
		b, err := strconv.ParseUint(f[2], 16, 32)
		if err != nil || b == 0 {
			continue
		}
		return net.IPv4(byte(b), byte(b>>8), byte(b>>16), byte(b>>24)).String()
	}
	return ""
}
