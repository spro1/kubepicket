// Package graph turns a snapshot into an in-memory privilege escalation graph
// and answers "from this foothold, how far can an attacker get".
package graph

import (
	"crypto/sha256"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/spro1/kubepicket/snapshot"
)

// Targets, most severe first.
const (
	ClusterAdmin = "Target/cluster-admin"
	NodeRoot     = "Target/node-root"
	AllSecrets   = "Target/all-secrets"
)

var Targets = []string{ClusterAdmin, NodeRoot, AllSecrets}

// Edge means: whoever controls From can take control of To.
type Edge struct {
	Type  string `json:"type"`
	From  string `json:"from"`
	To    string `json:"to"`
	Check string `json:"check,omitempty"` // check that reports the underlying weakness
	Cause string `json:"cause,omitempty"` // object to change to remove this edge (binding, workload, ...)
}

// Entry is an attacker foothold. A workload is one entry with all its pods as start nodes.
type Entry struct {
	Label      string
	Nodes      []string
	Tier       int      // 0 unauthenticated/any authenticated user, 1 running workload, 2 unused service account
	System     bool     // ships with the cluster; hidden unless asked for
	Exposed    []string // Services that publish this workload outside the cluster
	Vulnerable []string // add-on versions with known vulnerabilities that this workload runs
}

type Graph struct {
	in      map[string][]*Edge // reverse adjacency: analysis walks back from targets
	nodes   map[string]bool
	Entries []Entry
}

func (g *Graph) add(typ, from, to, check, cause string) {
	g.nodes[from], g.nodes[to] = true, true
	g.in[to] = append(g.in[to], &Edge{typ, from, to, check, cause})
}

func scope(kind, ns string) string {
	if ns == "" {
		ns = "*"
	}
	return "Scope/" + kind + "/" + ns
}

const anyNode = "Scope/nodes/*"

func in(l []string, want ...string) bool {
	for _, x := range l {
		for _, w := range want {
			if x == w {
				return true
			}
		}
	}
	return false
}

// allows reports whether a rule grants one of verbs on one of resources in group.
// "pods/*" and "*" cover subresources, as in RBAC.
func allows(g snapshot.Grant, group string, verbs, resources []string) bool {
	if !in(g.APIGroups, group, "*") || !(in(g.Verbs, "*") || in(g.Verbs, verbs...)) {
		return false
	}
	for _, r := range resources {
		if in(g.Resources, r, "*") {
			return true
		}
		if base, _, sub := strings.Cut(r, "/"); sub && in(g.Resources, base+"/*") {
			return true
		}
	}
	return false
}

var (
	read      = []string{"get", "list", "watch"}
	write     = []string{"create", "update", "patch"}
	workloads = []string{"deployments", "daemonsets", "statefulsets", "replicasets", "jobs", "cronjobs"}
)

// Build derives every edge from the snapshot. Edge types are a closed set: each one
// is an attack technique, so adding one is a code change, not a YAML change.
func Build(s *snapshot.Snapshot) *Graph {
	g := &Graph{in: map[string][]*Edge{}, nodes: map[string]bool{}}
	bySubject := map[string][]snapshot.Grant{}
	for _, gr := range s.Grants {
		bySubject[gr.Subject] = append(bySubject[gr.Subject], gr)
	}
	// can answers compound questions ("bind AND create bindings") across all of a subject's cluster-wide rules.
	// ns "" asks about cluster-wide rules only; a namespace also accepts cluster-wide rules, which apply there too.
	can := func(subject, ns, group string, verbs []string, resource string) bool {
		for _, gr := range bySubject[subject] {
			if (gr.Namespace == "" || gr.Namespace == ns) && len(gr.ResourceNames) == 0 && allows(gr, group, verbs, []string{resource}) {
				return true
			}
		}
		return false
	}

	// Scope nodes keep the graph at subjects+objects edges instead of subjects x objects.
	for _, ns := range s.Namespaces {
		for _, k := range []string{"exec", "runas", "create", "secrets"} {
			g.add("IN_SCOPE", scope(k, ""), scope(k, ns.Name), "", "")
		}
		g.add("CAN_RUN_AS", scope("create", ns.Name), scope("runas", ns.Name), "", "")
		if ns.AllowsPrivileged {
			// A privileged pod pinned with nodeName lands on any node, control plane included.
			g.add("ESCAPES_TO", scope("create", ns.Name), anyNode, "W06", "Namespace/"+ns.Name)
		}
	}

	sas := map[string]bool{}
	for _, sa := range s.ServiceAccounts {
		sas[sa] = true
	}
	vulnerable := map[string][]string{} // workload -> add-on versions with known vulnerabilities
	for _, c := range s.CVEs {
		for _, w := range c.Workloads {
			vulnerable[w] = append(vulnerable[w], fmt.Sprintf("%s (%d known, %s)", c.ID, len(c.IDs), c.Severity))
		}
	}
	used := map[string]bool{}
	for _, w := range s.Workloads {
		sas[w.ServiceAccount] = true
		e := Entry{Label: w.Ref, Tier: 1, System: w.System, Exposed: w.ExposedBy, Vulnerable: vulnerable[w.Ref]}
		for _, p := range w.Pods {
			pod := "Pod/" + w.Namespace + "/" + p.Name
			e.Nodes = append(e.Nodes, pod)
			g.add("IN_SCOPE", scope("exec", w.Namespace), pod, "", "")
			if w.AutomountToken {
				// shortcut: the ServiceAccount's own automountServiceAccountToken=false is not read;
				// upgrade if that produces paths through pods that have no token.
				used[w.ServiceAccount] = true
				g.add("USES", pod, "ServiceAccount/"+w.ServiceAccount, "", "")
			}
			if p.Node == "" {
				continue
			}
			g.add("HOSTS", "Node/"+p.Node, pod, "", "")
			if c := w.Escape(); c != "" {
				g.add("ESCAPES_TO", pod, "Node/"+p.Node, c, w.Ref)
			}
		}
		g.Entries = append(g.Entries, e)
	}
	for _, n := range s.Nodes {
		node := "Node/" + n.Name
		g.add("IN_SCOPE", anyNode, node, "", "")
		g.add("IS", node, NodeRoot, "", "")
		if n.ControlPlane {
			// admin.conf, the CA key and etcd are on this node's disk.
			g.add("CONTROLS", node, ClusterAdmin, "", "")
		}
	}
	for _, sec := range s.Secrets {
		g.add("IN_SCOPE", scope("secrets", sec.Namespace), sec.Ref, "", "")
		g.add("TOKEN_OF", sec.Ref, "ServiceAccount/"+sec.ServiceAccount, "R12", sec.Ref)
	}

	const authenticated, unauthenticated, anonymous = "Group/system:authenticated", "Group/system:unauthenticated", "User/system:anonymous"
	for sa := range sas {
		id, ns := "ServiceAccount/"+sa, strings.Split(sa, "/")[0]
		g.add("IN_SCOPE", scope("runas", ns), id, "", "")
		for _, grp := range []string{"system:serviceaccounts:" + ns, "system:serviceaccounts", "system:authenticated"} {
			g.add("MEMBER_OF", id, "Group/"+grp, "", "")
		}
		if !used[sa] {
			g.Entries = append(g.Entries, Entry{Label: id, Nodes: []string{id}, Tier: 2, System: snapshot.SystemNamespace(ns)})
		}
	}
	g.add("MEMBER_OF", anonymous, unauthenticated, "", "")
	g.Entries = append(g.Entries,
		Entry{Label: anonymous, Nodes: []string{anonymous}},
		Entry{Label: authenticated, Nodes: []string{authenticated}})
	for _, c := range s.Components {
		switch {
		case c.Name == "kube-apiserver" && in(c.AuthorizationModes, "AlwaysAllow"):
			g.add("CAN_ESCALATE", authenticated, ClusterAdmin, "C02", "Component/"+c.Name)
		case c.Name == "kubelet" && (c.AnonymousAuth || in(c.AuthorizationModes, "AlwaysAllow")):
			// Anyone who can reach port 10250 runs commands in every pod of that node.
			if c.Node != "" {
				g.add("CAN_PROXY_NODE", anonymous, "Node/"+c.Node, "C03", "Component/"+c.Name+"@"+c.Node)
			} else {
				g.add("CAN_PROXY_NODE", anonymous, anyNode, "C03", "Component/"+c.Name)
			}
		}
	}

	// Network findings join the same graph: an open endpoint is an edge from "anyone who can reach it".
	nodeOf := map[string]string{}
	for _, n := range s.Nodes {
		for _, a := range n.Addresses {
			nodeOf[a] = n.Name
		}
	}
	for _, ep := range s.Endpoints {
		switch {
		case ep.Kind == "kubelet" && ep.Confirmed:
			name := nodeOf[ep.Host]
			if name == "" { // seen from outside only: the address is all we know about the node
				name = ep.Host
				g.add("IS", "Node/"+name, NodeRoot, "", "")
			}
			g.add("EXPOSES", anonymous, "Node/"+name, "N05", ep.Ref)
		case ep.Kind == "etcd-open":
			g.add("EXPOSES", anonymous, ClusterAdmin, "C05", ep.Ref) // etcd holds every Secret and accepts writes
		case ep.Kind == "apiserver-insecure":
			g.add("EXPOSES", anonymous, ClusterAdmin, "C01", ep.Ref)
		}
	}

	const certs, admission = "certificates.k8s.io", "admissionregistration.k8s.io"
	for _, gr := range s.Grants {
		S, cause, cluster := gr.Subject, gr.Binding, gr.Namespace == ""
		if strings.HasPrefix(S, "User/") && S != anonymous {
			g.add("IN_SCOPE", "Scope/users/*", S, "", "")
		}
		if strings.HasPrefix(S, "Group/") {
			g.add("IN_SCOPE", "Scope/groups/*", S, "", "")
		}
		// named sends the edge to the listed objects when the rule has resourceNames, else to the whole scope.
		named := func(typ, check, scopeKind, objKind string) {
			if len(gr.ResourceNames) == 0 {
				g.add(typ, S, scope(scopeKind, gr.Namespace), check, cause)
				return
			}
			if cluster { // names without a namespace do not identify namespaced objects
				return
			}
			for _, n := range gr.ResourceNames {
				g.add(typ, S, objKind+"/"+gr.Namespace+"/"+n, check, cause)
			}
		}
		if cluster && gr.Wildcard {
			check := "R03"
			if gr.Role == "ClusterRole/cluster-admin" {
				check = "R01"
			}
			g.add("CAN_ESCALATE", S, ClusterAdmin, check, cause)
			continue
		}
		if allows(gr, "", []string{"create"}, []string{"pods/exec", "pods/attach"}) ||
			allows(gr, "", []string{"update", "patch"}, []string{"pods/ephemeralcontainers"}) {
			named("CAN_EXEC", "R05", "exec", "Pod")
		}
		// create cannot be restricted by resourceNames, so such a rule grants nothing here.
		if len(gr.ResourceNames) == 0 && (allows(gr, "", []string{"create"}, []string{"pods", "replicationcontrollers"}) ||
			allows(gr, "apps", write, workloads) || allows(gr, "batch", write, workloads)) {
			g.add("CAN_CREATE_POD", S, scope("create", gr.Namespace), "R06", cause)
		}
		if allows(gr, "", []string{"create"}, []string{"serviceaccounts/token"}) {
			named("CAN_MINT_TOKEN", "R09", "runas", "ServiceAccount")
		}
		if allows(gr, "", read, []string{"secrets"}) {
			check := "R04"
			if gr.Namespace == "kube-system" {
				check = "R13"
			} else if !cluster {
				check = ""
			} else if len(gr.ResourceNames) == 0 {
				g.add("CAN_READ_SECRET", S, AllSecrets, check, cause)
			}
			named("CAN_READ_SECRET", check, "secrets", "Secret")
		}
		// A Secret of type service-account-token, created for any service account of the namespace,
		// is filled with that account's token by the control plane; reading it back completes the theft.
		if len(gr.ResourceNames) == 0 && allows(gr, "", []string{"create"}, []string{"secrets"}) && can(S, gr.Namespace, "", read, "secrets") {
			g.add("CAN_MINT_TOKEN", S, scope("runas", gr.Namespace), "R15", cause)
		}
		const rbac = "rbac.authorization.k8s.io"
		if !cluster && len(gr.ResourceNames) == 0 &&
			((allows(gr, rbac, []string{"bind"}, []string{"roles", "clusterroles"}) && can(S, gr.Namespace, rbac, []string{"create"}, "rolebindings")) ||
				(allows(gr, rbac, []string{"escalate"}, []string{"roles"}) && can(S, gr.Namespace, rbac, []string{"update", "patch"}, "roles"))) {
			// Binding itself to "admin" in one namespace: everything a namespace admin can do there.
			for _, k := range []string{"exec", "create", "secrets", "runas"} {
				g.add("CAN_ESCALATE", S, scope(k, gr.Namespace), "R07a", cause)
			}
		}
		if !cluster || len(gr.ResourceNames) > 0 {
			continue
		}
		// Whoever may relabel namespaces removes pod-security enforcement, then creates a privileged pod there.
		if allows(gr, "", []string{"update", "patch"}, []string{"namespaces"}) {
			for _, own := range bySubject[S] {
				if len(own.ResourceNames) == 0 && allows(own, "", []string{"create"}, []string{"pods"}) {
					g.add("ESCAPES_TO", S, anyNode, "R18", cause)
					break
				}
			}
		}
		// Pod Security Admission restricts hostPath volumes in the pod, not the PersistentVolume behind a claim:
		// a hostPath PV, a claim and a pod that mounts it reach the node's disk even under "restricted".
		if allows(gr, "", []string{"create"}, []string{"persistentvolumes"}) {
			for _, own := range bySubject[S] {
				if len(own.ResourceNames) == 0 && allows(own, "", []string{"create"}, []string{"pods"}) &&
					can(S, own.Namespace, "", []string{"create"}, "persistentvolumeclaims") {
					g.add("ESCAPES_TO", S, anyNode, "R19", cause)
					break
				}
			}
		}
		// A mutating webhook rewrites every pod created from then on, in every namespace:
		// the same reach as creating pods everywhere (Pod Security Admission still applies afterwards).
		if allows(gr, admission, write, []string{"mutatingwebhookconfigurations"}) {
			g.add("CAN_CREATE_POD", S, scope("create", ""), "R17", cause)
		}
		// Approving one's own client certificate request yields a credential for any user name and any group
		// (system:masters is refused by the CertificateSubjectRestriction admission plugin, other groups are not).
		if allows(gr, certs, []string{"approve"}, []string{"signers"}) && can(S, "", certs, []string{"update", "patch"}, "certificatesigningrequests/approval") &&
			can(S, "", certs, []string{"create"}, "certificatesigningrequests") {
			g.add("CAN_IMPERSONATE", S, "Scope/users/*", "R11", cause)
			g.add("CAN_IMPERSONATE", S, "Scope/groups/*", "R11", cause)
		}
		if allows(gr, "", []string{"get", "create"}, []string{"nodes/proxy"}) {
			g.add("CAN_PROXY_NODE", S, anyNode, "R08", cause)
		}
		if allows(gr, "", []string{"impersonate"}, []string{"groups"}) {
			g.add("CAN_IMPERSONATE", S, ClusterAdmin, "R07b", cause) // as system:masters
		}
		if allows(gr, "", []string{"impersonate"}, []string{"serviceaccounts"}) {
			g.add("CAN_IMPERSONATE", S, scope("runas", ""), "R07b", cause)
		}
		if allows(gr, "", []string{"impersonate"}, []string{"users"}) {
			g.add("CAN_IMPERSONATE", S, "Scope/users/*", "R07b", cause)
		}
		if (allows(gr, rbac, []string{"bind"}, []string{"clusterroles"}) && can(S, "", rbac, []string{"create"}, "clusterrolebindings")) ||
			(allows(gr, rbac, []string{"escalate"}, []string{"clusterroles"}) && can(S, "", rbac, []string{"update", "patch"}, "clusterroles")) {
			g.add("CAN_ESCALATE", S, ClusterAdmin, "R07a", cause)
		}
	}
	sort.SliceStable(g.Entries, func(i, j int) bool { return g.Entries[i].Label < g.Entries[j].Label })
	return g
}

type Path struct {
	ID          string   `json:"id"` // display only, changes between runs
	Fingerprint string   `json:"fingerprint"`
	From        string   `json:"from"`
	Target      string   `json:"target"`
	Tier        int      `json:"tier"`
	Exposed     []string `json:"exposed,omitempty"`    // Services that publish the starting workload outside the cluster
	Vulnerable  []string `json:"vulnerable,omitempty"` // add-on versions with known vulnerabilities the starting workload runs
	AddOn       string   `json:"addOn,omitempty"`      // the starting workload is this well-known add-on, named by its image
	Verified    string   `json:"verified,omitempty"`   // --verify: "confirmed", or "denied: ..." when the API server disagrees
	Edges       []*Edge  `json:"edges"`
}

type Choke struct {
	Cause  string `json:"cause"`
	Blocks int    `json:"blocks"` // reported paths with no alternative route once this object is fixed
}

type Result struct {
	Paths  []Path  `json:"paths"`
	Hidden int     `json:"hidden"` // paths from system entries, not shown
	Chokes []Choke `json:"chokes"`
}

// walk is a reverse BFS from target: next[n] is the first edge of a shortest path n -> target.
// Remove drops every edge the given object causes, as if it had been fixed, and reports whether there was one.
func (g *Graph) Remove(cause string) bool {
	found := false
	for to, edges := range g.in {
		kept := slices.DeleteFunc(edges, func(e *Edge) bool { return e.Cause == cause })
		found = found || len(kept) != len(edges)
		g.in[to] = kept
	}
	return found
}

func (g *Graph) walk(target, skipCause string) map[string]*Edge {
	next := map[string]*Edge{target: nil}
	for q := []string{target}; len(q) > 0; q = q[1:] {
		for _, e := range g.in[q[0]] {
			if _, seen := next[e.From]; seen || (skipCause != "" && e.Cause == skipCause) {
				continue
			}
			next[e.From] = e
			q = append(q, e.From)
		}
	}
	return next
}

func trace(next map[string]*Edge, starts []string) []*Edge {
	var best []*Edge
	for _, n := range starts {
		if _, ok := next[n]; !ok {
			continue
		}
		var p []*Edge
		for e := next[n]; e != nil; e = next[e.To] {
			p = append(p, e)
		}
		if best == nil || len(p) < len(best) {
			best = p
		}
	}
	return best
}

// Analyze reports, per entry, the shortest path to the most severe target it reaches.
// from limits entries to one node ID; to limits targets; all includes system entries.
func (g *Graph) Analyze(from, to string, all bool) (Result, error) {
	entries, targets := g.Entries, Targets
	if from != "" {
		if !g.nodes[from] {
			return Result{}, fmt.Errorf("unknown subject %q (use e.g. ServiceAccount/ns/name, Pod/ns/name, User/name, Group/name)", from)
		}
		entries, all = []Entry{{Label: from, Nodes: []string{from}}}, true
	}
	if to != "" {
		if to = "Target/" + strings.TrimPrefix(to, "Target/"); !in(Targets, to) {
			return Result{}, fmt.Errorf("unknown target %q (cluster-admin, node-root, all-secrets)", to)
		}
		targets = []string{to}
	}
	walks := map[string]map[string]*Edge{}
	for _, t := range targets {
		walks[t] = g.walk(t, "")
	}
	r := Result{Paths: []Path{}, Chokes: []Choke{}}
	type hit struct {
		e Entry
		t string
	}
	var hits []hit
	for _, e := range entries {
		for _, t := range targets {
			edges := trace(walks[t], e.Nodes)
			if edges == nil {
				continue
			}
			if e.System && !all {
				r.Hidden++
				break
			}
			ids := []string{edges[0].From}
			for _, ed := range edges {
				ids = append(ids, ed.To)
			}
			r.Paths = append(r.Paths, Path{From: e.Label, Target: t, Tier: e.Tier, Exposed: e.Exposed, Vulnerable: e.Vulnerable, Edges: edges,
				Fingerprint: fmt.Sprintf("%x", sha256.Sum256([]byte(strings.Join(ids, ">"))))[:12]})
			hits = append(hits, hit{e, t})
			if t == ClusterAdmin { // lesser targets add nothing once cluster-admin is reachable
				break
			}
		}
	}
	order := map[string]int{ClusterAdmin: 0, NodeRoot: 1, AllSecrets: 2}
	sort.SliceStable(r.Paths, func(i, j int) bool {
		a, b := r.Paths[i], r.Paths[j]
		if order[a.Target] != order[b.Target] {
			return order[a.Target] < order[b.Target]
		}
		if a.Tier != b.Tier {
			return a.Tier < b.Tier
		}
		if (len(a.Exposed) > 0) != (len(b.Exposed) > 0) { // a workload reachable from outside is the likelier foothold
			return len(a.Exposed) > 0
		}
		if (len(a.Vulnerable) > 0) != (len(b.Vulnerable) > 0) { // and so is one with a known way in
			return len(a.Vulnerable) > 0
		}
		return len(a.Edges) < len(b.Edges)
	})
	for i := range r.Paths {
		r.Paths[i].ID = fmt.Sprintf("P-%03d", i+1)
	}

	// Choke points: an object counts only if fixing it leaves the entry with no other route.
	count := map[string]int{}
	for _, p := range r.Paths {
		seen := map[string]bool{}
		for _, e := range p.Edges {
			if e.Cause != "" && !seen[e.Cause] {
				seen[e.Cause] = true
				count[e.Cause]++
			}
		}
	}
	causes := make([]string, 0, len(count))
	for c := range count {
		causes = append(causes, c)
	}
	sort.Slice(causes, func(i, j int) bool {
		if count[causes[i]] != count[causes[j]] {
			return count[causes[i]] > count[causes[j]]
		}
		return causes[i] < causes[j]
	})
	if len(causes) > 20 {
		causes = causes[:20]
	}
	for _, c := range causes {
		blocked := 0
		cut := map[string]map[string]*Edge{}
		for _, h := range hits {
			if cut[h.t] == nil {
				cut[h.t] = g.walk(h.t, c)
			}
			if trace(cut[h.t], h.e.Nodes) == nil {
				blocked++
			}
		}
		if blocked > 0 {
			r.Chokes = append(r.Chokes, Choke{c, blocked})
		}
	}
	sort.SliceStable(r.Chokes, func(i, j int) bool { return r.Chokes[i].Blocks > r.Chokes[j].Blocks })
	if len(r.Chokes) > 5 {
		r.Chokes = r.Chokes[:5]
	}
	return r, nil
}
