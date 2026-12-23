package graph

import (
	"testing"

	"github.com/spro1/kubepicket/snapshot"
)

// The design's P-003 scenario: ci-bot may only create pods in "monitoring", yet reaches cluster-admin.
func demo() *snapshot.Snapshot {
	admin := snapshot.Grant{Subject: "ServiceAccount/ops/ops-controller", Role: "ClusterRole/cluster-admin", Binding: "ClusterRoleBinding/ops-admin",
		APIGroups: []string{"*"}, Resources: []string{"*"}, Verbs: []string{"*"}, Wildcard: true}
	return &snapshot.Snapshot{
		Namespaces:      []snapshot.Namespace{{Name: "ci", PSAEnforce: "restricted"}, {Name: "monitoring", AllowsPrivileged: true}, {Name: "ops", PSAEnforce: "baseline"}},
		Nodes:           []snapshot.Node{{Name: "worker-1"}, {Name: "worker-2"}},
		ServiceAccounts: []string{"ci/ci-bot", "ci/idle", "ops/ops-controller"},
		Grants: []snapshot.Grant{admin,
			{Subject: "ServiceAccount/ci/ci-bot", Namespace: "monitoring", Role: "Role/monitoring/deployer", Binding: "RoleBinding/monitoring/ci-deploy",
				APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: []string{"create"}}},
		Workloads: []snapshot.Workload{{Ref: "Deployment/ops/ops-controller", Namespace: "ops", ServiceAccount: "ops/ops-controller",
			AutomountToken: true, Pods: []snapshot.Pod{{Name: "ops-controller-1", Node: "worker-2"}}}},
	}
}

func find(r Result, from string) *Path {
	for i := range r.Paths {
		if r.Paths[i].From == from {
			return &r.Paths[i]
		}
	}
	return nil
}

func TestCreatePodReachesClusterAdmin(t *testing.T) {
	r, err := Build(demo()).Analyze("", "", false)
	if err != nil {
		t.Fatal(err)
	}
	p := find(r, "ServiceAccount/ci/ci-bot")
	if p == nil || p.Target != ClusterAdmin {
		t.Fatalf("ci-bot path = %+v, want one to cluster-admin; all: %+v", p, r.Paths)
	}
	var types []string
	for _, e := range p.Edges {
		types = append(types, e.Type)
	}
	want := []string{"CAN_CREATE_POD", "ESCAPES_TO", "IN_SCOPE", "HOSTS", "USES", "CAN_ESCALATE"}
	if len(types) != len(want) {
		t.Fatalf("edges %v, want %v", types, want)
	}
	for i := range want {
		if types[i] != want[i] {
			t.Fatalf("edges %v, want %v", types, want)
		}
	}
	if find(r, "ServiceAccount/ci/idle") != nil {
		t.Error("a service account with no permissions must not have a path")
	}
	// Three fixes each cut ci-bot off; cluster-admin binding also cuts the workload's own path.
	blocks := map[string]int{}
	for _, c := range r.Chokes {
		blocks[c.Cause] = c.Blocks
	}
	if blocks["ClusterRoleBinding/ops-admin"] != 2 || blocks["RoleBinding/monitoring/ci-deploy"] != 1 || blocks["Namespace/monitoring"] != 1 {
		t.Errorf("choke points = %v", blocks)
	}
}

func TestPSABlocksEscape(t *testing.T) {
	s := demo()
	s.Namespaces[1] = snapshot.Namespace{Name: "monitoring", PSAEnforce: "baseline"}
	r, _ := Build(s).Analyze("", "", false)
	if p := find(r, "ServiceAccount/ci/ci-bot"); p != nil {
		t.Errorf("with PSA baseline ci-bot should be stuck, got %+v", p.Edges)
	}
}

// A choke point must not be claimed when a second route exists.
func TestChokeNeedsNoAlternative(t *testing.T) {
	s := demo()
	s.Grants = append(s.Grants, snapshot.Grant{Subject: "ServiceAccount/ci/ci-bot", Namespace: "ops", Role: "Role/ops/debug",
		Binding: "RoleBinding/ops/ci-debug", APIGroups: []string{""}, Resources: []string{"pods/exec"}, Verbs: []string{"create"}})
	r, _ := Build(s).Analyze("ServiceAccount/ci/ci-bot", "cluster-admin", false)
	if len(r.Paths) != 1 || r.Paths[0].Edges[0].Type != "CAN_EXEC" {
		t.Fatalf("want the shorter exec path, got %+v", r.Paths)
	}
	for _, c := range r.Chokes {
		if c.Cause == "RoleBinding/ops/ci-debug" || c.Cause == "RoleBinding/monitoring/ci-deploy" {
			t.Errorf("%s reported as choke point although the other route remains", c.Cause)
		}
	}
}

func TestPrivilegedPodOnControlPlane(t *testing.T) {
	s := &snapshot.Snapshot{Nodes: []snapshot.Node{{Name: "cp", ControlPlane: true}},
		Workloads: []snapshot.Workload{{Ref: "DaemonSet/mon/agent", Namespace: "mon", ServiceAccount: "mon/default", Privileged: true,
			Pods: []snapshot.Pod{{Name: "agent-x", Node: "cp"}}}}}
	r, _ := Build(s).Analyze("", "", false)
	if p := find(r, "DaemonSet/mon/agent"); p == nil || p.Target != ClusterAdmin || len(p.Edges) != 2 || p.Edges[0].Check != "W01" {
		t.Errorf("got %+v", r.Paths)
	}
}

// bind needs the right to create a binding as well; one without the other is not an escalation.
func TestBindEscalation(t *testing.T) {
	rb := "rbac.authorization.k8s.io"
	bind := snapshot.Grant{Subject: "ServiceAccount/ci/ci-bot", Role: "ClusterRole/binder", Binding: "ClusterRoleBinding/binder",
		APIGroups: []string{rb}, Resources: []string{"clusterroles"}, Verbs: []string{"bind"}}
	create := bind
	create.Resources, create.Verbs = []string{"clusterrolebindings"}, []string{"create"}
	s := demo()
	s.Grants = []snapshot.Grant{bind}
	if r, _ := Build(s).Analyze("ServiceAccount/ci/ci-bot", "", false); len(r.Paths) != 0 {
		t.Errorf("bind alone gave a path: %+v", r.Paths)
	}
	s.Grants = []snapshot.Grant{bind, create}
	if r, _ := Build(s).Analyze("ServiceAccount/ci/ci-bot", "", false); len(r.Paths) != 1 || r.Paths[0].Edges[0].Check != "R07a" {
		t.Errorf("bind + create bindings: %+v", r.Paths)
	}
	// The same pair inside one namespace makes a namespace admin, who then creates a privileged pod there.
	bind.Namespace, create.Namespace, create.Resources = "monitoring", "monitoring", []string{"rolebindings"}
	s.Grants = []snapshot.Grant{bind, create}
	r, _ := Build(s).Analyze("ServiceAccount/ci/ci-bot", "node-root", false)
	if len(r.Paths) != 1 || r.Paths[0].Edges[0].Type != "CAN_ESCALATE" || r.Paths[0].Edges[1].Check != "W06" {
		t.Errorf("namespace bind: %+v", r.Paths)
	}
}

func TestOpenEndpointsJoinTheGraph(t *testing.T) {
	s := &snapshot.Snapshot{Nodes: []snapshot.Node{{Name: "worker-1", Addresses: []string{"10.0.0.5"}}},
		Endpoints: []snapshot.Endpoint{{Ref: "Endpoint/10.0.0.5:10250", Host: "10.0.0.5", Port: 10250, Kind: "kubelet", Confirmed: true}}}
	r, _ := Build(s).Analyze("", "", false)
	if p := find(r, "User/system:anonymous"); p == nil || p.Target != NodeRoot || p.Edges[0].To != "Node/worker-1" {
		t.Errorf("anonymous kubelet should lead to the node it belongs to: %+v", r.Paths)
	}
	s.Endpoints[0].Confirmed = false // reachable is not the same as open
	if r, _ := Build(s).Analyze("", "", false); len(r.Paths) != 0 {
		t.Errorf("unconfirmed endpoint produced a path: %+v", r.Paths)
	}
}

// With --node-configz an open kubelet is tied to its own node, not to every node.
func TestOpenKubeletPerNode(t *testing.T) {
	s := &snapshot.Snapshot{Nodes: []snapshot.Node{{Name: "cp", ControlPlane: true}, {Name: "worker-1"}},
		Components: []snapshot.Component{{Name: "kubelet", Node: "worker-1", AnonymousAuth: true, AuthorizationModes: []string{"AlwaysAllow"}},
			{Name: "kubelet", Node: "cp", AuthorizationModes: []string{"Webhook"}}}}
	r, _ := Build(s).Analyze("", "", false)
	p := find(r, "User/system:anonymous")
	if p == nil || p.Target != NodeRoot || p.Edges[0].To != "Node/worker-1" || p.Edges[0].Cause != "Component/kubelet@worker-1" {
		t.Errorf("open kubelet on worker-1 only: %+v", r.Paths)
	}
	for _, p := range r.Paths {
		if p.Target == ClusterAdmin {
			t.Errorf("a worker's kubelet must not reach the control plane: %+v", p)
		}
	}
}

func grant(subject, ns, group, resource string, verbs ...string) snapshot.Grant {
	return snapshot.Grant{Subject: subject, Namespace: ns, Role: "ClusterRole/x", Binding: "ClusterRoleBinding/" + resource,
		APIGroups: []string{group}, Resources: []string{resource}, Verbs: verbs}
}

// Creating a token Secret for another service account and reading it back is as good as running as that account.
func TestSecretCreationMintsTokens(t *testing.T) {
	const bot = "ServiceAccount/ci/idle" // has no permissions of its own
	s := demo()
	s.Grants = append(s.Grants, grant(bot, "ops", "", "secrets", "create"))
	if r, _ := Build(s).Analyze(bot, "", false); len(r.Paths) != 0 {
		t.Errorf("create without read gave a path: %+v", r.Paths)
	}
	s.Grants = append(s.Grants, grant(bot, "ops", "", "secrets", "get"))
	r, _ := Build(s).Analyze(bot, "", false)
	if len(r.Paths) != 1 || r.Paths[0].Target != ClusterAdmin || r.Paths[0].Edges[0].Check != "R15" {
		t.Errorf("create + get secrets in ops should reach ops-controller's cluster-admin: %+v", r.Paths)
	}
}

func TestWebhookAndCSREdges(t *testing.T) {
	const bot, c, a = "ServiceAccount/ci/idle", "certificates.k8s.io", "admissionregistration.k8s.io"
	s := demo()
	s.Grants = append(s.Grants, grant(bot, "", a, "mutatingwebhookconfigurations", "patch"))
	r, _ := Build(s).Analyze(bot, "", false)
	if len(r.Paths) != 1 || r.Paths[0].Edges[0].Check != "R17" {
		t.Errorf("mutating webhook: %+v", r.Paths)
	}

	// CSR approval turns into any user or group: here a group that is bound to cluster-admin.
	s = demo()
	s.Grants = []snapshot.Grant{
		{Subject: "Group/platform-admins", Role: "ClusterRole/cluster-admin", Binding: "ClusterRoleBinding/platform",
			APIGroups: []string{"*"}, Resources: []string{"*"}, Verbs: []string{"*"}, Wildcard: true},
		grant(bot, "", c, "signers", "approve"), grant(bot, "", c, "certificatesigningrequests/approval", "update"),
	}
	if r, _ := Build(s).Analyze(bot, "", false); len(r.Paths) != 0 {
		t.Errorf("approval without the right to create a request gave a path: %+v", r.Paths)
	}
	s.Grants = append(s.Grants, grant(bot, "", c, "certificatesigningrequests", "create"))
	r, _ = Build(s).Analyze(bot, "", false)
	if len(r.Paths) != 1 || r.Paths[0].Edges[0].Check != "R11" || r.Paths[0].Target != ClusterAdmin {
		t.Errorf("CSR approval: %+v", r.Paths)
	}
}

func TestExposedWorkloadsComeFirst(t *testing.T) {
	s := demo()
	for i := range s.Workloads {
		s.Workloads[i].Privileged = true
	}
	last := &s.Workloads[len(s.Workloads)-1]
	last.ExposedBy = []string{"Service/x/y"}
	r, _ := Build(s).Analyze("", "", true)
	var first *Path
	for i := range r.Paths {
		if r.Paths[i].Tier == 1 {
			first = &r.Paths[i]
			break
		}
	}
	if first == nil || first.From != last.Ref || len(first.Exposed) != 1 {
		t.Errorf("exposed workload %s should lead the workload paths: %+v", last.Ref, first)
	}
}

// Relabelling a namespace takes pod-security enforcement away; with pod creation that is a node.
func TestNamespaceRelabelEscapes(t *testing.T) {
	const bot = "ServiceAccount/ci/idle"
	s := demo()
	s.Grants = append(s.Grants, grant(bot, "", "", "namespaces", "patch"))
	if r, _ := Build(s).Analyze(bot, "node-root", false); len(r.Paths) != 0 {
		t.Errorf("relabel without pod creation gave a path: %+v", r.Paths)
	}
	s.Grants = append(s.Grants, grant(bot, "ci", "", "pods", "create")) // ci enforces restricted today
	r, _ := Build(s).Analyze(bot, "node-root", false)                   // the shortest way to a node is now the relabel
	if len(r.Paths) != 1 || r.Paths[0].Target != NodeRoot || r.Paths[0].Edges[0].Check != "R18" {
		t.Errorf("relabel + create pods: %+v", r.Paths)
	}
}

// A hostPath PersistentVolume reaches the node even where pod security is "restricted".
func TestPersistentVolumeBypassesPodSecurity(t *testing.T) {
	const bot = "ServiceAccount/ci/idle"
	s := demo()
	s.Grants = append(s.Grants, grant(bot, "", "", "persistentvolumes", "create"), grant(bot, "shop", "", "pods", "create"))
	s.Namespaces = append(s.Namespaces, snapshot.Namespace{Name: "shop", PSAEnforce: "restricted"})
	if r, _ := Build(s).Analyze(bot, "node-root", false); len(r.Paths) != 0 {
		t.Errorf("no claim, no mount: %+v", r.Paths)
	}
	s.Grants = append(s.Grants, grant(bot, "shop", "", "persistentvolumeclaims", "create"))
	r, _ := Build(s).Analyze(bot, "node-root", false)
	if len(r.Paths) != 1 || r.Paths[0].Edges[0].Check != "R19" {
		t.Errorf("PV + claim + pod: %+v", r.Paths)
	}
}

// A workload that runs an add-on version with known vulnerabilities leads its tier, after exposed ones.
func TestVulnerableWorkloadsComeNext(t *testing.T) {
	s := demo()
	for i := range s.Workloads {
		s.Workloads[i].Privileged = true
	}
	n := len(s.Workloads)
	if n < 3 {
		t.Skip("demo snapshot has fewer than three workloads")
	}
	exposed, vuln := &s.Workloads[n-1], &s.Workloads[n-2]
	exposed.ExposedBy = []string{"Service/x/y"}
	s.CVEs = append(s.CVEs, snapshot.CVE{ID: "argo-cd@v3.0.0", Severity: "critical", IDs: []string{"CVE-1", "CVE-2"}, Workloads: []string{vuln.Ref}},
		snapshot.CVE{ID: "CVE-9", Component: "kube-apiserver"})
	r, _ := Build(s).Analyze("", "", true)
	var tier1 []Path
	for _, p := range r.Paths {
		if p.Tier == 1 {
			tier1 = append(tier1, p)
		}
	}
	if len(tier1) < 3 || tier1[0].From != exposed.Ref {
		t.Fatalf("exposed first: %+v", tier1)
	}
	var second *Path
	for i := range tier1 {
		if tier1[i].From != exposed.Ref {
			second = &tier1[i]
			break
		}
	}
	if second.From != vuln.Ref || len(second.Vulnerable) != 1 || second.Vulnerable[0] != "argo-cd@v3.0.0 (2 known, critical)" {
		t.Errorf("vulnerable workload should follow: %+v", second)
	}
}

// Removing the object behind an edge is the "what if this were fixed" view.
func TestRemove(t *testing.T) {
	g := Build(demo())
	before, _ := g.Analyze("", "", true)
	if len(before.Chokes) == 0 {
		t.Skip("demo has no choke point")
	}
	if g.Remove("ClusterRoleBinding/does-not-exist") {
		t.Error("an unknown object was reported as removed")
	}
	if !g.Remove(before.Chokes[0].Cause) {
		t.Fatal("the first choke point causes no edge")
	}
	after, _ := g.Analyze("", "", true)
	for _, p := range after.Paths {
		for _, e := range p.Edges {
			if e.Cause == before.Chokes[0].Cause {
				t.Errorf("a path still goes through the removed object: %+v", p)
			}
		}
	}
}
