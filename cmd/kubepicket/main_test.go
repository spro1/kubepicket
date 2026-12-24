package main

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/spro1/kubepicket/check"
	"github.com/spro1/kubepicket/checks"
	"github.com/spro1/kubepicket/graph"
	"github.com/spro1/kubepicket/report"
	"github.com/spro1/kubepicket/snapshot"
)

// testdata/demo.json is a snapshot of a two-node kind cluster with demo/vulnerable.yaml applied;
// demo-pod.json and demo-remote.json are the same cluster seen from a pod and from the network.
// C07 is skipped where counts are asserted: its result changes whenever the CVE data is regenerated.
func analyze(t *testing.T, want int, args ...string) *report.Report {
	t.Helper()
	var out bytes.Buffer
	code, err := run(append([]string{"analyze", "--format", "json", "--skip", "C07"}, args...), &out)
	if err != nil || code != want {
		t.Fatalf("%v: code=%d err=%v, want %d", args, code, err, want)
	}
	var r report.Report
	if err := json.Unmarshal(out.Bytes(), &r); err != nil {
		t.Fatal(err)
	}
	return &r
}

func TestAnalyzeDemoSnapshot(t *testing.T) {
	r := analyze(t, 1, "testdata/demo.json", "--fail-on", "high")
	got := map[string]string{}
	for _, p := range r.Paths {
		got[p.From] = p.Target
	}
	want := map[string]string{
		"User/system:anonymous":           "Target/cluster-admin", // reads the CI bot's token Secret
		"ServiceAccount/ci/ci-bot":        "Target/cluster-admin", // may create pods where PSA is absent
		"ServiceAccount/shop/report":      "Target/cluster-admin",
		"Deployment/shop/web":             "Target/cluster-admin", // exec into the admin controller
		"Deployment/ops/ops-controller":   "Target/cluster-admin",
		"DaemonSet/monitoring/node-agent": "Target/cluster-admin",
		"Pod/ops/backup-0":                "Target/cluster-admin", // host root on the worker that runs the controller
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("paths\n got %v\nwant %v", got, want)
	}
	if r.Summary["critical"] != 2 || r.Summary["high"] != 5 {
		t.Errorf("summary %v, want critical 2 high 5", r.Summary)
	}

	// A baseline made from the same report silences everything, so CI only fails on new findings.
	base := filepath.Join(t.TempDir(), "base.json")
	var out bytes.Buffer
	if code, _ := run([]string{"analyze", "testdata/demo.json", "--format", "json", "-o", base}, &out); code != 0 {
		t.Fatal("writing baseline failed")
	}
	if code, _ := run([]string{"analyze", "testdata/demo.json", "--baseline", base, "--fail-on", "low"}, &out); code != 0 {
		t.Errorf("with baseline code=%d, want 0", code)
	}
}

func TestViewpointsMerge(t *testing.T) {
	// Alone, the pod only knows its own permissions: exec in "ops", but nothing about what runs there.
	pod := analyze(t, 0, "testdata/demo-pod.json")
	if len(pod.Paths) != 0 {
		t.Errorf("pod alone: paths %v, want none", pod.Paths)
	}
	// From the network the API server answers anonymous reads (--active confirmed it).
	remote := analyze(t, 0, "testdata/demo-remote.json")
	if remote.Summary["critical"] != 1 || len(remote.Requests) == 0 {
		t.Errorf("remote: summary %v requests %d", remote.Summary, len(remote.Requests))
	}
	for _, q := range remote.Requests {
		if q.Method != "GET" && q.Method != "CONNECT" {
			t.Errorf("probe log has a %s request", q.Method)
		}
	}
	// Merged with the auditor's view the pod's foothold becomes a path to cluster-admin.
	var out bytes.Buffer
	code, err := run([]string{"paths", "--from", "Pod/shop/foothold", "--format", "json",
		"testdata/demo.json", "testdata/demo-pod.json", "testdata/demo-remote.json"}, &out)
	var r report.Report
	json.Unmarshal(out.Bytes(), &r)
	if code != 0 || err != nil || len(r.Paths) != 1 || r.Paths[0].Target != graph.ClusterAdmin || r.Cluster.Mode != "kubeconfig+pod+remote" {
		t.Errorf("merged: code=%d err=%v mode=%s paths=%+v", code, err, r.Cluster.Mode, r.Paths)
	}
}

func TestDiffAndFormats(t *testing.T) {
	// Fix one thing in a copy of the snapshot: enforce PSA on "monitoring".
	s, err := snapshot.Load("testdata/demo.json")
	if err != nil {
		t.Fatal(err)
	}
	for i := range s.Namespaces {
		if s.Namespaces[i].Name == "monitoring" {
			s.Namespaces[i].PSAEnforce, s.Namespaces[i].AllowsPrivileged = "baseline", false
		}
	}
	fixed := filepath.Join(t.TempDir(), "fixed.json")
	if err := snapshot.Save(fixed, s); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if code, err := run([]string{"diff", "testdata/demo.json", fixed, "--format", "json", "--skip", "C07", "--fail-on", "low"}, &out); code != 0 || err != nil {
		t.Fatalf("diff: code=%d err=%v (a fix must not fail --fail-on)", code, err)
	}
	var d report.Diff
	json.Unmarshal(out.Bytes(), &d)
	// Three routes to cluster-admin disappear. Anonymous is left with what it could always do, read every
	// Secret, which was not listed before because a worse outcome was reachable.
	if len(d.NewFindings) != 0 || len(d.ResolvedPaths) != 3 || len(d.NewPaths) != 1 || d.NewPaths[0].Target != graph.AllSecrets {
		t.Errorf("diff after PSA fix: new findings %d, resolved paths %d, new paths %+v", len(d.NewFindings), len(d.ResolvedPaths), d.NewPaths)
	}
	out.Reset()
	if code, _ := run([]string{"diff", fixed, "testdata/demo.json", "--skip", "C07", "--fail-on", "high"}, &out); code != 0 {
		// W06 is aggregated and medium: reintroducing it adds paths but no high finding.
		t.Errorf("reverse diff code=%d", code)
	}

	for format, marker := range map[string]string{"sarif": `"version": "2.1.0"`, "html": "<!DOCTYPE html>", "mermaid": "flowchart LR", "dot": "digraph kubepicket", "table": "P-001"} {
		out.Reset()
		if code, err := run([]string{"analyze", "testdata/demo.json", "--format", format}, &out); code != 0 || err != nil || !strings.Contains(out.String(), marker) {
			t.Errorf("format %s: code=%d err=%v, marker %q missing", format, code, err, marker)
		}
		if format == "html" && (strings.Contains(out.String(), "<script") || strings.Contains(out.String(), "src=\"http")) {
			t.Error("the HTML report must be self-contained")
		}
	}
}

func TestCustomChecksDir(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "X01.yaml"), []byte(`id: X01
title: "Workload in the ops namespace"
severity: low
input: workloads
match: item.namespace == 'ops'
remediation: "none"
`), 0o644)
	var out bytes.Buffer
	if code, err := run([]string{"analyze", "testdata/demo.json", "--checks-dir", dir, "--checks", "X01"}, &out); code != 0 || err != nil || !strings.Contains(out.String(), "X01") {
		t.Errorf("custom check not run: code=%d err=%v\n%s", code, err, out.String())
	}
	os.WriteFile(filepath.Join(dir, "bad.yaml"), []byte("id: X02\ntitle: t\nseverity: low\ninput: workloads\nmatch: item.nmespace == 'x'\nremediation: r\n"), 0o644)
	if code, err := run([]string{"checks", "--checks-dir", dir}, &out); code != 2 || err == nil {
		t.Error("a check with a field typo must be rejected at load time")
	}
}

// The design target: 5,000 pods analyzed within 30 seconds. Collection is excluded (it is API latency).
func TestScale5000Pods(t *testing.T) {
	s := &snapshot.Snapshot{Collected: map[string]string{}}
	for _, k := range []string{"grants", "workloads", "namespaces", "nodes", "apiserver", "kubelet", "services", "network", "secrets"} {
		s.Collected[k] = snapshot.OK
	}
	for n := 0; n < 50; n++ {
		s.Nodes = append(s.Nodes, snapshot.Node{Name: fmt.Sprint("node-", n), ControlPlane: n < 3})
	}
	for n := 0; n < 100; n++ {
		ns := fmt.Sprint("ns-", n)
		s.Namespaces = append(s.Namespaces, snapshot.Namespace{Name: ns, AllowsPrivileged: n%4 == 0})
		for w := 0; w < 10; w++ { // 1,000 workloads x 5 pods
			sa := fmt.Sprintf("%s/sa-%d", ns, w)
			wl := snapshot.Workload{Ref: fmt.Sprintf("Deployment/%s/app-%d", ns, w), Kind: "Deployment", Namespace: ns, Name: fmt.Sprint("app-", w),
				ServiceAccount: sa, AutomountToken: true, Privileged: (n+w)%97 == 0}
			for p := 0; p < 5; p++ {
				wl.Pods = append(wl.Pods, snapshot.Pod{Name: fmt.Sprintf("app-%d-%d", w, p), Node: fmt.Sprint("node-", 3+(n*7+w*3+p)%47)})
			}
			s.Workloads, s.ServiceAccounts = append(s.Workloads, wl), append(s.ServiceAccounts, sa)
			for g := 0; g < 5; g++ { // 5,000 grants
				verbs, res := []string{"get", "list"}, []string{"configmaps"}
				switch (n*10 + w + g) % 23 {
				case 0:
					verbs, res = []string{"create"}, []string{"pods"}
				case 1:
					verbs, res = []string{"create"}, []string{"pods/exec"}
				case 2:
					verbs, res = []string{"get"}, []string{"secrets"}
				}
				s.Grants = append(s.Grants, snapshot.Grant{Subject: "ServiceAccount/" + sa, Namespace: fmt.Sprint("ns-", (n+g)%100),
					Binding: fmt.Sprintf("RoleBinding/%s/b-%d-%d", ns, w, g), Role: "Role/x", APIGroups: []string{""}, Resources: res, Verbs: verbs})
			}
		}
	}
	s.Grants = append(s.Grants, snapshot.Grant{Subject: "ServiceAccount/ns-1/sa-1", Binding: "ClusterRoleBinding/admin", Role: "ClusterRole/cluster-admin",
		APIGroups: []string{"*"}, Resources: []string{"*"}, Verbs: []string{"*"}, Wildcard: true})

	cs, err := check.Load(checks.FS)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	findings, err := check.Run(cs, s, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := graph.Build(s).Analyze("", "", false)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	report.New(s, findings, res).JSON(&out)
	took := time.Since(start)
	t.Logf("5,000 pods, %d grants: %d findings, %d paths, %d choke points, report %d KiB in %s", len(s.Grants), len(findings), len(res.Paths), len(res.Chokes), out.Len()>>10, took)
	if took > 30*time.Second {
		t.Errorf("analysis took %s, target is 30s", took)
	}
	if len(res.Paths) == 0 {
		t.Error("the synthetic cluster should have paths")
	}
}

// The JSON report and the generated check reference are public interfaces. Removing or renaming
// a field, or forgetting to regenerate the reference (make docs), fails here.
func TestFrozenInterfaces(t *testing.T) {
	var out bytes.Buffer
	run([]string{"analyze", "testdata/demo.json", "testdata/demo-remote.json", "--format", "json"}, &out)
	var r map[string]json.RawMessage
	json.Unmarshal(out.Bytes(), &r)
	keys := func(raw json.RawMessage) string {
		var m map[string]json.RawMessage
		json.Unmarshal(raw, &m)
		var l []string
		for k := range m {
			l = append(l, k)
		}
		sort.Strings(l)
		return strings.Join(l, " ")
	}
	first := func(raw json.RawMessage) json.RawMessage {
		var l []json.RawMessage
		json.Unmarshal(raw, &l)
		if len(l) == 0 {
			return nil
		}
		return l[0]
	}
	for name, got := range map[string]string{
		"report":  keys(out.Bytes()),
		"cluster": keys(r["cluster"]),
		"path":    keys(first(r["paths"])),
		"choke":   keys(first(r["chokePoints"])),
		"request": keys(first(r["requests"])),
	} {
		want := map[string]string{
			"report":  "chokePoints cluster findings hiddenSystemPaths paths requests schemaVersion summary",
			"cluster": "collected collectedAt context mode nodes pods uid version",
			"path":    "edges fingerprint from id target tier",
			"choke":   "blocks cause",
			"request": "level method status url",
		}[name]
		if got != want {
			t.Errorf("%s keys changed:\n got %s\nwant %s", name, got, want)
		}
	}
	var fs []map[string]json.RawMessage
	json.Unmarshal(r["findings"], &fs)
	for _, f := range fs {
		for _, k := range []string{"check", "title", "severity", "status", "subject", "evidence", "remediation", "fingerprint"} {
			if _, ok := f[k]; !ok {
				t.Fatalf("finding lacks %q: %v", k, f)
			}
		}
	}

	out.Reset()
	run([]string{"checks", "--format", "markdown"}, &out)
	if have, _ := os.ReadFile("../../docs/check-reference.md"); !strings.HasSuffix(string(have), out.String()) {
		t.Error("docs/check-reference.md is out of date: run make docs")
	}
}

// A default k3s install (v1.34.1+k3s1, snapshot taken from a live cluster) must stay quiet:
// its own components bind cluster-admin (helm-install-traefik) and must not be reported.
func TestK3sDefaultInstallIsQuiet(t *testing.T) {
	var out bytes.Buffer
	code, err := run([]string{"analyze", "testdata/k3s-default.json", "--skip", "C07", "--fail-on", "high", "--format", "json"}, &out)
	if code != 0 || err != nil {
		t.Fatalf("exit %d, %v", code, err)
	}
	var r struct {
		Paths []json.RawMessage `json:"paths"`
	}
	if json.Unmarshal(out.Bytes(), &r); len(r.Paths) != 0 {
		t.Errorf("default k3s install reports %d paths", len(r.Paths))
	}
}

func TestNamespaceFilterExplainMarkdown(t *testing.T) {
	var out bytes.Buffer
	if code, err := run([]string{"analyze", "testdata/demo.json", "--namespace", "shop", "--format", "json", "--skip", "C07"}, &out); code != 0 || err != nil {
		t.Fatalf("exit %d, %v", code, err)
	}
	var r struct {
		Paths    []struct{ From string }
		Findings []struct{ Namespace, Status string }
	}
	json.Unmarshal(out.Bytes(), &r)
	if len(r.Paths) == 0 || len(r.Findings) == 0 {
		t.Fatalf("namespace view of shop is empty: %s", out.String())
	}
	for _, p := range r.Paths {
		if !strings.Contains(p.From, "/shop/") {
			t.Errorf("path from outside the namespace: %s", p.From)
		}
	}
	for _, f := range r.Findings {
		if f.Namespace != "shop" && f.Namespace != "" || f.Status == "UNKNOWN" {
			t.Errorf("finding outside the namespace view: %+v", f)
		}
	}

	out.Reset()
	if code, _ := run([]string{"explain", "r06"}, &out); code != 0 || !strings.Contains(out.String(), "OWASP") || !strings.Contains(out.String(), "item.") {
		t.Errorf("explain: %s", out.String())
	}
	if code, _ := run([]string{"explain", "nope"}, &out); code != 2 {
		t.Errorf("explain of an unknown check: exit %d", code)
	}

	out.Reset()
	run([]string{"analyze", "testdata/demo.json", "--format", "markdown", "--skip", "C07"}, &out)
	for _, want := range []string{"## Privilege escalation paths (7)", "| CRITICAL | R02 |", "fix: "} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("markdown lacks %q", want)
		}
	}
}

func TestConfigFileAndJUnit(t *testing.T) {
	var out bytes.Buffer
	run([]string{"analyze", "testdata/demo.json", "--format", "json", "--checks", "W03"}, &out)
	var r struct {
		Findings []struct{ Fingerprint, Status string }
	}
	json.Unmarshal(out.Bytes(), &r)
	fp := ""
	for _, f := range r.Findings { // system components with hostPath are suppressed already; one finding is open
		if f.Status == "OPEN" {
			fp = f.Fingerprint
		}
	}
	if fp == "" {
		t.Fatalf("W03 on the demo: %+v", r.Findings)
	}
	cfg := filepath.Join(t.TempDir(), "k.yaml")
	os.WriteFile(cfg, []byte("checks: [W03]\nfailOn: critical\nignore:\n  - {fingerprint: "+fp+", reason: backup job accepted until Q2}\n"), 0o600)
	out.Reset()
	if code, err := run([]string{"analyze", "testdata/demo.json", "--config", cfg, "--format", "json"}, &out); code != 0 || err != nil {
		t.Fatalf("an ignored finding must not fail the run: exit %d, %v", code, err)
	}
	if strings.Contains(out.String(), `"status": "OPEN"`) {
		t.Errorf("ignored finding is still OPEN: %s", out.String())
	}
	// The command line wins over the file.
	out.Reset()
	if code, _ := run([]string{"analyze", "testdata/demo.json", "--config", cfg, "--checks", "R02", "--format", "json"}, &out); code != 1 {
		t.Errorf("--checks R02 with failOn critical from the file: exit %d, want 1", code)
	}
	for _, bad := range []string{"ignore:\n  - {fingerprint: abc}\n", "remote: 10.0.0.1\n"} {
		os.WriteFile(cfg, []byte(bad), 0o600)
		if code, _ := run([]string{"analyze", "testdata/demo.json", "--config", cfg}, &out); code != 2 {
			t.Errorf("config %q accepted (exit %d)", bad, code)
		}
	}

	out.Reset()
	run([]string{"analyze", "testdata/demo.json", "--format", "junit", "--skip", "C07"}, &out)
	var suite struct {
		Tests    int `xml:"tests,attr"`
		Failures int `xml:"failures,attr"`
	}
	if err := xml.Unmarshal(out.Bytes(), &suite); err != nil || suite.Failures == 0 || suite.Tests < suite.Failures {
		t.Errorf("junit: %v %+v", err, suite)
	}
}

// -o is written only after the command succeeds: a failed run keeps the previous report, and a
// report can be its own baseline.
func TestOutputFileSurvivesFailureAndBaseline(t *testing.T) {
	rep := filepath.Join(t.TempDir(), "report.json")
	var out bytes.Buffer
	if code, err := run([]string{"analyze", "testdata/demo.json", "--format", "json", "--skip", "C07", "-o", rep}, &out); code != 0 || err != nil {
		t.Fatalf("code=%d err=%v", code, err)
	}
	first, _ := os.ReadFile(rep)
	if code, _ := run([]string{"analyze", "testdata/missing.json", "-o", rep}, &out); code != 2 {
		t.Fatalf("missing snapshot: code=%d", code)
	}
	if kept, _ := os.ReadFile(rep); len(first) == 0 || !bytes.Equal(kept, first) {
		t.Fatal("a failed run changed the report")
	}
	fresh := filepath.Join(t.TempDir(), "new.json")
	if code, _ := run([]string{"analyze", "testdata/missing.json", "-o", fresh}, &out); code != 2 {
		t.Fatalf("missing snapshot: code=%d", code)
	}
	if _, err := os.Stat(fresh); err == nil {
		t.Error("a failed run left a new, empty report")
	}
	// A path that cannot be written is refused before the snapshot is even read.
	_, err := run([]string{"analyze", "testdata/missing.json", "-o", filepath.Join(t.TempDir(), "no-such-dir", "r.json")}, &out)
	if err == nil || !strings.Contains(err.Error(), "no-such-dir") {
		t.Errorf("unwritable -o: %v", err)
	}
	if code, err := run([]string{"analyze", "testdata/demo.json", "--format", "json", "--skip", "C07", "--baseline", rep, "--fail-on", "low", "-o", rep}, &out); code != 0 || err != nil {
		t.Fatalf("report as its own baseline: code=%d err=%v", code, err)
	}
	if again, _ := os.ReadFile(rep); !bytes.Contains(again, []byte("SUPPRESSED")) {
		t.Error("the report was not rewritten with the baseline applied")
	}
}
