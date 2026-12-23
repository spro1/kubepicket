package report

import (
	"strings"
	"testing"

	"github.com/spro1/kubepicket/check"
	"github.com/spro1/kubepicket/graph"
	"github.com/spro1/kubepicket/snapshot"
)

func TestGroupedMergesSubjectsOfOneRole(t *testing.T) {
	f := func(status, id, subject, evidence string, paths ...string) check.Finding {
		return check.Finding{Check: id, Severity: "high", Status: status, Subject: subject, Resource: "RoleBinding/" + subject, Evidence: evidence, Paths: paths}
	}
	r := &Report{Findings: []check.Finding{
		f(check.Open, "R05", "ServiceAccount/a/one", "ClusterRole/x cluster", "P-001"),
		f(check.Open, "R06", "ServiceAccount/a/one", "ClusterRole/x cluster"),
		f(check.Open, "R05", "ServiceAccount/a/two", "ClusterRole/x cluster", "P-001", "P-002"),
		f(check.Open, "R05", "ServiceAccount/a/three", "ClusterRole/y cluster"),
		f(check.Suppressed, "R05", "ServiceAccount/kube-system/s", "ClusterRole/x cluster"),
		f(check.Unknown, "C12", "etcd", "collection etcd: absent"),
		f(check.Unknown, "C12", "etcd2", "collection etcd: absent"),
	}}
	g, total := r.grouped("low")
	if total != 6 || len(g) != 5 {
		t.Fatalf("total %d groups %d, want 6 and 5: %+v", total, len(g), g)
	}
	if len(g[0].Subjects) != 2 || g[0].Resource != "" || len(g[0].Paths) != 2 {
		t.Errorf("same check and role must merge, with paths united: %+v", g[0])
	}
	if len(r.Findings[0].Paths) != 1 {
		t.Errorf("grouping must not change the findings themselves")
	}
}

func TestAddOnLabel(t *testing.T) {
	s := &snapshot.Snapshot{Workloads: []snapshot.Workload{
		{Ref: "Deployment/velero/velero", Namespace: "velero", ServiceAccount: "velero/velero-server", Images: []string{"registry.example/velero/velero:v1.16.1"}},
		{Ref: "Deployment/shop/web", Namespace: "shop", ServiceAccount: "shop/default", Images: []string{"registry.example/shop/web:1.0.0"}},
	}}
	r := New(s, []check.Finding{
		{Check: "R01", Status: check.Open, Severity: "high", Subject: "ServiceAccount/velero/velero-server"},
		{Check: "R01", Status: check.Open, Severity: "high", Subject: "ServiceAccount/shop/default"},
	}, graph.Result{Paths: []graph.Path{{From: "Deployment/velero/velero"}, {From: "Deployment/shop/web"}}})
	if r.Findings[0].AddOn != "velero" || r.Findings[1].AddOn != "" || r.Paths[0].AddOn != "velero" || r.Paths[1].AddOn != "" {
		t.Errorf("findings %q %q paths %q %q", r.Findings[0].AddOn, r.Findings[1].AddOn, r.Paths[0].AddOn, r.Paths[1].AddOn)
	}
}

// Every format that lists paths must say the same about where a path starts.
func TestPathMarksInHTMLAndMarkdown(t *testing.T) {
	r := New(&snapshot.Snapshot{}, nil, graph.Result{Paths: []graph.Path{{ID: "P-001", From: "Deployment/shop/web", Target: graph.ClusterAdmin,
		Exposed: []string{"Service/shop/web"}, Vulnerable: []string{"argo-cd@v3.4.4"}, Verified: "confirmed"}}})
	var html, md strings.Builder
	if err := r.HTML(&html); err != nil {
		t.Fatal(err)
	}
	r.Markdown(&md, "low")
	for _, want := range []string{"reachable from outside the cluster: Service/shop/web", "argo-cd@v3.4.4", "confirmed"} {
		if !strings.Contains(html.String(), want) || !strings.Contains(md.String(), want) {
			t.Errorf("%q missing: html %v, markdown %v", want, strings.Contains(html.String(), want), strings.Contains(md.String(), want))
		}
	}
}
