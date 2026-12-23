package report

import (
	"testing"

	"github.com/spro1/kubepicket/check"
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
