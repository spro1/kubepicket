package snapshot

import (
	"os"
	"testing"
)

func TestSystemBinding(t *testing.T) {
	for name, want := range map[string]bool{
		"system:node-proxier": true, "kubeadm:cluster-admins": true, "helm-kube-system-traefik": true,
		"k3s-cloud-controller-manager": true, "eks:addon-manager": false,
		"ops-admin": false, "ci-deploy": false, "my-eks:thing": false, "cluster-admin-binding": false,
	} {
		if SystemBinding(name) != want {
			t.Errorf("SystemBinding(%q) = %v", name, !want)
		}
	}
	if !SystemNamespace("kube-system") || SystemNamespace("default") {
		t.Error("SystemNamespace")
	}
}

// A report has the same schemaVersion as a snapshot; loading one must fail instead of analysing an empty cluster.
func TestLoadRejectsReport(t *testing.T) {
	p := t.TempDir() + "/report.json"
	if err := os.WriteFile(p, []byte(`{"schemaVersion":"1","findings":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(p); err == nil {
		t.Error("a report was accepted as a snapshot")
	}
}
