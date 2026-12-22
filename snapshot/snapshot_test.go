package snapshot

import "testing"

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
