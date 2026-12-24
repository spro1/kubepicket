package cve

import (
	"testing"

	"github.com/spro1/kubepicket/snapshot"
)

func TestComponent(t *testing.T) {
	for image, want := range map[string][2]string{
		"quay.io/cilium/cilium:v1.15.3@sha256:abc":          {"cilium", "v1.15.3"},
		"registry.example:5000/mirror/cilium/cilium:1.15.3": {"cilium", "1.15.3"},
		"registry.k8s.io/etcd:3.5.15-0":                     {"etcd", "3.5.15-0"},
		"traefik:v3.1.0":                                    {"traefik", "v3.1.0"},
		"quay.io/cilium/cilium:latest":                      {},
		"traefik:3":                                         {},
		"traefik:v2.11":                                     {},
		"grafana/grafana:20240115":                          {},
		"quay.io/cilium/cilium@sha256:abc":                  {},
		"registry.example:5000/cilium/cilium":               {},
		"example.com/team/my-cilium/cilium-like:1.0.0":      {},
	} {
		if name, ver := Component(image); name != want[0] || ver != want[1] {
			t.Errorf("%s: %q %q, want %v", image, name, ver, want)
		}
	}
}

func TestMatchImages(t *testing.T) {
	d := &Data{Records: []Record{
		{ID: "CVE-1", Product: "cilium", Severity: "medium", Ranges: []Range{{From: "1.15.0", To: "1.15.4"}}},
		{ID: "CVE-2", Product: "cilium", Severity: "high", Ranges: []Range{{From: "0.0.0", To: "1.16.0"}}},
		{ID: "CVE-3", Product: "cilium", Severity: "critical", Ranges: []Range{{From: "1.16.0", To: "*"}}},
		{ID: "CVE-4", Product: "kube-apiserver", Severity: "critical", Ranges: []Range{{From: "1.0.0", To: "*"}}},
	}}
	ws := []snapshot.Workload{
		{Ref: "DaemonSet/kube-system/cilium", Images: []string{"quay.io/cilium/cilium:v1.15.3", "quay.io/cilium/cilium:v1.15.3"}},
		{Ref: "Deployment/kube-system/cilium-operator", Images: []string{"quay.io/cilium/operator-generic:v1.15.3"}},
		{Ref: "Deployment/shop/web", Images: []string{"nginx:1.27.0"}},
	}
	got := d.MatchImages(ws)
	if len(got) != 1 || got[0].ID != "cilium@v1.15.3" || len(got[0].IDs) != 2 || got[0].Severity != "high" || len(got[0].Workloads) != 2 {
		t.Fatalf("%+v", got)
	}
	// An add-on record must never be judged by the Kubernetes version.
	if m := d.Match("v1.15.3", nil); len(m) != 1 || m[0].ID != "CVE-4" {
		t.Errorf("Match mixed add-on records in: %+v", m)
	}
}
