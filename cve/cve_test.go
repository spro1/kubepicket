package cve

import "testing"

func TestMatch(t *testing.T) {
	d := &Data{Records: []Record{
		{ID: "CVE-A", Severity: "high", Product: "kube-apiserver", Ranges: []Range{{From: "1.37.0", To: "1.37.4"}, {From: "1.36.0", To: "1.36.8"}}},
		{ID: "CVE-B", Severity: "medium", Product: "kubernetes", Ranges: []Range{{From: "v1.34.0", To: "v1.34.11", Inclusive: true}}},
		{ID: "CVE-C", Severity: "low", Product: "kubelet", Ranges: []Range{{From: "0", To: "*"}}},
		{ID: "CVE-D", Severity: "low", Product: "kubelet", Ranges: []Range{{From: "1.30.2"}}},
	}}
	for version, want := range map[string]string{
		"v1.37.0":          "CVE-A CVE-C",
		"v1.37.4":          "CVE-C",       // the fixed release itself is not affected
		"v1.36.7+k3s1":     "CVE-A CVE-C", // distribution suffixes do not hide the version
		"v1.34.11-gke.100": "CVE-B CVE-C", // inclusive upper bound
		"v1.34.12":         "CVE-C",
		"v1.30.2":          "CVE-C CVE-D", // a range without an end names one version
		"not-a-version":    "",
	} {
		got := ""
		for _, c := range d.Match(version, nil) {
			if got != "" {
				got += " "
			}
			got += c.ID
		}
		if got != want {
			t.Errorf("%s: %q, want %q", version, got, want)
		}
	}
	if f := d.Match("v1.37.0", nil)[0].FixedIn; f != "1.37.4" {
		t.Errorf("fixedIn = %q", f)
	}
	// A patched control plane with one old node: the kubelet CVE is reported for that node's version only.
	got := d.Match("v1.37.4", []string{"v1.37.4", "v1.30.2", "v1.30.2"})
	if len(got) != 3 || got[2].ID != "CVE-D" || got[2].Version != "v1.30.2" {
		t.Errorf("skewed kubelets: %+v", got)
	}
}

func TestEmbeddedDataLoads(t *testing.T) {
	d, err := Load("")
	if err != nil || len(d.Records) == 0 || d.Generated.IsZero() {
		t.Fatalf("embedded CVE data: %d records, err %v", len(d.Records), err)
	}
	for _, r := range d.Records {
		if r.ID == "" || r.Product == "" || len(r.Ranges) == 0 {
			t.Errorf("incomplete record %+v", r)
		}
	}
}
