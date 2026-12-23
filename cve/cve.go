// Package cve matches component versions against known vulnerabilities: Kubernetes itself by the
// cluster and kubelet versions, add-ons by the version in their image tag. The data file is built
// at release time (hack/cvegen) from the official Kubernetes CVE feed, cve.org version ranges and
// OSV advisories, and is embedded: a scan never fetches anything.
package cve

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/spro1/kubepicket/snapshot"
)

//go:embed cves.json
var embedded []byte

type Data struct {
	Generated time.Time `json:"generated"`
	Records   []Record  `json:"records"`
}

type Record struct {
	ID       string  `json:"id"`
	Summary  string  `json:"summary"`
	Severity string  `json:"severity"`
	URL      string  `json:"url"`
	Product  string  `json:"product"` // kubernetes | kube-apiserver | kubelet | ...
	Ranges   []Range `json:"ranges"`
}

// Range is [From, To) or, when Inclusive, [From, To]. To "*" is unbounded, To "" means exactly From.
type Range struct {
	From      string `json:"from"`
	To        string `json:"to"`
	Inclusive bool   `json:"inclusive,omitempty"`
}

// Load reads path, or the embedded data when path is empty.
func Load(path string) (*Data, error) {
	b := embedded
	if path != "" {
		var err error
		if b, err = os.ReadFile(path); err != nil {
			return nil, err
		}
	}
	var d Data
	if err := json.Unmarshal(b, &d); err != nil {
		return nil, fmt.Errorf("cve data: %w", err)
	}
	return &d, nil
}

var semver = regexp.MustCompile(`^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?`)

// parse keeps major.minor.patch and drops distribution suffixes (+k3s1, -gke.100, -eks-abc).
func parse(v string) ([3]int, bool) {
	m := semver.FindStringSubmatch(v)
	if m == nil {
		return [3]int{}, false
	}
	var out [3]int
	for i := range out {
		out[i], _ = strconv.Atoi(m[i+1])
	}
	return out, true
}

func cmp(a, b [3]int) int {
	for i := range a {
		if a[i] != b[i] {
			if a[i] < b[i] {
				return -1
			}
			return 1
		}
	}
	return 0
}

func (r Range) contains(v [3]int) bool {
	from, ok := parse(r.From)
	if !ok || cmp(v, from) < 0 {
		return false
	}
	switch r.To {
	case "*":
		return true
	case "":
		return cmp(v, from) == 0
	}
	to, ok := parse(r.To)
	if !ok {
		return false
	}
	c := cmp(v, to)
	return c < 0 || (r.Inclusive && c == 0)
}

// Match returns the CVEs that affect the cluster. Records about the kubelet are judged by each
// node's kubelet version; everything else by the API server's version. kubelets may be empty
// (pod and remote mode do not know the nodes), in which case the cluster version stands in.
func (d *Data) Match(version string, kubelets []string) []snapshot.CVE {
	if len(kubelets) == 0 {
		kubelets = []string{version}
	}
	var out []snapshot.CVE
	for _, r := range d.Records {
		if !strings.HasPrefix(r.Product, "kube") { // an add-on: judged by its image tag in MatchImages
			continue
		}
		versions := []string{version}
		switch r.Product {
		case "kubelet", "kube-proxy":
			versions = kubelets
		case "kubernetes": // the record does not say which component
			versions = append(versions, kubelets...)
		}
		seen := map[string]bool{}
		for _, ver := range versions {
			v, ok := parse(ver)
			if !ok || seen[ver] {
				continue
			}
			seen[ver] = true
			for _, rg := range r.Ranges {
				if rg.contains(v) {
					fixed := rg.To
					if rg.Inclusive || fixed == "*" {
						fixed = ""
					}
					out = append(out, snapshot.CVE{ID: r.ID, Component: r.Product, Version: ver, Severity: r.Severity,
						Summary: r.Summary, FixedIn: fixed, URL: r.URL})
					break
				}
			}
		}
	}
	return out
}
