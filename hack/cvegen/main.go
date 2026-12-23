// cvegen builds cve/cves.json: the official Kubernetes CVE feed lists the IDs, cve.org supplies
// the affected version ranges and severity the feed does not carry. Run at release time:
//
//	go run ./hack/cvegen > cve/cves.json
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/spro1/kubepicket/cve"
)

const feed = "https://kubernetes.io/docs/reference/issues-security/official-cve-feed/index.json"

// Only components that make up a cluster. Client libraries, ingress controllers and CSI drivers
// have their own versions, which a cluster scan does not know.
var core = map[string]bool{"kubernetes": true, "kube-apiserver": true, "kubelet": true,
	"kube-controller-manager": true, "kube-scheduler": true, "kube-proxy": true}

func get(url string, v any) error {
	c := http.Client{Timeout: 20 * time.Second}
	resp, err := c.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("%s: %s", url, resp.Status)
	}
	return json.NewDecoder(resp.Body).Decode(v)
}

// addon reads the advisories OSV holds for an add-on's Go modules. Only GitHub advisories are kept:
// they are written against release versions, while the Go vulnerability database uses module
// versions that for some projects are not the release number.
func addon(name string, modules []string) ([]cve.Record, error) {
	byID := map[string]cve.Record{}
	for _, mod := range modules {
		body, _ := json.Marshal(map[string]any{"package": map[string]string{"name": mod, "ecosystem": "Go"}})
		resp, err := (&http.Client{Timeout: 30 * time.Second}).Post("https://api.osv.dev/v1/query", "application/json", bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		var r struct {
			Vulns []struct {
				ID       string
				Aliases  []string
				Summary  string
				Affected []struct {
					Package struct{ Name string }
					Ranges  []struct {
						Type   string
						Events []struct{ Introduced, Fixed, Last_affected string }
					}
				}
				Database_specific struct{ Severity string }
			}
			Next_page_token string
		}
		err = json.NewDecoder(resp.Body).Decode(&r)
		resp.Body.Close()
		if err != nil || resp.StatusCode != 200 || r.Next_page_token != "" {
			return nil, fmt.Errorf("osv %s: status %s, paged %v, %v", mod, resp.Status, r.Next_page_token != "", err)
		}
		for _, v := range r.Vulns {
			if !strings.HasPrefix(v.ID, "GHSA-") {
				continue
			}
			rec := cve.Record{ID: v.ID, Summary: v.Summary, Product: name, URL: "https://osv.dev/vulnerability/" + v.ID,
				Severity: map[string]string{"LOW": "low", "MODERATE": "medium", "HIGH": "high", "CRITICAL": "critical"}[v.Database_specific.Severity]}
			if rec.Severity == "" {
				rec.Severity = "medium"
			}
			for _, a := range v.Aliases {
				if strings.HasPrefix(a, "CVE-") {
					rec.ID = a
				}
			}
			for _, a := range v.Affected {
				if a.Package.Name != mod {
					continue
				}
				for _, rg := range a.Ranges {
					if rg.Type != "SEMVER" && rg.Type != "ECOSYSTEM" {
						continue
					}
					cur := cve.Range{To: "*"}
					for _, e := range rg.Events {
						switch {
						case e.Introduced != "":
							cur = cve.Range{From: e.Introduced, To: "*"}
							if cur.From == "0" {
								cur.From = "0.0.0"
							}
						case e.Fixed != "":
							cur.To = e.Fixed
							rec.Ranges, cur = append(rec.Ranges, cur), cve.Range{}
						case e.Last_affected != "":
							cur.To, cur.Inclusive = e.Last_affected, true
							rec.Ranges, cur = append(rec.Ranges, cur), cve.Range{}
						}
					}
					if cur.From != "" {
						rec.Ranges = append(rec.Ranges, cur)
					}
				}
			}
			if old, dup := byID[rec.ID]; len(rec.Ranges) > 0 {
				if dup { // the same advisory listed under two module paths (v2, v3)
					rec.Ranges = append(old.Ranges, rec.Ranges...)
				}
				byID[rec.ID] = rec
			}
		}
	}
	out := make([]cve.Record, 0, len(byID))
	for _, r := range byID {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func main() {
	var f struct {
		Items []struct{ ID, Summary, URL string }
	}
	if err := get(feed, &f); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	out := cve.Data{Generated: time.Now().UTC().Truncate(time.Second)}
	skipped, missing := 0, 0
	for _, it := range f.Items {
		var rec struct {
			Containers struct {
				CNA struct {
					Affected []struct {
						Product  string
						Versions []struct{ Version, Status, LessThan, LessThanOrEqual string }
					}
					Metrics []map[string]json.RawMessage
				}
			}
		}
		if err := get("https://cveawg.mitre.org/api/cve/"+it.ID, &rec); err != nil {
			missing++ // reserved but not yet published: nothing to match against
			fmt.Fprintln(os.Stderr, "no record:", it.ID)
			continue
		}
		sev := "medium"
		for _, m := range rec.Containers.CNA.Metrics {
			for k, raw := range m {
				var s struct{ BaseSeverity string }
				if strings.HasPrefix(k, "cvss") && json.Unmarshal(raw, &s) == nil && s.BaseSeverity != "" {
					sev = strings.ToLower(s.BaseSeverity)
				}
			}
		}
		if sev == "none" {
			sev = "low"
		}
		matched := false
		for _, a := range rec.Containers.CNA.Affected {
			p := strings.ToLower(a.Product)
			if !core[p] {
				continue
			}
			r := cve.Record{ID: it.ID, Summary: it.Summary, Severity: sev, URL: it.URL, Product: p}
			for _, v := range a.Versions {
				if v.Status != "affected" {
					continue
				}
				rg := cve.Range{From: v.Version, To: v.LessThan}
				if v.LessThanOrEqual != "" {
					rg.To, rg.Inclusive = v.LessThanOrEqual, true
				}
				r.Ranges = append(r.Ranges, rg)
			}
			if len(r.Ranges) > 0 {
				out.Records, matched = append(out.Records, r), true
				break
			}
		}
		if !matched {
			skipped++
		}
	}
	fmt.Fprintf(os.Stderr, "%d feed items: %d cluster component records, %d other products, %d without a cve.org record\n",
		len(f.Items), len(out.Records), skipped, missing)
	for _, c := range cve.Components {
		recs, err := addon(c.Name, c.Modules)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Fprintf(os.Stderr, "%s: %d advisories\n", c.Name, len(recs))
		out.Records = append(out.Records, recs...)
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", " ")
	enc.Encode(out)
}
