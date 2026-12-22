// cvegen builds cve/cves.json: the official Kubernetes CVE feed lists the IDs, cve.org supplies
// the affected version ranges and severity the feed does not carry. Run at release time:
//
//	go run ./hack/cvegen > cve/cves.json
package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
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
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", " ")
	enc.Encode(out)
}
