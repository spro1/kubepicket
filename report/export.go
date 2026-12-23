package report

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"html/template"
	"io"
	"strings"

	"github.com/spro1/kubepicket/check"
	"github.com/spro1/kubepicket/graph"
)

// SARIF writes OPEN findings as SARIF 2.1.0. Cluster objects have no file, so each gets a
// stable pseudo-path (k8s/<kind>/<ns>/<name>) that code scanning UIs can group by.
func (r *Report) SARIF(w io.Writer, toolVersion string) error {
	type msg struct {
		Text string `json:"text"`
	}
	type rule struct {
		ID               string            `json:"id"`
		ShortDescription msg               `json:"shortDescription"`
		Help             msg               `json:"help"`
		Properties       map[string]string `json:"properties"`
	}
	type result struct {
		RuleID              string            `json:"ruleId"`
		Level               string            `json:"level"`
		Message             msg               `json:"message"`
		Locations           []any             `json:"locations"`
		PartialFingerprints map[string]string `json:"partialFingerprints"`
	}
	level := map[string]string{"critical": "error", "high": "error", "medium": "warning", "low": "note"}
	score := map[string]string{"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "2.0"} // GitHub buckets by security-severity
	rules, results, seen := []rule{}, []result{}, map[string]bool{}
	for _, f := range r.Findings {
		if f.Status != check.Open {
			continue
		}
		if !seen[f.Check] {
			seen[f.Check] = true
			rules = append(rules, rule{f.Check, msg{f.Title}, msg{f.Remediation}, map[string]string{"security-severity": score[f.Severity]}})
		}
		text := f.Title + ": " + f.Subject
		if f.Resource != "" {
			text += " (" + f.Resource + ")"
		}
		if len(f.Paths) > 0 {
			text += " paths " + strings.Join(f.Paths, ", ")
		}
		results = append(results, result{f.Check, level[f.Severity], msg{text + ". " + f.Evidence},
			[]any{map[string]any{"physicalLocation": map[string]any{"artifactLocation": map[string]string{"uri": "k8s/" + strings.ReplaceAll(f.Subject, " ", "_")}}}},
			map[string]string{"kubepicket/v1": f.Fingerprint}})
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", " ")
	return enc.Encode(map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
		"runs": []any{map[string]any{
			"tool":    map[string]any{"driver": map[string]any{"name": "kubepicket", "version": toolVersion, "rules": rules}},
			"results": results}}})
}

func id(s string) string { return fmt.Sprintf("%q", s) }

// Mermaid draws the reported paths as one flowchart.
func (r *Report) Mermaid(w io.Writer) {
	fmt.Fprintln(w, "flowchart LR")
	r.edges(func(n int, from, to, via string) {
		fmt.Fprintf(w, "  n%d[%s]\n", n, id(r.Label(to)))
		if from != "" {
			fmt.Fprintf(w, "  %s -->|%s| n%d\n", from, id(via), n)
		}
	})
}

// DOT draws the reported paths for Graphviz.
func (r *Report) DOT(w io.Writer) {
	fmt.Fprintln(w, "digraph kubepicket {\n  rankdir=LR; node [shape=box];")
	r.edges(func(n int, from, to, via string) {
		fmt.Fprintf(w, "  n%d [label=%s];\n", n, id(r.Label(to)))
		if from != "" {
			fmt.Fprintf(w, "  %s -> n%d [label=%s];\n", from, n, id(via))
		}
	})
	fmt.Fprintln(w, "}")
}

// edges walks every path once, numbering each distinct node. from is "" when to is a new start node.
func (r *Report) edges(emit func(n int, from, to, via string)) {
	nodes, drawn := map[string]int{}, map[string]bool{}
	num := func(node string) (int, bool) {
		n, ok := nodes[node]
		if !ok {
			n = len(nodes)
			nodes[node] = n
		}
		return n, !ok
	}
	for _, p := range r.Paths {
		for _, e := range p.Edges {
			if n, fresh := num(e.From); fresh {
				emit(n, "", e.From, "")
			}
			from, _ := num(e.From)
			to, fresh := num(e.To)
			if key := fmt.Sprint(from, ">", to, e.Type); !drawn[key] || fresh {
				drawn[key] = true
				via := e.Type
				if e.Check != "" {
					via += " " + e.Check
				}
				emit(to, fmt.Sprintf("n%d", from), e.To, via)
			}
		}
	}
}

// A path is a straight chain, so the report needs no graph layout and no external script or style.
const page = `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>kubepicket · {{.Cluster.Context}}</title>
<style>
body{font:15px/1.5 system-ui,sans-serif;max-width:60rem;margin:2rem auto;padding:0 1rem;color:#1a1a1a;background:#fff}
h1{font-size:1.4rem}h2{font-size:1.1rem;margin-top:2rem;border-bottom:1px solid #ccc}h3{font-size:1rem}
table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:.35rem .5rem;border-bottom:1px solid #e5e5e5;vertical-align:top}
ol.path{list-style:none;padding:0;margin:.3rem 0 1rem}ol.path li{padding:.15rem 0 .15rem 1rem;border-left:3px solid #999}
.via{color:#555;font-size:.85em}.mark{margin:.1rem 0;font-size:.9em;color:#555}h3{margin-bottom:.2rem}code{font-size:.85em;word-break:break-all}
.sev{font-weight:600;white-space:nowrap}.critical{color:#a40000}.high{color:#b34700}.medium{color:#6b5900}.low,.unknown{color:#444}
@media(prefers-color-scheme:dark){body{background:#161616;color:#e8e8e8}th,td{border-color:#333}.via,.mark{color:#aaa}
.critical{color:#ff8a80}.high{color:#ffb074}.medium{color:#e6d36a}.low,.unknown{color:#bbb}}
</style></head><body>
<h1>{{t "kubepicket report: %s" .Cluster.Context}}</h1>
<p>{{.Cluster.Version}} · {{t "nodes"}} {{.Cluster.Nodes}} · {{t "pods"}} {{.Cluster.Pods}} · {{.Cluster.Mode}} · {{.Cluster.CollectedAt.Format "2006-01-02 15:04 UTC"}} · {{t "read-only"}}</p>
<p>Critical {{index .Summary "critical"}} · High {{index .Summary "high"}} · Medium {{index .Summary "medium"}} · Low {{index .Summary "low"}} · Unknown {{index .Summary "unknown"}} · {{t "suppressed"}} {{index .Summary "suppressed"}}</p>
<h2>{{t "Privilege escalation paths"}} ({{len .Paths}}{{if .Hidden}}, {{t "hidden system paths"}} {{.Hidden}}{{end}})</h2>
{{range .Paths}}<h3>{{.ID}} {{label .From}} → {{label .Target}} ({{t "%d steps" (len .Edges)}})</h3>
{{range marks .}}<p class="mark">{{.}}</p>{{end}}<ol class="path"><li>{{label .From}}</li>{{range .Edges}}<li><span class="via">{{.Type}}{{if .Check}} ({{.Check}}){{end}} →</span> {{label .To}}</li>{{end}}</ol>
{{else}}<p>{{t "none"}}</p>{{end}}
{{if .Chokes}}<h2>{{t "Cut here first"}}</h2>
<table><tr><th>{{t "Object"}}</th><th>{{t "Paths with no other route"}}</th><th>{{t "Fix"}}</th></tr>
{{range .Chokes}}<tr><td>{{label .Cause}}</td><td>{{.Blocks}}</td><td>{{hint .Cause}}</td></tr>{{end}}</table>{{end}}
<h2>{{t "Findings"}}</h2>
<table><tr><th>{{t "Severity"}}</th><th>{{t "Check"}}</th><th>{{t "Subject and evidence"}}</th><th>{{t "Remediation and reproduction"}}</th></tr>
{{range .Findings}}{{if ne .Status "SUPPRESSED"}}<tr>
<td class="sev {{if eq .Status "UNKNOWN"}}unknown{{else}}{{.Severity}}{{end}}">{{if eq .Status "UNKNOWN"}}UNKNOWN{{else}}{{upper .Severity}}{{end}}</td>
<td>{{.Check}}<br>{{range .Paths}}{{.}} {{end}}</td>
<td><strong>{{.Title}}</strong><br>{{label .Subject}}{{if .AddOn}} ({{t "add-on: %s" .AddOn}}){{end}}{{if .Resource}} ← {{label .Resource}}{{end}}<br><code>{{.Evidence}}</code></td>
<td>{{.Remediation}}{{if .Reproduce}}<br><code>{{.Reproduce}}</code>{{end}}</td></tr>{{end}}{{end}}</table>
{{if .Requests}}<h2>{{t "Network probes sent"}} ({{len .Requests}})</h2>
<table>{{range .Requests}}<tr><td>{{.Level}}</td><td>{{.Method}}</td><td><code>{{.URL}}</code></td><td>{{.Status}}</td></tr>{{end}}</table>{{end}}
</body></html>
`

// HTML writes a single self-contained page: no script, no network request.
// marks are what a reader should know about where a path starts, for the formats that put them on one line.
func (r *Report) marks(p graph.Path) (out []string) {
	if len(p.Exposed) > 0 {
		out = append(out, r.t("reachable from outside the cluster: %s", strings.Join(p.Exposed, ", ")))
	}
	if p.AddOn != "" {
		out = append(out, r.t("add-on: %s", p.AddOn))
	}
	if len(p.Vulnerable) > 0 {
		out = append(out, r.t("runs a version with known vulnerabilities: %s", strings.Join(p.Vulnerable, ", ")))
	}
	if p.Verified != "" {
		out = append(out, r.t("permissions checked with the API server: %s", p.Verified))
	}
	return out
}

func (r *Report) HTML(w io.Writer) error {
	tpl, err := template.New("r").Funcs(template.FuncMap{"label": r.Label, "hint": r.hint, "upper": strings.ToUpper, "t": r.t, "marks": r.marks}).Parse(page)
	if err != nil {
		return err
	}
	return tpl.Execute(w, r)
}

// Markdown writes a report that reads well in a pull request, an issue or a wiki page.
func (r *Report) Markdown(w io.Writer, minSeverity string) {
	c := r.Cluster
	cell := func(s string) string { return strings.ReplaceAll(strings.ReplaceAll(s, "|", "\\|"), "\n", " ") }
	fmt.Fprintf(w, "# kubepicket: %s\n\n", c.Context)
	fmt.Fprintln(w, r.t("Cluster %s (%s, %d nodes, %d pods)  ·  %s mode  ·  read-only", c.Context, c.Version, c.Nodes, c.Pods, c.Mode))
	if r.Findings != nil {
		fmt.Fprintln(w, "\n"+r.t("Summary   Critical %d   High %d   Medium %d   Low %d   Unknown %d   (suppressed %d)",
			r.Summary["critical"], r.Summary["high"], r.Summary["medium"], r.Summary["low"], r.Summary["unknown"], r.Summary["suppressed"]))
	}
	fmt.Fprintf(w, "\n## %s (%d)\n\n", r.t("Privilege escalation paths"), len(r.Paths))
	for _, p := range r.Paths {
		fmt.Fprintf(w, "- **%s** %s → **%s**", p.ID, cell(r.Label(p.From)), r.Label(p.Target))
		for _, m := range r.marks(p) {
			fmt.Fprintf(w, " · %s", m)
		}
		fmt.Fprintln(w)
		for _, e := range p.Edges {
			via := e.Type
			if e.Check != "" {
				via += " (" + e.Check + ")"
			}
			fmt.Fprintf(w, "  - `%s` → %s\n", via, cell(r.Label(e.To)))
		}
	}
	if len(r.Chokes) > 0 {
		fmt.Fprintf(w, "\n## %s\n\n", r.t("Cut here first  (paths left with no other route once this is fixed)"))
		for i, ch := range r.Chokes {
			fmt.Fprintf(w, "%d. **%s** (%s): %s\n", i+1, cell(r.Label(ch.Cause)), r.t("paths blocked: %d", ch.Blocks), r.hint(ch.Cause))
		}
	}
	if r.Findings == nil {
		return
	}
	fmt.Fprintf(w, "\n## %s\n\n| | ID | %s | | |\n| --- | --- | --- | --- | --- |\n", r.t("Findings"), r.t("Findings"))
	groups, _ := r.grouped(minSeverity)
	for _, f := range groups {
		sev, fix := strings.ToUpper(f.Severity), r.t("fix: %s", f.Remediation)
		if f.Status == check.Unknown {
			sev, fix = "UNKNOWN", ""
		}
		subject := r.subjects(f)
		if f.Resource != "" {
			subject += " ← " + r.Label(f.Resource)
		}
		fmt.Fprintf(w, "| %s | %s | %s<br>%s | %s<br>%s | %s |\n", sev, f.Check, cell(f.Title), cell(fix), cell(subject), cell(f.Evidence), strings.Join(f.Paths, " "))
	}
}

// JUnit writes one test case per check that produced a result: OPEN findings are failures,
// UNKNOWN ones are skipped. CI systems that do not read SARIF show this as a test report.
func (r *Report) JUnit(w io.Writer) error {
	type failure struct {
		Message string `xml:"message,attr"`
		Text    string `xml:",chardata"`
	}
	type testcase struct {
		Name      string    `xml:"name,attr"`
		Classname string    `xml:"classname,attr"`
		Failure   *failure  `xml:"failure,omitempty"`
		Skipped   *struct{} `xml:"skipped,omitempty"`
	}
	type suite struct {
		XMLName  xml.Name   `xml:"testsuite"`
		Name     string     `xml:"name,attr"`
		Tests    int        `xml:"tests,attr"`
		Failures int        `xml:"failures,attr"`
		Skipped  int        `xml:"skipped,attr"`
		Cases    []testcase `xml:"testcase"`
	}
	s := suite{Name: "kubepicket " + r.Cluster.Context}
	byCheck, order := map[string]*testcase{}, []string{}
	for _, f := range r.Findings {
		c := byCheck[f.Check]
		if c == nil {
			c = &testcase{Name: f.Check + " " + f.Title, Classname: "kubepicket." + f.Severity}
			byCheck[f.Check], order = c, append(order, f.Check)
		}
		switch f.Status {
		case check.Open:
			if c.Failure == nil {
				c.Failure = &failure{Message: f.Remediation}
			}
			c.Failure.Text += f.Subject + "  " + f.Evidence + "\n"
		case check.Unknown:
			c.Skipped = &struct{}{}
		}
	}
	for _, id := range order {
		c := *byCheck[id]
		if c.Failure != nil {
			c.Skipped = nil
			s.Failures++
		} else if c.Skipped != nil {
			s.Skipped++
		}
		s.Cases = append(s.Cases, c)
	}
	s.Tests = len(s.Cases)
	fmt.Fprint(w, xml.Header)
	enc := xml.NewEncoder(w)
	enc.Indent("", " ")
	return enc.Encode(s)
}
