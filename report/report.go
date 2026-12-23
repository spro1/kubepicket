// Package report renders findings and paths. It has no access to the cluster.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/spro1/kubepicket/check"
	"github.com/spro1/kubepicket/cve"
	"github.com/spro1/kubepicket/graph"
	"github.com/spro1/kubepicket/snapshot"
)

// SchemaVersion of the JSON report. Fields are only added within a version; see docs/schema.md.
const SchemaVersion = "1"

type Report struct {
	SchemaVersion string `json:"schemaVersion"`
	Cluster       struct {
		Context     string            `json:"context"`
		Mode        string            `json:"mode"`
		UID         string            `json:"uid"`
		Version     string            `json:"version"`
		Nodes       int               `json:"nodes"`
		Pods        int               `json:"pods"`
		CollectedAt time.Time         `json:"collectedAt"`
		Collected   map[string]string `json:"collected"`
	} `json:"cluster"`
	Summary  map[string]int     `json:"summary"` // severity of OPEN findings, plus unknown and suppressed
	Paths    []graph.Path       `json:"paths"`
	Hidden   int                `json:"hiddenSystemPaths"`
	Chokes   []graph.Choke      `json:"chokePoints"`
	Findings []check.Finding    `json:"findings"`
	Requests []snapshot.Request `json:"requests,omitempty"`                  // every probe sent outside the Kubernetes API
	Policies map[string]string  `json:"policyProtectedNamespaces,omitempty"` // namespace -> policy engine taken to deny node access there
}

func New(s *snapshot.Snapshot, findings []check.Finding, res graph.Result) *Report {
	r := &Report{SchemaVersion: SchemaVersion, Summary: map[string]int{}, Paths: res.Paths, Hidden: res.Hidden, Chokes: res.Chokes, Findings: findings}
	c := &r.Cluster
	c.Context, c.Mode, c.UID, c.Version, c.CollectedAt, c.Collected = s.Context, s.Mode, s.ClusterUID, s.ClusterVersion, s.CollectedAt, s.Collected
	c.Nodes, r.Requests = len(s.Nodes), s.Requests
	for _, n := range s.Nodes {
		// Pod mode does not know its node's name; merged with a snapshot that does, the placeholder is not one more node.
		if strings.HasPrefix(n.Name, "(") && len(s.Nodes) > 1 {
			c.Nodes--
		}
	}
	for _, w := range s.Workloads {
		c.Pods += len(w.Pods)
	}
	for _, n := range s.Namespaces {
		if n.PodPolicy != "" {
			if r.Policies == nil {
				r.Policies = map[string]string{}
			}
			r.Policies[n.Name] = n.PodPolicy
		}
	}
	// A finding belongs to a path when the object it names is what creates one of the path's edges.
	byCause := map[string][]string{}
	for _, p := range res.Paths {
		for _, e := range p.Edges {
			if l := byCause[e.Cause]; e.Cause != "" && (len(l) == 0 || l[len(l)-1] != p.ID) {
				byCause[e.Cause] = append(l, p.ID)
			}
		}
	}
	// Well-known add-ons, by image: their workloads and the service accounts those run as.
	addOn := map[string]string{}
	for _, w := range s.Workloads {
		for _, img := range w.Images {
			if name := cve.AddOn(img); name != "" {
				addOn[w.Ref], addOn["ServiceAccount/"+w.ServiceAccount] = name, name
				break
			}
		}
	}
	for i := range r.Paths {
		r.Paths[i].AddOn = addOn[r.Paths[i].From]
	}
	for i := range findings {
		f := &findings[i]
		f.AddOn = addOn[f.Subject]
		switch f.Status {
		case check.Open:
			r.Summary[f.Severity]++
		case check.Unknown:
			r.Summary["unknown"]++
		case check.Suppressed:
			r.Summary["suppressed"]++
		}
		f.Paths = byCause[f.Resource]
		if f.Resource != f.Subject {
			for _, id := range byCause[f.Subject] {
				if !slices.Contains(f.Paths, id) {
					f.Paths = append(f.Paths[:len(f.Paths):len(f.Paths)], id) // copy: byCause's slice is shared
				}
			}
		}
	}
	return r
}

// t formats report text; a string without arguments is taken literally.
func (r *Report) t(format string, a ...any) string {
	if len(a) == 0 {
		return format
	}
	return fmt.Sprintf(format, a...)
}

// Fails reports whether an OPEN finding at or above level exists (--fail-on).
func (r *Report) Fails(level string) bool {
	for _, f := range r.Findings {
		if f.Status == check.Open && check.Rank(f.Severity) >= check.Rank(level) {
			return true
		}
	}
	return false
}

func (r *Report) JSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", " ")
	return enc.Encode(r)
}

// Label makes a graph node ID readable.
func (r *Report) Label(id string) string {
	p := strings.SplitN(id, "/", 3)
	switch {
	case p[0] == "Target":
		return p[1]
	case id == "Group/system:authenticated":
		return r.t("%s (any authenticated user)", "Group system:authenticated")
	case p[0] == "Scope" && len(p) == 3:
		ns := r.t("namespace %s:", p[2])
		if p[2] == "*" {
			ns = r.t("all namespaces:")
		}
		switch p[1] {
		case "exec":
			return r.t("%s all pods", ns)
		case "runas":
			return r.t("%s all service accounts", ns)
		case "create":
			return r.t("%s create pods", ns)
		case "secrets":
			return r.t("%s secrets", ns)
		case "nodes":
			return r.t("any node")
		case "users":
			return r.t("any user")
		case "groups":
			return r.t("any group")
		}
	}
	return strings.Replace(id, "/", " ", 1)
}

func (r *Report) hint(cause string) string {
	switch strings.SplitN(cause, "/", 2)[0] {
	case "ClusterRoleBinding", "RoleBinding", "Binding":
		return r.t("remove the binding or reduce the role's permissions")
	case "Namespace":
		return r.t("enforce pod-security baseline or stricter")
	case "Endpoint":
		return r.t("block it at the firewall and turn off anonymous access")
	case "Secret":
		return r.t("delete the long-lived token Secret")
	case "Component":
		return r.t("turn off anonymous auth and remove AlwaysAllow from authorization-mode")
	}
	return r.t("remove privileged, host namespaces, hostPath and added capabilities")
}

// Table prints the terminal report. minSeverity filters findings; maxPaths limits path detail.
func (r *Report) Table(w io.Writer, minSeverity string, maxPaths int) {
	c := r.Cluster
	fmt.Fprintln(w, r.t("Cluster %s (%s, %d nodes, %d pods)  ·  %s mode  ·  read-only", c.Context, c.Version, c.Nodes, c.Pods, c.Mode))
	if n := len(r.Requests); n > 0 {
		fmt.Fprintln(w, r.t("%d network probes were sent (full list: requests in --format json)", n))
	}
	if n := len(r.Policies); n > 0 {
		fmt.Fprintln(w, r.t("%d namespaces are taken as protected by policy engine rules (read heuristically; --ignore-policies for the strict view)", n))
	}
	if r.Findings != nil {
		fmt.Fprintln(w, "\n"+r.t("Summary   Critical %d   High %d   Medium %d   Low %d   Unknown %d   (suppressed %d)",
			r.Summary["critical"], r.Summary["high"], r.Summary["medium"], r.Summary["low"], r.Summary["unknown"], r.Summary["suppressed"]))
	}
	serious, addOns := 0, 0
	for _, f := range r.Findings {
		if f.Status == check.Open && check.Rank(f.Severity) >= check.Rank("high") {
			serious++
			if f.AddOn != "" {
				addOns++
			}
		}
	}
	if addOns > 0 {
		fmt.Fprintln(w, r.t("          %d of the %d critical and high findings belong to well-known add-ons; the other %d are your own", addOns, serious, serious-addOns))
	}
	fmt.Fprint(w, "\n"+r.t("Privilege escalation paths  (%d", len(r.Paths)))
	if r.Hidden > 0 {
		fmt.Fprint(w, r.t(", %d starting from system components hidden: --all", r.Hidden))
	}
	fmt.Fprintln(w, ")")
	for i, p := range r.Paths {
		if i == maxPaths {
			fmt.Fprintln(w, r.t("  ... %d more: --format json", len(r.Paths)-i))
			break
		}
		fmt.Fprintf(w, "  %s  %s → %s  (%s)  %s\n", p.ID, r.Label(p.From), r.Label(p.Target), r.t("%d steps", len(p.Edges)), p.Fingerprint)
		if len(p.Exposed) > 0 {
			fmt.Fprintln(w, "      "+r.t("reachable from outside the cluster: %s", strings.Join(p.Exposed, ", ")))
		}
		if p.AddOn != "" {
			fmt.Fprintln(w, "      "+r.t("starts at a well-known add-on (%s): its rights are often by design, so harden the add-on rather than expect them gone", p.AddOn))
		}
		if len(p.Vulnerable) > 0 {
			fmt.Fprintln(w, "      "+r.t("runs a version with known vulnerabilities: %s", strings.Join(p.Vulnerable, ", ")))
		}
		if p.Verified != "" {
			fmt.Fprintln(w, "      "+r.t("permissions checked with the API server: %s", p.Verified))
		}
		for _, e := range p.Edges {
			via := e.Type
			if e.Check != "" {
				via += " (" + e.Check + ")"
			}
			fmt.Fprintf(w, "      ─ %-22s → %s\n", via, r.Label(e.To))
		}
	}
	if len(r.Chokes) > 0 {
		fmt.Fprintln(w, "\n"+r.t("Cut here first  (paths left with no other route once this is fixed)"))
		for i, ch := range r.Chokes {
			fmt.Fprintf(w, "  %d. %s  (%s)  %s\n", i+1, r.Label(ch.Cause), r.t("paths blocked: %d", ch.Blocks), r.hint(ch.Cause))
		}
	}
	if r.Findings == nil { // paths command
		return
	}
	groups, total := r.grouped(minSeverity)
	fmt.Fprint(w, "\n"+r.t("Findings"))
	if total > len(groups) {
		fmt.Fprint(w, r.t("  (%d, shown as %d: subjects holding the same role are listed together)", total, len(groups)))
	}
	fmt.Fprintln(w)
	shown := 0
	for _, f := range groups {
		shown++
		sev := strings.ToUpper(f.Severity)
		if f.Status == check.Unknown {
			sev = "UNKNOWN"
		}
		fmt.Fprintf(w, "  %-8s  %-4s  %s\n", sev, f.Check, f.Title)
		fmt.Fprintf(w, "                  %s", r.subjects(f))
		if f.Resource != "" {
			fmt.Fprintf(w, "  ←  %s", r.Label(f.Resource))
		}
		if len(f.Paths) > 0 {
			fmt.Fprintf(w, "  [%s]", strings.Join(f.Paths, " "))
		}
		fmt.Fprintf(w, "\n                  %s\n", f.Evidence)
		if f.Status == check.Open {
			fmt.Fprintf(w, "                  %s\n", r.t("fix: %s", f.Remediation))
		}
	}
	if shown == 0 {
		fmt.Fprintln(w, "  "+r.t("none"))
	}
	fmt.Fprintln(w, "\n"+r.t("Reproduce commands: --format json   ·   About a check: kubepicket explain <ID>"))
}

// group is one printed finding: several subjects when they hold the same role and so share check and evidence.
type group struct {
	check.Finding
	Subjects []string
}

// grouped returns the findings to print, merged where only the subject differs, and how many findings they stand for.
// JSON, SARIF and baselines keep one finding per subject: fingerprints must stay stable.
func (r *Report) grouped(minSeverity string) (out []group, total int) {
	at := map[string]int{}
	for _, f := range r.Findings {
		if f.Status == check.Suppressed || (f.Status == check.Open && check.Rank(f.Severity) < check.Rank(minSeverity)) {
			continue
		}
		total++
		key := f.Status + "|" + f.Check + "|" + f.Evidence
		i, seen := at[key]
		if !seen || f.Status != check.Open {
			at[key] = len(out)
			out = append(out, group{f, []string{f.Subject}})
			continue
		}
		g := &out[i]
		g.Subjects, g.Resource = append(g.Subjects, f.Subject), "" // the bindings differ per subject
		for _, p := range f.Paths {
			if !slices.Contains(g.Paths, p) {
				g.Paths = append(g.Paths[:len(g.Paths):len(g.Paths)], p)
			}
		}
	}
	return out, total
}

// subjects names up to three subjects of a group and counts the rest.
func (r *Report) subjects(g group) string {
	if len(g.Subjects) == 1 {
		if g.AddOn != "" {
			return r.Label(g.Subject) + r.t("  (add-on: %s)", g.AddOn)
		}
		return r.Label(g.Subject)
	}
	var names []string
	for _, s := range g.Subjects[:min(3, len(g.Subjects))] {
		names = append(names, r.Label(s))
	}
	s := r.t("%d subjects: %s", len(g.Subjects), strings.Join(names, ", "))
	if n := len(g.Subjects) - len(names); n > 0 {
		s += r.t(" and %d more (--format json)", n)
	}
	return s
}

// Diff is what changed between two analyses of one cluster.
type Diff struct {
	NewFindings      []check.Finding `json:"newFindings"`
	ResolvedFindings []check.Finding `json:"resolvedFindings"`
	NewPaths         []graph.Path    `json:"newPaths"`
	ResolvedPaths    []graph.Path    `json:"resolvedPaths"`
}

// Compare matches OPEN findings and paths by fingerprint, which is stable across runs.
func Compare(old, cur *Report) *Diff {
	d := &Diff{NewFindings: []check.Finding{}, ResolvedFindings: []check.Finding{}, NewPaths: []graph.Path{}, ResolvedPaths: []graph.Path{}}
	open := func(r *Report) map[string]check.Finding {
		m := map[string]check.Finding{}
		for _, f := range r.Findings {
			if f.Status == check.Open {
				m[f.Fingerprint] = f
			}
		}
		return m
	}
	was, is := open(old), open(cur)
	for _, f := range cur.Findings {
		if _, ok := was[f.Fingerprint]; !ok && f.Status == check.Open {
			d.NewFindings = append(d.NewFindings, f)
		}
	}
	for _, f := range old.Findings {
		if _, ok := is[f.Fingerprint]; !ok && f.Status == check.Open {
			d.ResolvedFindings = append(d.ResolvedFindings, f)
		}
	}
	paths := func(r *Report) map[string]bool {
		m := map[string]bool{}
		for _, p := range r.Paths {
			m[p.Fingerprint] = true
		}
		return m
	}
	wasP, isP := paths(old), paths(cur)
	for _, p := range cur.Paths {
		if !wasP[p.Fingerprint] {
			d.NewPaths = append(d.NewPaths, p)
		}
	}
	for _, p := range old.Paths {
		if !isP[p.Fingerprint] {
			d.ResolvedPaths = append(d.ResolvedPaths, p)
		}
	}
	return d
}

// Fails reports whether the diff introduced an OPEN finding at or above level.
func (d *Diff) Fails(level string) bool {
	for _, f := range d.NewFindings {
		if check.Rank(f.Severity) >= check.Rank(level) {
			return true
		}
	}
	return false
}

// Table prints a diff using r's language and labels.
func (r *Report) DiffTable(w io.Writer, d *Diff) {
	findings := func(title, sign string, l []check.Finding) {
		fmt.Fprintln(w, r.t(title, len(l)))
		for _, f := range l {
			fmt.Fprintf(w, "  %s %-8s  %-4s  %s  %s\n", sign, strings.ToUpper(f.Severity), f.Check, r.Label(f.Subject), f.Title)
		}
	}
	paths := func(title, sign string, l []graph.Path) {
		fmt.Fprintln(w, r.t(title, len(l)))
		for _, p := range l {
			fmt.Fprintf(w, "  %s %s → %s  (%s)\n", sign, r.Label(p.From), r.Label(p.Target), r.t("%d steps", len(p.Edges)))
		}
	}
	findings("New findings (%d)", "+", d.NewFindings)
	findings("Resolved findings (%d)", "-", d.ResolvedFindings)
	paths("New paths (%d)", "+", d.NewPaths)
	paths("Resolved paths (%d)", "-", d.ResolvedPaths)
}
