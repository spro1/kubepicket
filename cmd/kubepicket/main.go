// kubepicket finds what is open in a Kubernetes cluster and shows how it leads to cluster-admin.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"runtime/debug"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"sigs.k8s.io/yaml"

	"github.com/spro1/kubepicket/check"
	"github.com/spro1/kubepicket/checks"
	"github.com/spro1/kubepicket/collect"
	"github.com/spro1/kubepicket/cve"
	"github.com/spro1/kubepicket/graph"
	"github.com/spro1/kubepicket/report"
	"github.com/spro1/kubepicket/snapshot"
)

// version is set by the release build (-ldflags "-X main.version=...").
var version = "dev"

const usage = `kubepicket - find what is open in a Kubernetes cluster and how it leads to cluster-admin (read-only)

  kubepicket scan                        collect from the current kubeconfig context, check, report
  kubepicket scan --pod                  from inside a pod: where can an attacker go from here
  kubepicket scan --remote <host|CIDR>   from outside, without credentials (--active to confirm)
  kubepicket collect -o snap.json        save a snapshot only
  kubepicket analyze a.json [b.json]     analyze saved snapshots offline; several viewpoints merge into one graph
  kubepicket diff old.json new.json      what changed between two snapshots
  kubepicket paths --from <subject> [--to <target>] [snap.json]
  kubepicket images [snap.json]          container images in use; --format json writes a CycloneDX inventory for an image scanner
  kubepicket checks                      list checks
  kubepicket explain <check-id>          what a check looks for, why it matters and how to fix it
  kubepicket version

Flags: kubepicket <command> -h
Use only on clusters you own or are authorized to test.
`

func main() {
	code, err := run(os.Args[1:], os.Stdout)
	if err != nil {
		fmt.Fprintln(os.Stderr, "kubepicket:", err)
	}
	os.Exit(code)
}

type options struct {
	kubeconfig, kctx, remote, namespaces, baseline, cveFeed, from, to, assume string
	format, output, severity, failOn                                          string
	only                                                                      []string        // --namespace
	ignore                                                                    map[string]bool // fingerprints accepted in the config file
	secrets, pod, active, yes, all, nodeConfigz, ignorePolicies, verify       bool
	checks, allChecks                                                         []*check.Check // those selected by --checks and --skip, and every check loaded
}

// run returns the exit code: 0 ok, 1 --fail-on matched, 2 error.
func run(args []string, out io.Writer) (exit int, err error) {
	if len(args) == 0 {
		fmt.Fprint(out, usage)
		return 2, nil
	}
	cmd := args[0]
	var o options
	fs := flag.NewFlagSet("kubepicket "+cmd, flag.ContinueOnError)
	fs.StringVar(&o.kubeconfig, "kubeconfig", "", "path to kubeconfig (default: KUBECONFIG or ~/.kube/config)")
	fs.StringVar(&o.kctx, "context", "", "kubeconfig context (default: current context)")
	fs.BoolVar(&o.secrets, "include-secrets", false, "collect metadata of service account token Secrets (needs list secrets; values are never requested)")
	fs.BoolVar(&o.nodeConfigz, "node-configz", false, "read each kubelet's live configuration (needs get on nodes/proxy, which the minimal ClusterRole does not grant)")
	fs.BoolVar(&o.pod, "pod", false, "pod mode: assume this pod is compromised")
	fs.StringVar(&o.namespaces, "namespaces", "", "--pod: extra namespaces to review permissions in (comma separated); a pod usually cannot list namespaces")
	fs.StringVar(&o.remote, "remote", "", "remote mode: hosts or CIDRs to look at without credentials (comma separated)")
	fs.BoolVar(&o.active, "active", false, "active validation: send one unauthenticated read to each endpoint found (experimental)")
	fs.BoolVar(&o.yes, "yes", false, "skip the --remote authorization question")
	fs.StringVar(&o.baseline, "baseline", "", "earlier JSON report; findings in it are reported as SUPPRESSED")
	fs.StringVar(&o.cveFeed, "cve-feed", "", "CVE data file to use instead of the embedded one (see hack/cvegen)")
	fs.BoolVar(&o.verify, "verify", false, "ask the API server to confirm the permissions behind each path (sends SubjectAccessReview requests; nothing is stored)")
	fs.BoolVar(&o.ignorePolicies, "ignore-policies", false, "judge namespaces by Pod Security Admission only, as if Kyverno, Gatekeeper and ValidatingAdmissionPolicy policies were absent")
	fs.BoolVar(&o.all, "all", false, "also show paths that start from system components")
	fs.StringVar(&o.from, "from", "", "paths: start subject (e.g. ServiceAccount/ci/ci-bot)")
	fs.StringVar(&o.assume, "assume-fixed", "", "show the paths left if these objects were fixed (comma separated, as named under \"Cut here first\": ClusterRoleBinding/name, Deployment/ns/name, ...)")
	fs.StringVar(&o.to, "to", "", "paths: target cluster-admin|node-root|all-secrets")
	nsFilter := fs.String("namespace", "", "report only findings and paths of these namespaces (comma separated); cluster-scoped findings are left out")
	fs.StringVar(&o.format, "format", "table", "output format: table|json|markdown|sarif|junit|html|mermaid|dot")
	fs.StringVar(&o.output, "o", "", "output file (default: stdout)")
	fs.StringVar(&o.severity, "severity", "low", "show findings at or above: low|medium|high|critical")
	fs.StringVar(&o.failOn, "fail-on", "", "exit 1 if an OPEN finding at or above this severity exists")
	only := fs.String("checks", "", "check IDs to run (comma separated)")
	skip := fs.String("skip", "", "check IDs to skip (comma separated)")
	checksDir := fs.String("checks-dir", "", "directory with additional check YAML files")

	config := fs.String("config", "", "settings file (default: .kubepicket.yaml in the current directory, if present)")
	if err := o.config(fs, args[1:]); err != nil {
		return 2, err
	}

	// flag stops at the first positional argument; keep parsing so flags may follow it.
	var pos []string
	for rest := args[1:]; ; {
		if err := fs.Parse(rest); err != nil {
			return 2, nil
		}
		if fs.NArg() == 0 {
			break
		}
		pos, rest = append(pos, fs.Arg(0)), fs.Args()[1:]
	}
	_ = config // read by o.config before parsing, so the command line overrides the file
	for _, n := range strings.Split(*nsFilter, ",") {
		if n = strings.TrimSpace(n); n != "" {
			o.only = append(o.only, n)
		}
	}
	if !slices.Contains([]string{"table", "json", "sarif", "junit", "html", "mermaid", "dot", "markdown"}, o.format) { // before anything is collected
		return 2, fmt.Errorf("unknown format %q (table|json|markdown|sarif|junit|html|mermaid|dot)", o.format)
	}
	for _, lvl := range []string{o.severity, o.failOn} {
		if lvl != "" && check.Rank(lvl) < 0 {
			return 2, fmt.Errorf("unknown severity %q", lvl)
		}
	}

	if o.allChecks, err = check.Load(checks.FS); err != nil {
		return 2, err
	}
	if *checksDir != "" {
		extra, err := check.Load(os.DirFS(*checksDir))
		if err != nil {
			return 2, err
		}
		have := map[string]bool{}
		for _, c := range o.allChecks {
			have[c.ID] = true
		}
		for _, c := range extra {
			if have[c.ID] {
				return 2, fmt.Errorf("%s: check ID %s is already taken by a built-in check", *checksDir, c.ID)
			}
			o.allChecks = append(o.allChecks, c)
		}
	}
	for _, c := range o.allChecks {
		if (*only == "" || listed(*only, c.ID)) && !listed(*skip, c.ID) {
			o.checks = append(o.checks, c)
		}
	}

	w := out
	if o.output != "" && cmd != "collect" {
		// The file is written only once the command has succeeded: a failed run leaves the previous
		// report alone, and --baseline may name the very file being replaced.
		// Opened (not truncated) now, so a path that cannot be written fails before a long scan.
		_, statErr := os.Stat(o.output)
		f, oerr := os.OpenFile(o.output, os.O_WRONLY|os.O_CREATE, 0o600)
		if oerr != nil {
			return 2, oerr
		}
		f.Close()
		var buf bytes.Buffer
		w = &buf
		defer func() {
			if err == nil && exit != 2 {
				if werr := os.WriteFile(o.output, buf.Bytes(), 0o600); werr != nil {
					exit, err = 2, werr
				}
			} else if statErr != nil { // the probe above created it: a failed run leaves no empty report
				os.Remove(o.output)
			}
		}()
	}

	switch cmd {
	case "version":
		// A "go install" build has no -ldflags; the module version it was built from says the same thing.
		if bi, ok := debug.ReadBuildInfo(); ok && version == "dev" && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
			version = strings.TrimPrefix(bi.Main.Version, "v")
		}
		fmt.Fprintln(out, version)
		return 0, nil
	case "checks":
		return o.listChecks(w)
	case "explain":
		return o.explain(w, pos)
	case "collect":
		return o.save()
	case "diff":
		return o.diff(w, pos)
	case "images":
		s, err := o.load(pos)
		if err != nil {
			return 2, err
		}
		err = images(s, o.format == "json", w)
		return code(err), err
	case "analyze":
		if len(pos) == 0 {
			return 2, fmt.Errorf("analyze needs a snapshot file")
		}
	case "paths":
		if o.from == "" && o.to == "" {
			return 2, fmt.Errorf("paths needs --from <subject> or --to <target>")
		}
	case "scan":
		pos = nil
	default:
		fmt.Fprint(out, usage)
		return 2, fmt.Errorf("unknown command %q", cmd)
	}
	return o.report(cmd, pos, w)
}

// listChecks is "kubepicket checks".
func (o *options) listChecks(w io.Writer) (int, error) {
	if o.format == "markdown" { // the check reference in docs/ is generated from this
		fmt.Fprintln(w, "| ID | Severity | Input | Check | Remediation | OWASP |\n| --- | --- | --- | --- | --- | --- |")
	}
	for _, c := range o.checks {
		if o.format == "markdown" {
			fmt.Fprintf(w, "| %s | %s | `%s` | %s | %s | %s |\n", c.ID, c.Severity, c.Input, c.Title, c.Remediation, strings.Join(c.Owasp, " "))
		} else {
			fmt.Fprintf(w, "%-5s %-9s %-11s %s\n", c.ID, c.Severity, c.Input, c.Title)
		}
	}
	return 0, nil
}

// explain is "kubepicket explain <check-id>".
func (o *options) explain(w io.Writer, pos []string) (int, error) {
	for _, c := range o.allChecks {
		if len(pos) == 1 && strings.EqualFold(c.ID, pos[0]) {
			fmt.Fprintf(w, "%s  %s  [%s]\n\n", c.ID, c.Title, c.Severity)
			fmt.Fprintf(w, "%-12s %s\n%-12s %s\n%-12s %s\n", "Fix", c.Remediation,
				"Looks at", c.Input, "Rule (CEL)", strings.TrimSpace(c.Match))
			fmt.Fprintf(w, "%-12s OWASP Kubernetes Top 10 %s · %s\n", "Mapping", strings.Join(c.Owasp, " "), strings.Join(c.Mitre, ", "))
			for _, ref := range c.References {
				fmt.Fprintf(w, "%-12s %s\n", "Reference", ref)
			}
			return 0, nil
		}
	}
	return 2, fmt.Errorf("explain needs a check ID (see: kubepicket checks)")
}

// save is "kubepicket collect -o <file>".
func (o *options) save() (int, error) {
	if o.output == "" {
		return 2, fmt.Errorf("collect needs -o <file>")
	}
	s, err := o.collect()
	if err != nil {
		return 2, err
	}
	if err := snapshot.Save(o.output, s); err != nil {
		return 2, err
	}
	fmt.Fprintf(os.Stderr, "warning: a snapshot describes the cluster's permission structure. Saved with mode 0600: %s\n", o.output)
	return 0, nil
}

// diff is "kubepicket diff old.json new.json".
func (o *options) diff(w io.Writer, pos []string) (int, error) {
	if len(pos) != 2 {
		return 2, fmt.Errorf("diff needs two snapshot files: old new")
	}
	var reps [2]*report.Report
	for i, f := range pos {
		s, err := snapshot.Load(f)
		if err != nil {
			return 2, err
		}
		if reps[i], err = o.analyze(s); err != nil {
			return 2, err
		}
	}
	d := report.Compare(reps[0], reps[1])
	var err error
	if o.format == "json" {
		enc := json.NewEncoder(w)
		enc.SetIndent("", " ")
		err = enc.Encode(d)
	} else {
		reps[1].DiffTable(w, d)
	}
	if err == nil && o.failOn != "" && d.Fails(o.failOn) {
		return 1, nil
	}
	return code(err), err
}

// report is scan, analyze and paths: load or collect, analyze, render.
func (o *options) report(cmd string, pos []string, w io.Writer) (int, error) {
	s, err := o.load(pos)
	if err != nil {
		return 2, err
	}
	r, err := o.analyze(s)
	if err != nil {
		return 2, err
	}
	if o.verify {
		if len(pos) > 0 || o.pod || o.remote != "" {
			return 2, fmt.Errorf("--verify needs a live kubeconfig scan")
		}
		if err := o.verifyPaths(s, r); err != nil {
			return 2, err
		}
	}
	if cmd == "paths" {
		r.Findings = nil
	}
	if err := render(r, o.format, w, o.severity); err != nil {
		return 2, err
	}
	if o.failOn != "" && r.Fails(o.failOn) {
		return 1, nil
	}
	return 0, nil
}

// verifyPaths marks each path whose RBAC steps the API server confirms or denies.
func (o *options) verifyPaths(s *snapshot.Snapshot, r *report.Report) error {
	behind := func(e *graph.Edge) (l []snapshot.Grant) {
		for _, g := range s.Grants {
			if g.Binding == e.Cause && g.Subject == e.From {
				l = append(l, g)
			}
		}
		return l
	}
	var ask []snapshot.Grant
	seen := map[string]bool{}
	for _, p := range r.Paths {
		for _, e := range p.Edges {
			if k := e.From + "|" + e.Cause; !seen[k] {
				seen[k] = true
				ask = append(ask, behind(e)...)
			}
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	denied, err := collect.Verify(ctx, o.kubeconfig, o.kctx, ask)
	if err != nil {
		return err
	}
	for i := range r.Paths {
		for _, e := range r.Paths[i].Edges {
			if what, no := denied[e.From+"|"+e.Cause]; no {
				r.Paths[i].Verified = "denied: " + strings.TrimPrefix(e.From, "ServiceAccount/") + " may not " + what
				break
			} else if len(behind(e)) > 0 {
				r.Paths[i].Verified = "confirmed"
			}
		}
	}
	return nil
}

// images lists every container image in use with the add-on it was recognised as. As JSON it is a
// CycloneDX document of container components: an inventory to hand to an image scanner, not a
// package-level SBOM, which needs the image contents kubepicket never pulls.
func images(s *snapshot.Snapshot, cyclonedx bool, w io.Writer) error {
	users := map[string]int{}
	for _, wl := range s.Workloads {
		for _, img := range wl.Images {
			users[img]++
		}
	}
	names := slices.Sorted(maps.Keys(users))
	if !cyclonedx {
		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "IMAGE\tWORKLOADS\tADD-ON")
		for _, img := range names {
			name, ver := cve.Component(img)
			fmt.Fprintf(tw, "%s\t%d\t%s\n", img, users[img], strings.TrimSpace(name+" "+ver))
		}
		return tw.Flush()
	}
	type property struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	}
	type component struct {
		Type       string     `json:"type"`
		Name       string     `json:"name"`
		Version    string     `json:"version,omitempty"`
		Properties []property `json:"properties"`
	}
	comps := []component{}
	for _, img := range names {
		repo, tag, digest := cve.ParseImage(img)
		if digest != "" {
			tag = digest
		}
		comps = append(comps, component{"container", repo, tag, []property{{"kubepicket:image", img}, {"kubepicket:workloads", fmt.Sprint(users[img])}}})
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", " ")
	return enc.Encode(map[string]any{"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
		"metadata":   map[string]any{"timestamp": s.CollectedAt.Format(time.RFC3339), "component": map[string]string{"type": "platform", "name": s.Context, "version": s.ClusterVersion}},
		"components": comps})
}

// load reads the given snapshot files, or the cluster when there are none.
// Several snapshots of one cluster (kubeconfig, pod, remote) become one graph.
func (o *options) load(files []string) (*snapshot.Snapshot, error) {
	if len(files) == 0 {
		return o.collect()
	}
	var snaps []*snapshot.Snapshot
	for _, f := range files {
		one, err := snapshot.Load(f)
		if err != nil {
			return nil, err
		}
		snaps = append(snaps, one)
	}
	if len(snaps) == 1 {
		return snaps[0], nil
	}
	return snapshot.Merge(snaps...)
}

func render(r *report.Report, format string, w io.Writer, severity string) error {
	switch format {
	case "json":
		return r.JSON(w)
	case "table":
		r.Table(w, severity, 10)
	case "markdown":
		r.Markdown(w, severity)
	case "sarif":
		return r.SARIF(w, version)
	case "junit":
		return r.JUnit(w)
	case "html":
		return r.HTML(w)
	case "mermaid":
		r.Mermaid(w)
	case "dot":
		r.DOT(w)
	}
	return nil
}

// config applies a settings file as flag defaults. Only settings that shape the report are
// accepted: a file found in the working directory must not be able to choose scan targets.
func (o *options) config(fs *flag.FlagSet, args []string) error {
	path, explicit := ".kubepicket.yaml", false
	for i, a := range args {
		if v, ok := strings.CutPrefix(strings.TrimLeft(a, "-"), "config="); ok && strings.HasPrefix(a, "-") {
			path, explicit = v, true
		} else if (a == "--config" || a == "-config") && i+1 < len(args) {
			path, explicit = args[i+1], true
		}
	}
	b, err := os.ReadFile(path)
	if err != nil {
		if explicit {
			return err
		}
		return nil
	}
	var cfg struct {
		Checks    []string `json:"checks"`
		Skip      []string `json:"skip"`
		Namespace []string `json:"namespace"`
		Severity  string   `json:"severity"`
		FailOn    string   `json:"failOn"`
		Ignore    []struct {
			Fingerprint string `json:"fingerprint"`
			Reason      string `json:"reason"`
		} `json:"ignore"`
	}
	if err := yaml.UnmarshalStrict(b, &cfg); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	for name, v := range map[string]string{"checks": strings.Join(cfg.Checks, ","), "skip": strings.Join(cfg.Skip, ","),
		"namespace": strings.Join(cfg.Namespace, ","), "severity": cfg.Severity, "fail-on": cfg.FailOn} {
		if v != "" {
			fs.Set(name, v)
		}
	}
	o.ignore = map[string]bool{}
	for _, ig := range cfg.Ignore {
		if ig.Fingerprint == "" || ig.Reason == "" { // an exception nobody can explain later is not accepted
			return fmt.Errorf("%s: every ignore entry needs a fingerprint and a reason", path)
		}
		o.ignore[ig.Fingerprint] = true
	}
	return nil
}

func code(err error) int {
	if err != nil {
		return 2
	}
	return 0
}

// collect reads the cluster from the viewpoint the flags select.
func (o *options) collect() (*snapshot.Snapshot, error) {
	var s *snapshot.Snapshot
	var err error
	switch ctx := context.Background(); {
	case o.remote != "":
		var hosts []string
		if hosts, err = collect.Expand(strings.Split(o.remote, ",")); err != nil {
			return nil, err
		}
		if !o.yes && !o.confirm(hosts) {
			return nil, fmt.Errorf("cancelled")
		}
		s = collect.Remote(ctx, hosts, o.active)
	case o.pod:
		s, err = collect.Pod(ctx, o.active, strings.Split(o.namespaces, ","))
	default:
		s, err = collect.Kubeconfig(ctx, o.kubeconfig, o.kctx, o.secrets, o.nodeConfigz)
	}
	if err != nil {
		return nil, err
	}
	s.ToolVersion = version
	return s, nil
}

// analyze runs everything that does not touch the cluster: CVE matching, checks, graph.
func (o *options) analyze(s *snapshot.Snapshot) (*report.Report, error) {
	if st, tried := s.Collected["grants"]; s.Mode == "kubeconfig" && tried && st != snapshot.OK {
		return nil, fmt.Errorf("cannot read RBAC (%s). The permissions in deploy/clusterrole.yaml are required", st)
	}
	if s.ClusterVersion != "" { // matched now, not at collection time, so an old snapshot is judged by current CVE data
		data, err := cve.Load(o.cveFeed)
		if err != nil {
			return nil, err
		}
		if age := int(time.Since(data.Generated).Hours() / 24); age > 90 {
			fmt.Fprintf(os.Stderr, "warning: the embedded CVE data is %d days old; pass a newer file with --cve-feed\n", age)
		}
		var kubelets []string
		for _, n := range s.Nodes {
			if n.KubeletVersion != "" {
				kubelets = append(kubelets, n.KubeletVersion)
			}
		}
		s.CVEs, s.Collected["cves"] = append(data.Match(s.ClusterVersion, kubelets), data.MatchImages(s.Workloads)...), snapshot.OK
	}
	if o.ignorePolicies { // policies are recognised heuristically; this is the view that trusts none of them
		for i := range s.Namespaces {
			if n := &s.Namespaces[i]; n.PodPolicy != "" {
				n.PodPolicy, n.AllowsPrivileged = "", n.PSAEnforce == "" || n.PSAEnforce == "privileged"
			}
		}
	}
	known := map[string]bool{}
	if o.baseline != "" {
		b, err := os.ReadFile(o.baseline)
		if err != nil {
			return nil, err
		}
		var old report.Report
		if err := json.Unmarshal(b, &old); err != nil {
			return nil, fmt.Errorf("%s: %w", o.baseline, err)
		}
		for _, f := range old.Findings {
			known[f.Fingerprint] = true
		}
	}
	for fp := range o.ignore {
		known[fp] = true
	}
	findings, err := check.Run(o.checks, s, known, o.only)
	if err != nil {
		return nil, err
	}
	g := graph.Build(s)
	if len(o.only) > 0 { // footholds inside the chosen namespaces; where they lead is not limited
		g.Entries = slices.DeleteFunc(g.Entries, func(e graph.Entry) bool {
			p := strings.Split(e.Label, "/")
			return len(p) != 3 || !slices.Contains(o.only, p[1])
		})
	}
	var before *graph.Result
	if o.assume != "" {
		b, err := g.Analyze(o.from, o.to, o.all)
		if err != nil {
			return nil, err
		}
		before = &b
		for _, c := range strings.Split(o.assume, ",") {
			if !g.Remove(c) {
				return nil, fmt.Errorf("--assume-fixed: no path step depends on %q (use a name from \"Cut here first\" or a finding's subject)", c)
			}
		}
	}
	res, err := g.Analyze(o.from, o.to, o.all)
	if err != nil {
		return nil, err
	}
	if before != nil {
		// Counted per target: a subject that loses its route to cluster-admin may still reach a lesser
		// target, which the report only lists once the greater one is gone.
		note := "assuming fixed: " + o.assume + ". Paths"
		for _, t := range graph.Targets {
			n := func(l []graph.Path) (c int) {
				for _, p := range l {
					if p.Target == t {
						c++
					}
				}
				return c
			}
			note += fmt.Sprintf("  %s %d → %d", strings.TrimPrefix(t, "Target/"), n(before.Paths), n(res.Paths))
		}
		fmt.Fprintln(os.Stderr, note+".  Findings are listed as they are today.")
	}
	return report.New(s, findings, res), nil
}

// confirm states the scope and asks before any packet leaves: scanning hosts you do not own may be illegal.
func (o *options) confirm(hosts []string) bool {
	fmt.Fprintf(os.Stderr, "Connecting to ports %v on %d targets (%s ...).\n", collect.Ports, len(hosts), hosts[0])
	if o.active {
		fmt.Fprintln(os.Stderr, "--active: one unauthenticated read (GET) is sent to each open endpoint.")
	}
	fmt.Fprint(os.Stderr, "Do you own these targets or have permission to test them? [y/N] ")
	var answer string
	fmt.Fscanln(os.Stdin, &answer)
	return strings.EqualFold(answer, "y") || strings.EqualFold(answer, "yes")
}

func listed(csv, id string) bool {
	for _, x := range strings.Split(csv, ",") {
		if strings.EqualFold(strings.TrimSpace(x), id) {
			return true
		}
	}
	return false
}
