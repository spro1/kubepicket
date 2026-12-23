// Package check evaluates YAML checks against a snapshot. It never touches the cluster.
package check

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io/fs"
	"reflect"
	"slices"
	"sort"
	"strings"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/ext"
	"sigs.k8s.io/yaml"

	"github.com/spro1/kubepicket/snapshot"
)

const (
	Open       = "OPEN"
	Unknown    = "UNKNOWN"    // the input collection could not be read
	Suppressed = "SUPPRESSED" // system default or present in the baseline
)

var Severities = []string{"low", "medium", "high", "critical"}

func Rank(sev string) int {
	for i, s := range Severities {
		if s == strings.ToLower(sev) {
			return i
		}
	}
	return -1
}

type Check struct {
	ID          string   `json:"id"`
	Title       string   `json:"title"`
	Severity    string   `json:"severity"`
	Input       string   `json:"input"`    // snapshot collection: grants|workloads|namespaces|apiserver|kubelet|secrets|services
	Requires    []string `json:"requires"` // other collections the verdict depends on
	Match       string   `json:"match"`    // CEL over `item`
	Aggregate   bool     `json:"aggregate"`
	Mitre       []string `json:"mitre"`
	Owasp       []string `json:"owasp"`
	Remediation string   `json:"remediation"`
	References  []string `json:"references"`
	Tests       struct {
		Match   []json.RawMessage `json:"match"`
		NoMatch []json.RawMessage `json:"nomatch"`
	} `json:"tests"`

	prg cel.Program
}

type Finding struct {
	Check       string   `json:"check"`
	Title       string   `json:"title"`
	Severity    string   `json:"severity"`
	Status      string   `json:"status"`
	Subject     string   `json:"subject"`
	Namespace   string   `json:"namespace,omitempty"` // "" for cluster-scoped objects and aggregated findings
	Resource    string   `json:"resource,omitempty"`
	Evidence    string   `json:"evidence"`
	Reproduce   string   `json:"reproduce,omitempty"`
	Remediation string   `json:"remediation"`
	Fingerprint string   `json:"fingerprint"`
	Paths       []string `json:"paths,omitempty"`
	AddOn       string   `json:"addOn,omitempty"` // the subject belongs to this well-known add-on (named by its image): broad rights are often by design
}

// inputs maps a collection name to its item type and accessor.
var inputs = map[string]struct {
	typ   reflect.Type
	items func(*snapshot.Snapshot) []any
}{
	"grants":     {reflect.TypeOf(snapshot.Grant{}), func(s *snapshot.Snapshot) []any { return anys(s.Grants) }},
	"workloads":  {reflect.TypeOf(snapshot.Workload{}), func(s *snapshot.Snapshot) []any { return anys(s.Workloads) }},
	"namespaces": {reflect.TypeOf(snapshot.Namespace{}), func(s *snapshot.Snapshot) []any { return anys(s.Namespaces) }},
	"apiserver":  {reflect.TypeOf(snapshot.Component{}), func(s *snapshot.Snapshot) []any { return component(s, "kube-apiserver") }},
	"kubelet":    {reflect.TypeOf(snapshot.Component{}), func(s *snapshot.Snapshot) []any { return component(s, "kubelet") }},
	"etcd":       {reflect.TypeOf(snapshot.Component{}), func(s *snapshot.Snapshot) []any { return component(s, "etcd") }},
	"endpoints":  {reflect.TypeOf(snapshot.Endpoint{}), func(s *snapshot.Snapshot) []any { return anys(s.Endpoints) }},
	"cves":       {reflect.TypeOf(snapshot.CVE{}), func(s *snapshot.Snapshot) []any { return anys(s.CVEs) }},
	"services":   {reflect.TypeOf(snapshot.Service{}), func(s *snapshot.Snapshot) []any { return anys(s.Services) }},
	"secrets":    {reflect.TypeOf(snapshot.Secret{}), func(s *snapshot.Snapshot) []any { return anys(s.Secrets) }},
}

func component(s *snapshot.Snapshot, name string) []any {
	var out []any
	for _, c := range s.Components {
		if c.Name == name {
			out = append(out, c)
		}
	}
	return out
}

func anys[T any](l []T) []any {
	out := make([]any, len(l))
	for i := range l {
		out[i] = l[i]
	}
	return out
}

// Load parses and type-checks every *.yaml in fsys. A field typo in `match` fails here, not at scan time.
func Load(fsys fs.FS) ([]*Check, error) {
	files, err := fs.Glob(fsys, "*.yaml")
	if err != nil {
		return nil, err
	}
	var out []*Check
	for _, f := range files {
		b, err := fs.ReadFile(fsys, f)
		if err != nil {
			return nil, err
		}
		c := &Check{}
		if err := yaml.UnmarshalStrict(b, c); err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		in, ok := inputs[c.Input]
		if !ok || c.ID == "" || c.Title == "" || Rank(c.Severity) < 0 || c.Remediation == "" {
			return nil, fmt.Errorf("%s: id, title, severity, remediation and a known input are required", f)
		}
		env, err := cel.NewEnv(ext.NativeTypes(in.typ, ext.ParseStructTag("json")),
			cel.Variable("item", cel.ObjectType("snapshot."+in.typ.Name())))
		if err != nil {
			return nil, err
		}
		ast, iss := env.Compile(c.Match)
		if iss.Err() != nil {
			return nil, fmt.Errorf("%s: match: %w", f, iss.Err())
		}
		if ast.OutputType() != cel.BoolType {
			return nil, fmt.Errorf("%s: match must be a bool expression", f)
		}
		// Checks may come from outside contributors: bound what one evaluation can cost.
		if c.prg, err = env.Program(ast, cel.CostLimit(100000)); err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// Decode turns a fixture into the item type of c's input.
func (c *Check) Decode(raw json.RawMessage) (any, error) {
	v := reflect.New(inputs[c.Input].typ)
	if err := json.Unmarshal(raw, v.Interface()); err != nil {
		return nil, err
	}
	return v.Elem().Interface(), nil
}

func (c *Check) Eval(item any) (bool, error) {
	v, _, err := c.prg.Eval(map[string]any{"item": item})
	if err != nil {
		return false, fmt.Errorf("%s: %w", c.ID, err)
	}
	return v.Value().(bool), nil
}

// Run evaluates checks. Fingerprints in baseline are reported as SUPPRESSED.
// namespaces, when given, limits the result to objects in those namespaces; cluster-scoped objects are left out.
func Run(checks []*Check, s *snapshot.Snapshot, baseline map[string]bool, namespaces []string) ([]Finding, error) {
	var out []Finding
	seen := map[string]bool{}
	for _, c := range checks {
		base := Finding{Check: c.ID, Title: c.Title, Severity: c.Severity, Remediation: c.Remediation}
		unknown := false
		for _, coll := range append([]string{c.Input}, c.Requires...) {
			st, tried := s.Collected[coll]
			if len(namespaces) > 0 && st != snapshot.OK { // a namespace view does not report on what the cluster hides
				unknown = true
				break
			}
			if !tried { // this viewpoint does not look at that collection at all: the check does not apply
				unknown = true
				break
			}
			if st != snapshot.OK {
				f := base
				f.Status, f.Subject, f.Evidence = Unknown, coll, "collection "+coll+": "+st
				f.Fingerprint = fingerprint(c.ID, f.Subject, "")
				out = append(out, f)
				unknown = true
				break
			}
		}
		if unknown {
			continue
		}
		var agg, aggSystem []string
		for _, item := range inputs[c.Input].items(s) {
			ok, err := c.Eval(item)
			if err != nil {
				return nil, err
			}
			if !ok {
				continue
			}
			f := base
			var system bool
			f.Subject, f.Namespace, f.Resource, f.Evidence, f.Reproduce, system = describe(item)
			if len(namespaces) > 0 && !slices.Contains(namespaces, f.Namespace) {
				continue
			}
			if cv, ok := item.(snapshot.CVE); ok { // a CVE carries its own severity
				f.Severity = cv.Severity
			}
			if c.Aggregate {
				if system {
					aggSystem = append(aggSystem, f.Subject)
				} else {
					agg = append(agg, f.Subject)
				}
				continue
			}
			f.Fingerprint = fingerprint(c.ID, f.Subject, f.Resource)
			if seen[f.Fingerprint] { // several rules of one role matched: one finding is enough
				continue
			}
			seen[f.Fingerprint] = true
			f.Status = Open
			if system || baseline[f.Fingerprint] {
				f.Status = Suppressed
			}
			out = append(out, f)
		}
		if len(agg) > 0 {
			f := base
			f.Subject = fmt.Sprintf("%d %s", len(agg), c.Input)
			f.Evidence = strings.Join(agg, ", ")
			if len(aggSystem) > 0 {
				f.Evidence += fmt.Sprintf(" (+%d system)", len(aggSystem))
			}
			f.Fingerprint = fingerprint(c.ID, c.Input, "")
			f.Status = Open
			if baseline[f.Fingerprint] {
				f.Status = Suppressed
			}
			out = append(out, f)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return Rank(out[i].Severity) > Rank(out[j].Severity) })
	return out, nil
}

func fingerprint(parts ...string) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(strings.Join(parts, "|"))))[:12]
}

func describe(item any) (subject, namespace, resource, evidence, reproduce string, system bool) {
	switch v := item.(type) {
	case snapshot.Grant:
		scope := "cluster"
		ns := ""
		if v.Namespace != "" {
			scope, ns = "ns="+v.Namespace, " -n "+v.Namespace
		}
		as := strings.TrimPrefix(v.Subject, "User/")
		if p := strings.Split(v.Subject, "/"); p[0] == "ServiceAccount" && len(p) == 3 {
			as = "system:serviceaccount:" + p[1] + ":" + p[2]
		} else if p[0] == "Group" {
			as = "x --as-group=" + strings.TrimPrefix(v.Subject, "Group/")
		}
		return v.Subject, v.Namespace, v.Binding, fmt.Sprintf("%s %s verbs=%v resources=%v", v.Role, scope, v.Verbs, v.Resources),
			"kubectl auth can-i --list --as=" + as + ns, v.System
	case snapshot.Workload:
		var ev []string
		for k, on := range map[string]bool{"privileged": v.Privileged, "hostPID": v.HostPID, "hostNetwork": v.HostNetwork,
			"hostIPC": v.HostIPC, "onControlPlane": v.OnControlPlane} {
			if on {
				ev = append(ev, k)
			}
		}
		sort.Strings(ev)
		if len(v.Capabilities) > 0 {
			ev = append(ev, fmt.Sprintf("capabilities=%v", v.Capabilities))
		}
		if len(v.HostPaths) > 0 {
			ev = append(ev, fmt.Sprintf("hostPaths=%v", v.HostPaths))
		}
		if len(v.HostPorts) > 0 {
			ev = append(ev, fmt.Sprintf("hostPorts=%v", v.HostPorts))
		}
		if len(v.UnpinnedImages) > 0 {
			ev = append(ev, fmt.Sprintf("images=%v", v.UnpinnedImages))
		}
		return v.Ref, v.Namespace, "", strings.Join(ev, " "),
			fmt.Sprintf("kubectl get %s %s -n %s -o yaml", strings.ToLower(v.Kind), v.Name, v.Namespace), v.System
	case snapshot.Namespace:
		ev := "pod-security enforce=" + v.PSAEnforce
		if v.PodPolicy != "" {
			ev += " policy-engine=" + v.PodPolicy
		}
		return v.Name, v.Name, "", ev, "kubectl get ns " + v.Name + " --show-labels", v.System
	case snapshot.Component:
		ev := fmt.Sprintf("authorization-mode=%v audit-log=%v encryption-config=%v", v.AuthorizationModes, v.AuditLog, v.EncryptionConfig)
		switch v.Name {
		case "kubelet":
			ev = fmt.Sprintf("anonymous-auth=%v authorization-mode=%v read-only-port=%d", v.AnonymousAuth, v.AuthorizationModes, v.ReadOnlyPort)
		case "etcd":
			ev = fmt.Sprintf("client-cert-auth=%v", v.ClientCertAuth)
		case "kube-apiserver":
			ev += fmt.Sprintf(" admission-plugins=%v static-token-file=%v", v.AdmissionPlugins, v.StaticTokenFile)
		}
		subject := "Component/" + v.Name
		if v.Node != "" {
			subject += "@" + v.Node
		}
		return subject, "", "", ev, "", false
	case snapshot.Endpoint:
		scheme := "https"
		if v.Port == 8080 || v.Port == 8001 || v.Port == 10255 || v.Port == 80 {
			scheme = "http"
		}
		ev := "kind=" + v.Kind
		if v.Version != "" {
			ev += " version=" + v.Version
		}
		if v.Confirmed {
			ev += " unauthenticated-read=confirmed"
		}
		return v.Ref, "", "", ev, fmt.Sprintf("curl -sk %s://%s:%d/", scheme, v.Host, v.Port), false
	case snapshot.CVE:
		if len(v.IDs) > 0 { // an add-on version: one finding however many vulnerabilities it has
			ids := v.IDs
			if len(ids) > 5 {
				ids = append(slices.Clone(ids[:5]), fmt.Sprintf("and %d more", len(v.IDs)-5))
			}
			ev := fmt.Sprintf("%d known: %s; run by %s", len(v.IDs), strings.Join(ids, ", "), v.Workloads[0])
			if n := len(v.Workloads) - 1; n > 0 {
				ev += fmt.Sprintf(" and %d more", n)
			}
			return "Component/" + v.ID, "", "", ev, "https://osv.dev/list?q=" + v.Component, false
		}
		ev := v.Summary
		if v.FixedIn != "" {
			ev += " (fixed in " + v.FixedIn + ")"
		}
		return v.ID, "", "Component/" + v.Component + "@" + v.Version, ev, v.URL, false
	case snapshot.Service:
		return v.Ref, v.Namespace, "", fmt.Sprintf("type=%s ports=%v", v.Type, v.Ports), "kubectl get svc " + v.Name + " -n " + v.Namespace, v.System
	case snapshot.Secret:
		return v.Ref, v.Namespace, "ServiceAccount/" + v.ServiceAccount, "type=service-account-token",
			"kubectl get secret -n " + v.Namespace + " " + strings.TrimPrefix(v.Ref, "Secret/"+v.Namespace+"/"), false
	}
	return fmt.Sprint(item), "", "", "", "", false
}
