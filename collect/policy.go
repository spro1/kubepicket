package collect

import (
	"encoding/json"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/spro1/kubepicket/snapshot"
)

// The three ways a new pod reaches its node, which Pod Security "baseline" denies together.
// A policy engine protects a namespace only if its enforcing policies deny all three there.
const (
	denyPrivileged = 1 << iota
	denyHostPath
	denyHostNamespaces
	denyAll = denyPrivileged | denyHostPath | denyHostNamespaces
)

// podPolicy is what one Kyverno policy or Gatekeeper constraint says about pod creation.
type podPolicy struct {
	engine           string
	denies           int
	include, exclude []string // namespace names or globs; empty include means every namespace
	selector         bool     // scoped by labels, which a name list cannot answer
	legacy           bool     // kyverno.io ClusterPolicy or Policy, which Kyverno 1.20 and later no longer executes
}

// readPolicy interprets one policy object. ok is false when it is not enforcing or not about node access.
// shortcut: policies are recognised by the fields they mention, not evaluated rule by rule. A policy that
// names "privileged" but allows it under conditions reads as denying it. --ignore-policies gives the strict view.
func readPolicy(obj map[string]any) (p podPolicy, ok bool) {
	apiVersion, _ := obj["apiVersion"].(string)
	kind, _ := obj["kind"].(string)
	spec, _ := obj["spec"].(map[string]any)
	meta, _ := obj["metadata"].(map[string]any)
	switch group, _, _ := strings.Cut(apiVersion, "/"); group {
	case "constraints.gatekeeper.sh":
		p.engine = "Gatekeeper"
		if a, _ := spec["enforcementAction"].(string); a != "" && a != "deny" {
			return p, false
		}
		match, _ := spec["match"].(map[string]any)
		p.include, p.exclude = strs(match["namespaces"]), strs(match["excludedNamespaces"])
		p.selector = match["namespaceSelector"] != nil || match["labelSelector"] != nil
	case "kyverno.io":
		p.engine, p.legacy = "Kyverno", true
		enforce := false
		walk(spec, "", func(key, parent string, v any) {
			s, _ := v.(string)
			enforce = enforce || ((key == "validationFailureAction" || key == "failureAction") && strings.EqualFold(s, "enforce"))
			switch {
			case key == "namespaces" && parent == "exclude":
				p.exclude = append(p.exclude, strs(v)...)
			case key == "namespaces" && parent == "match":
				p.include = append(p.include, strs(v)...)
			case key == "namespaceSelector" || key == "selector":
				p.selector = true
			}
		})
		if !enforce {
			return p, false
		}
		if ns, _ := meta["namespace"].(string); kind == "Policy" {
			p.include = []string{ns}
		}
	case "policies.kyverno.io":
		p.engine = "Kyverno"
		if !slices.Contains(strs(spec["validationActions"]), "Deny") {
			return p, false
		}
		mc, _ := spec["matchConstraints"].(map[string]any)
		p.selector = mc["namespaceSelector"] != nil || mc["objectSelector"] != nil
		if ns, _ := meta["namespace"].(string); kind == "NamespacedValidatingPolicy" {
			p.include = []string{ns}
		}
	default:
		return p, false
	}
	raw, _ := json.Marshal(spec)
	text := strings.ToLower(kind + string(raw))
	if strings.Contains(text, "podsecurity") && (strings.Contains(text, `"baseline"`) || strings.Contains(text, `"restricted"`)) {
		p.denies = denyAll // Kyverno's validate.podSecurity applies the whole standard
	}
	if strings.Contains(text, "privileged") {
		p.denies |= denyPrivileged
	}
	if strings.Contains(text, "hostpath") || strings.Contains(text, "hostfilesystem") {
		p.denies |= denyHostPath
	}
	if strings.Contains(text, "hostpid") || strings.Contains(text, "hostnamespace") {
		p.denies |= denyHostNamespaces
	}
	return p, p.denies != 0
}

// protects reports the engines whose enforcing policies together deny every node escape in ns, or "".
func protects(policies []podPolicy, ns string) string {
	// Kyverno and Gatekeeper leave system namespaces alone by default configuration, outside any policy object.
	if snapshot.SystemNamespace(ns) {
		return ""
	}
	denies, engines := 0, []string{}
	for _, p := range policies {
		if p.selector || matches(p.exclude, ns) || (len(p.include) > 0 && !matches(p.include, ns)) {
			continue
		}
		denies |= p.denies
		if !slices.Contains(engines, p.engine) {
			engines = append(engines, p.engine)
		}
	}
	if denies != denyAll {
		return ""
	}
	return strings.Join(engines, "+")
}

// engineHomes are the namespaces a policy engine itself runs in. Both engines leave their own namespace
// out of admission by default (Kyverno's webhook selector, Gatekeeper's ignore label), whatever the policies say.
// legacyRuns is false when the Kyverno found is 1.20 or later, which keeps kyverno.io ClusterPolicy and
// Policy objects readable but no longer executes them.
// shortcut: found by the upstream image path and tag, so a renamed in-house build is missed; upgrade by
// reading the webhook configurations if that matters.
func engineHomes(workloads []snapshot.Workload) (homes map[string]bool, legacyRuns bool) {
	homes, legacyRuns = map[string]bool{}, true
	for _, w := range workloads {
		for _, image := range w.Images {
			if _, tag, ok := strings.Cut(image, "kyverno/kyverno:v1."); ok {
				homes[w.Namespace] = true
				minor, _, _ := strings.Cut(tag, ".")
				if n, err := strconv.Atoi(minor); err == nil && n >= 20 {
					legacyRuns = false
				}
			} else if strings.Contains(image, "kyverno/kyverno") || strings.Contains(image, "openpolicyagent/gatekeeper") {
				homes[w.Namespace] = true
			}
		}
	}
	return homes, legacyRuns
}

func matches(globs []string, ns string) bool {
	for _, g := range globs {
		if ok, _ := path.Match(g, ns); ok {
			return true
		}
	}
	return false
}

func strs(v any) []string {
	l, _ := v.([]any)
	var out []string
	for _, x := range l {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// walk visits every key of a decoded JSON document with the nearest enclosing "match" or "exclude".
func walk(v any, parent string, visit func(key, parent string, v any)) {
	switch t := v.(type) {
	case map[string]any:
		for k, x := range t {
			visit(k, parent, x)
			next := parent
			if k == "match" || k == "exclude" {
				next = k
			}
			walk(x, next, visit)
		}
	case []any:
		for _, x := range t {
			walk(x, parent, visit)
		}
	}
}
