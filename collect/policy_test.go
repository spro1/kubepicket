package collect

import (
	"github.com/spro1/kubepicket/snapshot"
	"os"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

// The fixtures are the published samples of the Kyverno policy library (both policy kinds) and the Gatekeeper library.
func load(t *testing.T, file string, edit func(string) string) podPolicy {
	t.Helper()
	b, err := os.ReadFile("testdata/" + file)
	if err != nil {
		t.Fatal(err)
	}
	var obj map[string]any
	if err := yaml.Unmarshal([]byte(edit(string(b))), &obj); err != nil {
		t.Fatal(err)
	}
	p, ok := readPolicy(obj)
	if !ok {
		p.denies = 0
	}
	return p
}

func same(s string) string { return s }

func TestPolicyEngines(t *testing.T) {
	// As published, the Kyverno samples only audit: they block nothing.
	for _, f := range []string{"kyverno-disallow-privileged-containers.yaml", "vpol-disallow-privileged-containers.yaml"} {
		if p := load(t, f, same); p.denies != 0 {
			t.Errorf("%s is in audit mode but reads as enforcing", f)
		}
	}
	enforce := func(s string) string {
		return strings.Replace(strings.Replace(s, "validationFailureAction: Audit", "validationFailureAction: Enforce", 1), "- Audit", "- Deny", 1)
	}
	for prefix, engine := range map[string]string{"kyverno-": "Kyverno", "vpol-": "Kyverno"} {
		var set []podPolicy
		for _, n := range []string{"disallow-privileged-containers", "disallow-host-path"} {
			set = append(set, load(t, prefix+n+".yaml", enforce))
		}
		if got := protects(set, "shop"); got != "" {
			t.Errorf("%s: host namespaces are still allowed, yet shop reads as protected by %s", prefix, got)
		}
		set = append(set, load(t, prefix+"disallow-host-namespaces.yaml", enforce))
		if got := protects(set, "shop"); got != engine {
			t.Errorf("%s: all three denied, protects(shop) = %q", prefix, got)
		}
		if got := protects(set, "kube-system"); got != "" {
			t.Errorf("%s: system namespaces are exempt by engine configuration, got %q", prefix, got)
		}
	}

	gk := []podPolicy{load(t, "gk-privileged.yaml", same), load(t, "gk-hostfs.yaml", same), load(t, "gk-hostns.yaml", same)}
	if got := protects(gk, "shop"); got != "Gatekeeper" {
		t.Errorf("gatekeeper constraints deny by default: protects(shop) = %q", got)
	}
	dry := load(t, "gk-hostns.yaml", func(s string) string { return strings.Replace(s, "spec:", "spec:\n  enforcementAction: dryrun", 1) })
	if got := protects([]podPolicy{gk[0], gk[1], dry}, "shop"); got != "" {
		t.Errorf("a dryrun constraint must not count: %q", got)
	}
	excluded := load(t, "gk-hostns.yaml", func(s string) string {
		return strings.Replace(s, "  match:", "  match:\n    excludedNamespaces: [\"sho*\"]", 1)
	})
	if got := protects([]podPolicy{gk[0], gk[1], excluded}, "shop"); got != "" {
		t.Errorf("shop is excluded from one of the three: %q", got)
	}
}

func TestEngineHomes(t *testing.T) {
	old := snapshot.Workload{Namespace: "kyverno", Images: []string{"reg.kyverno.io/kyverno/kyverno:v1.14.4"}}
	homes, legacyRuns := engineHomes([]snapshot.Workload{old,
		{Namespace: "gk", Images: []string{"mirror.local/openpolicyagent/gatekeeper:v3.20.0"}},
		{Namespace: "app", Images: []string{"nginx:1.29"}},
	})
	if !homes["kyverno"] || !homes["gk"] || homes["app"] || !legacyRuns {
		t.Fatalf("homes = %v, legacyRuns = %v", homes, legacyRuns)
	}
	// Kyverno 1.20 keeps kyverno.io policies readable but no longer executes them.
	old.Images = []string{"reg.kyverno.io/kyverno/kyverno:v1.20.0"}
	if _, legacyRuns := engineHomes([]snapshot.Workload{old}); legacyRuns {
		t.Fatal("legacy policies must not count on Kyverno 1.20")
	}
}

func TestValidatingAdmissionPolicy(t *testing.T) {
	b, err := os.ReadFile("testdata/vap-pod-security.yaml")
	if err != nil {
		t.Fatal(err)
	}
	read := func(edit func(string) string) []podPolicy {
		var policy, binding map[string]any
		docs := strings.Split(edit(string(b)), "\n---\n")
		if yaml.Unmarshal([]byte(docs[0]), &policy) != nil || yaml.Unmarshal([]byte(docs[1]), &binding) != nil {
			t.Fatal("fixture does not parse")
		}
		return readVAPs([]map[string]any{policy}, []map[string]any{binding})
	}
	set := read(same)
	for ns, want := range map[string]string{"shop": "ValidatingAdmissionPolicy", "legacy": "", "kube-system": ""} {
		if got := protects(set, ns); got != want {
			t.Errorf("protects(%s) = %q, want %q", ns, got, want)
		}
	}
	for name, edit := range map[string]func(string) string{
		"audit only": func(s string) string { return strings.Replace(s, "[Deny]", "[Audit, Warn]", 1) },
		"another policy": func(s string) string {
			return strings.Replace(s, "policyName: deny-node-access", "policyName: other", 1)
		},
		"not about pods": func(s string) string {
			return strings.Replace(s, `resources: ["pods"]`, `resources: ["configmaps"]`, 1)
		},
		"scoped by a label":   func(s string) string { return strings.Replace(s, "kubernetes.io/metadata.name", "team", 1) },
		"hostPath still open": func(s string) string { return strings.Replace(s, "hostPath", "emptyDir", -1) },
	} {
		if got := protects(read(edit), "shop"); got != "" {
			t.Errorf("%s: shop reads as protected by %s", name, got)
		}
	}
}
