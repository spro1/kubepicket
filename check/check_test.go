package check_test

import (
	"testing"

	"github.com/spro1/kubepicket/check"
	"github.com/spro1/kubepicket/checks"
	"github.com/spro1/kubepicket/snapshot"
)

// Every built-in check must ship fixtures that hit and miss it; a check without them fails CI.
func TestBuiltinChecksHaveFixtures(t *testing.T) {
	cs, err := check.Load(checks.FS)
	if err != nil {
		t.Fatal(err)
	}
	if len(cs) != 53 {
		t.Errorf("loaded %d checks, want 53", len(cs))
	}
	for _, c := range cs {
		if len(c.Tests.Match) == 0 || len(c.Tests.NoMatch) == 0 {
			t.Errorf("%s: needs at least one match and one nomatch fixture", c.ID)
		}
		for want, fixtures := range map[bool][]string{true: raw(c.Tests.Match), false: raw(c.Tests.NoMatch)} {
			for _, f := range fixtures {
				item, err := c.Decode([]byte(f))
				if err != nil {
					t.Fatalf("%s: fixture %s: %v", c.ID, f, err)
				}
				if got, err := c.Eval(item); err != nil || got != want {
					t.Errorf("%s: %s matched=%v err=%v, want %v", c.ID, f, got, err, want)
				}
			}
		}
	}
}

func raw[T ~[]byte](l []T) []string {
	var out []string
	for _, x := range l {
		out = append(out, string(x))
	}
	return out
}

func TestStatuses(t *testing.T) {
	cs, _ := check.Load(checks.FS)
	admin := snapshot.Grant{Subject: "ServiceAccount/ops/ctl", Role: "ClusterRole/cluster-admin", Binding: "ClusterRoleBinding/ops",
		APIGroups: []string{"*"}, Resources: []string{"*"}, Verbs: []string{"*"}, Wildcard: true}
	sys := admin
	sys.Subject, sys.Binding, sys.System = "Group/system:masters", "ClusterRoleBinding/cluster-admin", true
	s := &snapshot.Snapshot{Grants: []snapshot.Grant{admin, admin, sys},
		Collected: map[string]string{"grants": snapshot.OK, "workloads": snapshot.Forbidden, "namespaces": snapshot.OK,
			"apiserver": snapshot.Absent, "secrets": snapshot.Skipped}}
	fs, err := check.Run(cs, s, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	var fp string
	for _, f := range fs {
		got[f.Check+" "+f.Status]++
		if f.Check == "R01" && f.Status == check.Open {
			fp = f.Fingerprint
		}
	}
	// cluster-admin is reported once (R01 only, duplicate rule collapsed), the default binding is suppressed,
	// and checks whose input could not be read say UNKNOWN instead of passing silently.
	for k, n := range map[string]int{"R01 OPEN": 1, "R01 SUPPRESSED": 1, "R04 OPEN": 0, "W01 UNKNOWN": 1, "C02 UNKNOWN": 1, "R12 UNKNOWN": 1} {
		if got[k] != n {
			t.Errorf("%s = %d, want %d (all: %v)", k, got[k], n, got)
		}
	}
	fs, _ = check.Run(cs, s, map[string]bool{fp: true}, nil)
	for _, f := range fs {
		if f.Check == "R01" && f.Status == check.Open {
			t.Errorf("baseline did not suppress %s", f.Subject)
		}
	}
}
