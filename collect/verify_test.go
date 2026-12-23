package collect

import (
	"net/http"
	"testing"

	"github.com/spro1/kubepicket/snapshot"
)

func TestQuestion(t *testing.T) {
	q := question(snapshot.Grant{Subject: "ServiceAccount/ci/bot", Namespace: "shop", APIGroups: []string{""}, Resources: []string{"pods/exec"}, Verbs: []string{"create"}})
	a := q.ResourceAttributes
	if q.User != "system:serviceaccount:ci:bot" || len(q.Groups) != 3 || a.Resource != "pods" || a.Subresource != "exec" || a.Verb != "create" || a.Namespace != "shop" {
		t.Errorf("service account: %+v %+v", q, a)
	}
	if q := question(snapshot.Grant{Subject: "Group/devs", Resources: []string{"*"}, Verbs: []string{"*"}, APIGroups: []string{"*"}}); q.Groups[0] != "devs" || q.ResourceAttributes.Resource != "*" {
		t.Errorf("group: %+v", q)
	}
	if q := question(snapshot.Grant{Subject: "User/alice", NonResourceURLs: []string{"/metrics"}, Verbs: []string{"get"}}); q.User != "alice" || q.NonResourceAttributes.Path != "/metrics" {
		t.Errorf("non-resource: %+v", q)
	}
}

// The access review is the only write --verify may send, and only when asked for.
func TestGuardAccessReview(t *testing.T) {
	ok := http.RoundTripper(roundTrip(func(*http.Request) (*http.Response, error) { return &http.Response{StatusCode: 201}, nil }))
	post := func(g Guard, path string) error {
		r, _ := http.NewRequest(http.MethodPost, "https://k"+path, nil)
		_, err := g.RoundTrip(r)
		return err
	}
	if post(Guard{RT: ok}, accessReview) == nil {
		t.Error("access review allowed without --verify")
	}
	if post(Guard{RT: ok, AccessReview: true}, accessReview) != nil {
		t.Error("access review refused with --verify")
	}
	if post(Guard{RT: ok, AccessReview: true}, "/api/v1/namespaces/default/pods") == nil {
		t.Error("--verify must not allow any other write")
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
