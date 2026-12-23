package collect

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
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

// The "denied" answer cannot be produced on a healthy cluster, where RBAC and the review agree: a fake
// API server stands in for one whose answer differs from what was read.
func TestVerifyReportsDenied(t *testing.T) {
	var methods []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		methods = append(methods, r.Method+" "+r.URL.Path)
		body, _ := io.ReadAll(r.Body)
		allowed := !strings.Contains(string(body), "system:serviceaccount:ci:bot")
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"apiVersion":"authorization.k8s.io/v1","kind":"SubjectAccessReview","status":{"allowed":%v}}`, allowed)
	}))
	defer srv.Close()
	kubeconfig := filepath.Join(t.TempDir(), "config")
	cfg := "apiVersion: v1\nkind: Config\ncurrent-context: c\nclusters: [{name: c, cluster: {server: " + srv.URL + "}}]\n" +
		"contexts: [{name: c, context: {cluster: c, user: u}}]\nusers: [{name: u, user: {}}]\n"
	if err := os.WriteFile(kubeconfig, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	rule := func(subject, binding string) snapshot.Grant {
		return snapshot.Grant{Subject: subject, Binding: binding, Namespace: "shop", APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: []string{"create"}}
	}
	denied, err := Verify(context.Background(), kubeconfig, "", []snapshot.Grant{
		rule("ServiceAccount/ci/bot", "RoleBinding/shop/deploy"), rule("ServiceAccount/ops/ctl", "RoleBinding/shop/ops")})
	if err != nil {
		t.Fatal(err)
	}
	if len(denied) != 1 || denied["ServiceAccount/ci/bot|RoleBinding/shop/deploy"] != "create pods shop" {
		t.Errorf("denied = %v", denied)
	}
	for _, m := range methods {
		if m != "POST /apis/authorization.k8s.io/v1/subjectaccessreviews" {
			t.Errorf("unexpected request %s", m)
		}
	}
}
