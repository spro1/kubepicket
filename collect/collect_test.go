package collect

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

type ok struct{}

func (ok) RoundTrip(*http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: 200}, nil
}

func TestGuardIsReadOnly(t *testing.T) {
	meta := http.Header{"Accept": {"application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1"}}
	for _, c := range []struct {
		method, path string
		h            http.Header
		allowed      bool
	}{
		{"GET", "/api/v1/pods", nil, true},
		{"POST", "/api/v1/namespaces/x/pods", nil, false},
		{"DELETE", "/api/v1/namespaces/x/pods/y", nil, false},
		{"POST", "/apis/authorization.k8s.io/v1/subjectaccessreviews", nil, false},
		{"GET", "/api/v1/secrets", nil, false},
		{"GET", "/api/v1/secrets", meta, true},
	} {
		r := httptest.NewRequest(c.method, c.path, nil)
		r.Header = c.h
		if _, err := (Guard{RT: ok{}}).RoundTrip(r); (err == nil) != c.allowed {
			t.Errorf("%s %s: allowed=%v, want %v", c.method, c.path, err == nil, c.allowed)
		}
	}
}

func TestUnpinned(t *testing.T) {
	for image, want := range map[string]bool{
		"nginx": true, "nginx:latest": true, "registry:5000/app": true, "registry:5000/app:latest": true,
		"nginx:1.27": false, "registry:5000/app:v2": false, "nginx@sha256:abc": false, "nginx:latest@sha256:abc": false,
	} {
		if unpinned(image) != want {
			t.Errorf("unpinned(%q) = %v", image, !want)
		}
	}
}
