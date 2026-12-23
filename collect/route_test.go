package collect

import (
	"slices"
	"testing"

	"sigs.k8s.io/yaml"
)

func TestRouteBackends(t *testing.T) {
	for name, tc := range map[string]struct {
		doc  string
		ref  string
		want []string
	}{
		"gateway api": {`
kind: HTTPRoute
metadata: {name: web, namespace: shop}
spec:
  rules:
    - backendRefs:
        - {name: web, port: 80}
        - {name: api, namespace: backend, port: 80}
        - {name: bucket, kind: Other, group: example.com}`, "HTTPRoute/shop/web", []string{"shop/web", "backend/api"}},
		"istio through a gateway": {`
kind: VirtualService
metadata: {name: web, namespace: shop}
spec:
  gateways: [istio-system/public, mesh]
  http:
    - route:
        - destination: {host: web}
        - destination: {host: api.backend.svc.cluster.local}
  tcp:
    - route:
        - destination: {host: db.data}`, "VirtualService/shop/web", []string{"shop/web", "backend/api", "data/db"}},
		"istio inside the mesh only": {`
kind: VirtualService
metadata: {name: retry, namespace: shop}
spec:
  http:
    - route:
        - destination: {host: web}`, "VirtualService/shop/retry", nil},
	} {
		var obj map[string]any
		if err := yaml.Unmarshal([]byte(tc.doc), &obj); err != nil {
			t.Fatal(err)
		}
		if ref, got := routeBackends(obj); ref != tc.ref || !slices.Equal(got, tc.want) {
			t.Errorf("%s: %s %v, want %s %v", name, ref, got, tc.ref, tc.want)
		}
	}
}
