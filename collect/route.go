package collect

import (
	"strings"

	"k8s.io/apimachinery/pkg/runtime/schema"
)

// Kinds other than Ingress that publish a Service outside the cluster. All are optional CRDs.
var routeKinds = []schema.GroupVersionResource{
	{Group: "gateway.networking.k8s.io", Version: "v1", Resource: "httproutes"},
	{Group: "gateway.networking.k8s.io", Version: "v1", Resource: "grpcroutes"},
	{Group: "networking.istio.io", Version: "v1", Resource: "virtualservices"},
	{Group: "networking.istio.io", Version: "v1beta1", Resource: "virtualservices"}, // Istio before 1.22
}

// routeBackends returns the route's reference and the "namespace/service" names it sends traffic to.
// shortcut: every Gateway is taken as reachable from outside, as every Ingress is; an internal-only
// gateway makes its workloads read as exposed. Upgrade by reading the Gateway's listeners and address.
func routeBackends(obj map[string]any) (ref string, services []string) {
	kind, _ := obj["kind"].(string)
	meta, _ := obj["metadata"].(map[string]any)
	spec, _ := obj["spec"].(map[string]any)
	ns, _ := meta["namespace"].(string)
	name, _ := meta["name"].(string)
	ref = kind + "/" + ns + "/" + name
	if kind == "VirtualService" {
		// Without a gateway other than "mesh" the route only applies to traffic between sidecars.
		outside := false
		for _, g := range strs(spec["gateways"]) {
			outside = outside || g != "mesh"
		}
		if !outside {
			return ref, nil
		}
		for _, proto := range []string{"http", "tls", "tcp"} {
			for _, rule := range maps(spec[proto]) {
				for _, r := range maps(rule["route"]) {
					dest, _ := r["destination"].(map[string]any)
					host, _ := dest["host"].(string)
					// "svc", "svc.ns" or "svc.ns.svc.cluster.local"
					if p := strings.Split(host, "."); len(p) == 1 {
						services = append(services, ns+"/"+p[0])
					} else {
						services = append(services, p[1]+"/"+p[0])
					}
				}
			}
		}
		return ref, services
	}
	for _, rule := range maps(spec["rules"]) {
		for _, b := range maps(rule["backendRefs"]) {
			if k, _ := b["kind"].(string); k != "" && k != "Service" {
				continue
			}
			bns, _ := b["namespace"].(string)
			if bns == "" {
				bns = ns
			}
			bname, _ := b["name"].(string)
			services = append(services, bns+"/"+bname)
		}
	}
	return ref, services
}

func maps(v any) []map[string]any {
	l, _ := v.([]any)
	var out []map[string]any
	for _, x := range l {
		if m, ok := x.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}
