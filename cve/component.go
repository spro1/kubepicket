package cve

import (
	"regexp"
	"sort"
	"strings"

	"github.com/spro1/kubepicket/snapshot"
)

// Components are the cluster add-ons whose version can be read from an image tag. Images are
// repository path suffixes, so a private mirror (registry.example/mirror/cilium/cilium) still matches.
// Modules name the component in the OSV database (hack/cvegen); only advisories written against
// release versions are used.
var Components = []struct {
	Name    string
	Images  []string
	Modules []string
}{
	{"cilium", []string{"cilium/cilium", "cilium/operator", "cilium/operator-generic"}, []string{"github.com/cilium/cilium"}},
	{"calico", []string{"calico/node", "calico/kube-controllers"}, []string{"github.com/projectcalico/calico"}},
	{"ingress-nginx", []string{"ingress-nginx/controller"}, []string{"k8s.io/ingress-nginx"}},
	{"traefik", []string{"traefik", "library/traefik"}, []string{"github.com/traefik/traefik", "github.com/traefik/traefik/v2", "github.com/traefik/traefik/v3"}},
	{"istio", []string{"istio/pilot", "istio/proxyv2"}, []string{"istio.io/istio", "github.com/istio/istio"}},
	{"coredns", []string{"coredns/coredns", "coredns"}, []string{"github.com/coredns/coredns"}},
	{"etcd", []string{"etcd", "coreos/etcd"}, []string{"go.etcd.io/etcd", "go.etcd.io/etcd/v3"}},
	{"argo-cd", []string{"argoproj/argocd"}, []string{"github.com/argoproj/argo-cd", "github.com/argoproj/argo-cd/v2", "github.com/argoproj/argo-cd/v3"}},
	{"argo-workflows", []string{"argoproj/workflow-controller", "argoproj/argocli"}, []string{"github.com/argoproj/argo-workflows/v3"}},
	{"flux-source-controller", []string{"fluxcd/source-controller"}, []string{"github.com/fluxcd/source-controller"}},
	{"flux-kustomize-controller", []string{"fluxcd/kustomize-controller"}, []string{"github.com/fluxcd/kustomize-controller"}},
	{"flux-helm-controller", []string{"fluxcd/helm-controller"}, []string{"github.com/fluxcd/helm-controller"}},
	{"cert-manager", []string{"jetstack/cert-manager-controller", "cert-manager/cert-manager-controller"}, []string{"github.com/cert-manager/cert-manager"}},
	{"velero", []string{"velero/velero"}, []string{"github.com/vmware-tanzu/velero"}},
	{"kyverno", []string{"kyverno/kyverno"}, []string{"github.com/kyverno/kyverno"}},
	{"gatekeeper", []string{"openpolicyagent/gatekeeper"}, []string{"github.com/open-policy-agent/gatekeeper/v3"}},
	{"grafana", []string{"grafana/grafana"}, []string{"github.com/grafana/grafana"}},
	{"harbor", []string{"goharbor/harbor-core"}, []string{"github.com/goharbor/harbor"}},
	{"vault", []string{"hashicorp/vault"}, []string{"github.com/hashicorp/vault"}},
	{"metallb", []string{"metallb/controller", "metallb/speaker"}, []string{"go.universe.tf/metallb"}},
	{"longhorn", []string{"longhornio/longhorn-manager"}, []string{"github.com/longhorn/longhorn-manager"}},
	{"dashboard", []string{"kubernetesui/dashboard"}, []string{"github.com/kubernetes/dashboard"}},
	{"external-secrets", []string{"external-secrets/external-secrets"}, []string{"github.com/external-secrets/external-secrets"}},
	// Recognised by name only, to mark their findings as an add-on's: no advisory source is wired up.
	{"prometheus-operator", []string{"prometheus-operator/prometheus-operator"}, nil},
	{"kube-state-metrics", []string{"kube-state-metrics/kube-state-metrics"}, nil},
	{"node-exporter", []string{"prometheus/node-exporter"}, nil},
	{"alloy", []string{"grafana/alloy"}, nil},
	{"opentelemetry-operator", []string{"opentelemetry-operator/opentelemetry-operator", "open-telemetry/opentelemetry-operator/opentelemetry-operator"}, nil},
	{"cloudnative-pg", []string{"cloudnative-pg/cloudnative-pg"}, nil},
	{"external-dns", []string{"external-dns/external-dns"}, nil},
	{"metrics-server", []string{"metrics-server/metrics-server"}, nil},
	{"flux-notification-controller", []string{"fluxcd/notification-controller"}, nil},
}

// ParseImage splits an image reference into repository (registry included), tag and digest.
func ParseImage(image string) (repo, tag, digest string) {
	repo, digest, _ = strings.Cut(image, "@")
	if i := strings.LastIndex(repo, ":"); i > strings.LastIndex(repo, "/") { // a colon before the last slash is a registry port
		repo, tag = repo[:i], repo[i+1:]
	}
	return repo, tag, digest
}

// AddOn names the known add-on an image belongs to, or "". The name comes from the image path,
// which anyone can choose: it is a label for the reader, never a reason to trust the workload.
func AddOn(image string) string {
	repo, _, _ := ParseImage(image)
	for _, c := range Components {
		for _, suffix := range c.Images {
			if repo == suffix || strings.HasSuffix(repo, "/"+suffix) {
				return c.Name
			}
		}
	}
	return ""
}

var release = regexp.MustCompile(`^v?\d+\.\d+\.\d+`)

// Component is AddOn with the version, or "" when the tag is not a full version (latest, a branch,
// a digest only, or a floating tag such as "3" or "v2.11").
func Component(image string) (name, version string) {
	_, tag, _ := ParseImage(image)
	if !release.MatchString(tag) { // "3" or "v2.11" float to the newest patch: matching them as x.0.0 reports CVEs fixed long ago
		return "", ""
	}
	if name = AddOn(image); name == "" {
		return "", ""
	}
	return name, tag
}

// MatchImages returns one entry per installed add-on version that has known vulnerabilities.
// The version comes from the image tag alone: a vendor build that backports fixes under the
// same tag still matches, and an advisory about an optional feature matches whether or not it is on.
func (d *Data) MatchImages(workloads []snapshot.Workload) []snapshot.CVE {
	used := map[[2]string][]string{} // component, version -> workloads
	for _, w := range workloads {
		for _, img := range w.Images {
			if name, ver := Component(img); name != "" {
				k := [2]string{name, ver}
				if l := used[k]; len(l) == 0 || l[len(l)-1] != w.Ref {
					used[k] = append(l, w.Ref)
				}
			}
		}
	}
	var out []snapshot.CVE
	for k, refs := range used {
		v, _ := parse(k[1])
		c := snapshot.CVE{ID: k[0] + "@" + k[1], Component: k[0], Version: k[1], Workloads: refs, Severity: "low"}
		for _, r := range d.Records {
			if r.Product != k[0] {
				continue
			}
			for _, rg := range r.Ranges {
				if rg.contains(v) {
					c.IDs = append(c.IDs, r.ID)
					if rank[r.Severity] > rank[c.Severity] {
						c.Severity = r.Severity
					}
					break
				}
			}
		}
		if len(c.IDs) > 0 {
			sort.Strings(c.IDs)
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

var rank = map[string]int{"low": 0, "medium": 1, "high": 2, "critical": 3}
