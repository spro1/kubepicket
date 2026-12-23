// Package snapshot is the normalized, credential-free view of a cluster that
// every later stage (checks, graph, report) reads instead of the API server.
package snapshot

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"
)

const SchemaVersion = "1"

// Collection status values (Snapshot.Collected).
const (
	OK        = "ok"
	Forbidden = "forbidden" // collector lacked permission
	Absent    = "absent"    // not visible in this cluster (e.g. managed control plane)
	Skipped   = "skipped"   // opt-in collection that was not requested
)

type Snapshot struct {
	SchemaVersion   string            `json:"schemaVersion"`
	ToolVersion     string            `json:"toolVersion"`
	ClusterUID      string            `json:"clusterUID"`
	ClusterVersion  string            `json:"clusterVersion"`
	Context         string            `json:"context"`
	Mode            string            `json:"mode"` // kubeconfig | pod | remote, "+"-joined after a merge
	CollectedAt     time.Time         `json:"collectedAt"`
	Collected       map[string]string `json:"collected"` // collection name -> status
	Grants          []Grant           `json:"grants"`
	Workloads       []Workload        `json:"workloads"`
	Namespaces      []Namespace       `json:"namespaces"`
	Nodes           []Node            `json:"nodes"`
	Components      []Component       `json:"components"`
	Secrets         []Secret          `json:"secrets"`
	Services        []Service         `json:"services"`
	Endpoints       []Endpoint        `json:"endpoints"`
	CVEs            []CVE             `json:"cves,omitempty"`
	Requests        []Request         `json:"requests"`        // every network probe sent outside the Kubernetes API
	ServiceAccounts []string          `json:"serviceAccounts"` // "ns/name"
}

// Grant is one subject x one RBAC rule. Namespace "" means cluster-wide.
type Grant struct {
	Subject         string   `json:"subject"` // ServiceAccount/ns/name | User/name | Group/name
	Namespace       string   `json:"namespace"`
	APIGroups       []string `json:"apiGroups"`
	Resources       []string `json:"resources"`
	ResourceNames   []string `json:"resourceNames"`
	Verbs           []string `json:"verbs"`
	NonResourceURLs []string `json:"nonResourceURLs"`
	Binding         string   `json:"binding"`  // ClusterRoleBinding/name | RoleBinding/ns/name
	Role            string   `json:"role"`     // ClusterRole/name | Role/ns/name
	Wildcard        bool     `json:"wildcard"` // every verb on every resource in every group
	System          bool     `json:"system"`   // binding shipped by Kubernetes or the installer
}

// Workload is a top-level owner (Deployment, DaemonSet, bare Pod, ...) with its pods.
// Container env values and args are deliberately not collected: they often hold credentials.
type Workload struct {
	Ref                  string   `json:"ref"` // Kind/ns/name
	Kind                 string   `json:"kind"`
	Namespace            string   `json:"namespace"`
	Name                 string   `json:"name"`
	ServiceAccount       string   `json:"serviceAccount"` // "ns/name"
	AutomountToken       bool     `json:"automountToken"`
	ServiceAccountGrants int      `json:"serviceAccountGrants"` // RBAC rules bound directly to the service account
	Privileged           bool     `json:"privileged"`
	HostPID              bool     `json:"hostPID"`
	HostNetwork          bool     `json:"hostNetwork"`
	HostIPC              bool     `json:"hostIPC"`
	Capabilities         []string `json:"capabilities"`       // added, union over containers
	HostPaths            []string `json:"hostPaths"`          // all hostPath volumes
	SensitiveHostPaths   []string `json:"sensitiveHostPaths"` // subset that gives node access
	OnControlPlane       bool     `json:"onControlPlane"`
	ExposedBy            []string `json:"exposedBy"` // NodePort and LoadBalancer Services and Ingresses that reach its pods
	// Hardening, as far as the pod spec says. An image may still drop root on its own.
	RunsAsRoot          bool     `json:"runsAsRoot"`          // a container neither sets runAsNonRoot nor a non-zero runAsUser
	PrivilegeEscalation bool     `json:"privilegeEscalation"` // a container does not set allowPrivilegeEscalation: false
	NoLimits            bool     `json:"noLimits"`            // a container has no memory limit
	HostPorts           []int    `json:"hostPorts"`
	UnpinnedImages      []string `json:"unpinnedImages"` // images without a tag or digest, or tagged latest
	Images              []string `json:"images"`         // every container image, init containers included
	System              bool     `json:"system"`
	Pods                []Pod    `json:"pods"`
}

type Pod struct {
	Name string `json:"name"`
	Node string `json:"node"`
}

type Namespace struct {
	Name             string `json:"name"`
	PSAEnforce       string `json:"psaEnforce"` // pod-security.kubernetes.io/enforce label, "" if unset
	AllowsPrivileged bool   `json:"allowsPrivileged"`
	PodPolicy        string `json:"podPolicy"`       // policy engine whose enforcing policies deny node access here ("Kyverno", "Gatekeeper", "ValidatingAdmissionPolicy"), read heuristically
	NetworkPolicies  int    `json:"networkPolicies"` // Kubernetes, Cilium and Calico policies in this namespace
	ClusterPolicy    bool   `json:"clusterPolicy"`   // a cluster-wide policy exists, so 0 above proves nothing
	System           bool   `json:"system"`
}

type Node struct {
	Name           string   `json:"name"`
	ControlPlane   bool     `json:"controlPlane"`
	Addresses      []string `json:"addresses"`
	KubeletVersion string   `json:"kubeletVersion"`
}

// Endpoint is something that answered a network probe (pod and remote modes).
type Endpoint struct {
	Ref       string `json:"ref"` // Endpoint/host:port
	Host      string `json:"host"`
	Port      int    `json:"port"`
	Kind      string `json:"kind"`      // apiserver | apiserver-insecure | kubelet | kubelet-readonly | etcd | etcd-open | dashboard | metadata
	Version   string `json:"version"`   // if the endpoint disclosed one
	Confirmed bool   `json:"confirmed"` // an unauthenticated data read succeeded (--active)
}

// Request is the audit record of one probe. L1: connect or public path, L2: data read (--active).
type Request struct {
	Level  string `json:"level"`
	Method string `json:"method"`
	URL    string `json:"url"`
	Status int    `json:"status"` // 0: no HTTP response
}

// Component carries only the flags checks use; raw args are not stored.
type Component struct {
	Name               string   `json:"name"` // kube-apiserver | kubelet | etcd
	Node               string   `json:"node"` // set when the configuration was read from that node's kubelet
	AuthorizationModes []string `json:"authorizationModes"`
	AnonymousAuth      bool     `json:"anonymousAuth"`    // kubelet
	ReadOnlyPort       int      `json:"readOnlyPort"`     // kubelet
	AuditLog           bool     `json:"auditLog"`         // kube-apiserver
	EncryptionConfig   bool     `json:"encryptionConfig"` // kube-apiserver
	AdmissionPlugins   []string `json:"admissionPlugins"` // kube-apiserver: --enable-admission-plugins
	StaticTokenFile    bool     `json:"staticTokenFile"`  // kube-apiserver: --token-auth-file is set
	ClientCertAuth     bool     `json:"clientCertAuth"`   // etcd: --client-cert-auth=true
}

type Service struct {
	Ref       string `json:"ref"` // Service/ns/name
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	Type      string `json:"type"`
	External  bool   `json:"external"` // NodePort or LoadBalancer
	Ports     []int  `json:"ports"`
	System    bool   `json:"system"`
}

// Secret is metadata only, and only service account token secrets.
type Secret struct {
	Ref            string `json:"ref"` // Secret/ns/name
	Namespace      string `json:"namespace"`
	ServiceAccount string `json:"serviceAccount"` // "ns/name"
}

// CVE is a known vulnerability that affects a component at the version the cluster runs.
// It is derived at analysis time from the embedded CVE data, not collected.
type CVE struct {
	ID        string `json:"id"`
	Component string `json:"component"`
	Version   string `json:"version"`
	Severity  string `json:"severity"`
	Summary   string `json:"summary"`
	FixedIn   string `json:"fixedIn"`
	URL       string `json:"url"`
	// Set when the entry stands for an installed add-on version rather than one CVE of Kubernetes itself.
	IDs       []string `json:"ids,omitempty"`       // every vulnerability known for that version
	Workloads []string `json:"workloads,omitempty"` // workloads that run it
}

// SystemNamespace reports namespaces whose contents ship with Kubernetes or the installer.
func SystemNamespace(ns string) bool {
	switch ns {
	case "kube-system", "kube-public", "kube-node-lease", "local-path-storage",
		"calico-system", "tigera-operator": // Calico installed by its operator (not verified on a live cluster)
		return true
	}
	return false
}

// Binding name prefixes of what the distribution itself installs. The target is self-managed
// clusters: kubeadm (kind) and k3s, both verified on live clusters. Managed services are not covered.
// A name is not proof of origin: someone who can create bindings can pick one of these names. That
// hides the finding only; the graph still carries the edge and --all shows its paths.
var systemBindings = []string{
	"system:", "kubeadm:", "local-path-provisioner", // Kubernetes, kubeadm, kind
	"k3s-", "helm-kube-system-", "traefik-kube-system", "metrics-server", "clustercidrs-node", "kube-apiserver-kubelet-admin", // k3s
}

// SystemBinding reports whether a (Cluster)RoleBinding of this name is shipped by the distribution.
func SystemBinding(name string) bool {
	for _, p := range systemBindings {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

var sensitivePaths = []string{"/etc", "/root", "/proc", "/sys", "/var/lib/kubelet", "/var/lib/etcd",
	"/var/lib/docker", "/var/lib/containerd", "/var/run", "/run", "/var/log"}

// SensitiveHostPath reports whether mounting p gives a container a route to node root.
func SensitiveHostPath(p string) bool {
	p = "/" + strings.Trim(p, "/")
	if p == "/" || p == "/var" || p == "/var/lib" {
		return true
	}
	for _, s := range sensitivePaths {
		if p == s || strings.HasPrefix(p, s+"/") {
			return true
		}
	}
	return false
}

// Escape returns the check ID that explains why this workload's pods can reach
// node root, or "" if they cannot. Shared by the W checks' fixtures and the graph.
func (w Workload) Escape() string {
	switch {
	case w.Privileged:
		return "W01"
	case w.HostPID:
		return "W02"
	case len(w.SensitiveHostPaths) > 0:
		return "W03"
	}
	for _, c := range w.Capabilities {
		switch c {
		case "ALL", "SYS_ADMIN", "SYS_MODULE", "DAC_READ_SEARCH":
			return "W04"
		}
	}
	return ""
}

// Merge combines snapshots of one cluster taken from different viewpoints into one graph input.
func Merge(snaps ...*Snapshot) (*Snapshot, error) {
	out := &Snapshot{SchemaVersion: SchemaVersion, Collected: map[string]string{}}
	var modes, contexts []string
	audited := false
	for _, s := range snaps {
		audited = audited || s.Mode == "kubeconfig"
	}
	seen := map[string]bool{}
	for _, s := range snaps {
		if s.ClusterUID != "" {
			if out.ClusterUID != "" && out.ClusterUID != s.ClusterUID {
				return nil, fmt.Errorf("snapshots are from different clusters (%s, %s)", out.ClusterUID, s.ClusterUID)
			}
			out.ClusterUID, out.ClusterVersion = s.ClusterUID, s.ClusterVersion
		}
		if out.ClusterVersion == "" {
			out.ClusterVersion = s.ClusterVersion
		}
		if s.CollectedAt.After(out.CollectedAt) {
			out.CollectedAt = s.CollectedAt
		}
		out.ToolVersion = s.ToolVersion
		modes, contexts = append(modes, s.Mode), append(contexts, s.Context)
		for k, v := range s.Collected {
			if out.Collected[k] != OK {
				out.Collected[k] = v
			}
		}
		// The auditor's RBAC view is complete; a pod's self-review of the same rules would only duplicate it.
		if !(audited && s.Mode == "pod") {
			out.Grants = append(out.Grants, s.Grants...)
		}
		for _, w := range s.Workloads {
			if !seen[w.Ref] {
				seen[w.Ref] = true
				out.Workloads = append(out.Workloads, w)
			}
		}
		for _, n := range s.Nodes {
			if !seen["Node/"+n.Name] {
				seen["Node/"+n.Name] = true
				out.Nodes = append(out.Nodes, n)
			}
		}
		out.Namespaces = append(out.Namespaces, s.Namespaces...)
		out.Components = append(out.Components, s.Components...)
		out.Secrets = append(out.Secrets, s.Secrets...)
		out.Services = append(out.Services, s.Services...)
		out.ServiceAccounts = append(out.ServiceAccounts, s.ServiceAccounts...)
		out.Endpoints = append(out.Endpoints, s.Endpoints...)
		out.Requests = append(out.Requests, s.Requests...)
	}
	out.Mode, out.Context = strings.Join(modes, "+"), strings.Join(contexts, "+")
	return out, nil
}

// Save writes the snapshot 0600: it describes the cluster's attack surface.
func Save(path string, s *Snapshot) error {
	b, err := json.MarshalIndent(s, "", " ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o600)
}

func Load(path string) (*Snapshot, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var s Snapshot
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if s.SchemaVersion != SchemaVersion {
		return nil, fmt.Errorf("%s: snapshot schema %q, this build reads %q", path, s.SchemaVersion, SchemaVersion)
	}
	if len(s.Collected) == 0 { // a report carries the same schemaVersion; analysing one would say "no findings"
		return nil, fmt.Errorf("%s: not a snapshot (no \"collected\" section); is it a report?", path)
	}
	return &s, nil
}
