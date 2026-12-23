# kubepicket

Finds what is open in a Kubernetes cluster and shows how it leads to cluster-admin.
One Go binary. No database, no agent, nothing installed in the cluster. It only reads.

> Use it only on clusters and hosts you own or are authorized to test.

```
$ kubepicket scan
Cluster kind-kubepicket-demo (v1.37.0, 2 nodes, 17 pods)  ·  kubeconfig mode  ·  read-only

Summary   Critical 2   High 5   Medium 7   Low 0   Unknown 0   (suppressed 48)

Privilege escalation paths  (7, 20 starting from system components hidden: --all)
  P-006  ServiceAccount ci/ci-bot → cluster-admin  (4 steps)  21110c7aa763
      ─ CAN_CREATE_POD (R06)   → namespace monitoring: create pods
      ─ ESCAPES_TO (W06)       → any node
      ─ IN_SCOPE               → Node kubepicket-demo-control-plane
      ─ CONTROLS               → cluster-admin
  ...
Cut here first  (paths left with no other route once this is fixed)
  1. ClusterRoleBinding ops-admin  (paths blocked: 3)  remove the binding or reduce the role's permissions
  2. Namespace monitoring  (paths blocked: 3)  enforce pod-security baseline or stricter
```

The CI bot above may only create pods in one namespace. That namespace has no Pod Security
Admission, so the bot can start a privileged pod on any node, including the control plane.
A list of findings would show "can create pods" and "namespace without PSA" as two unrelated
medium items. kubepicket shows them as one path, and tells you which single fix cuts the most paths.

## Three viewpoints, one graph

| Mode | Assumes | Needs | Finds |
| --- | --- | --- | --- |
| `scan` | a read-only auditor | kubeconfig with get/list ([deploy/clusterrole.yaml](deploy/clusterrole.yaml)) | excessive RBAC, dangerous workloads, control plane flags, CVEs for the version, all escalation paths |
| `scan --pod` | one pod is compromised | run inside a pod | what the mounted token may do, whether the container reaches its node, kubelet/etcd/metadata reachability |
| `scan --remote <host\|CIDR>` | an outsider without credentials | a target you name | API servers, kubelets and etcd that answer, version disclosure, exposed dashboards |

`--active` (pod and remote) sends one unauthenticated read to each endpoint found, to tell
"the port is reachable" from "it really answers anonymous requests". Every request is listed in the report.

Snapshots from different viewpoints of the same cluster merge into one graph:

```sh
kubepicket collect -o audit.json                       # on your workstation
kubepicket collect --pod -o pod.json                   # inside the pod
kubepicket analyze audit.json pod.json                 # the pod's foothold, with the auditor's knowledge
```

## Usage

```sh
go install github.com/spro1/kubepicket/cmd/kubepicket@latest   # or: make build -> bin/kubepicket
kubepicket scan                                        # current kubeconfig context
kubepicket scan --include-secrets                      # also follow long-lived token Secrets (metadata only)
kubepicket scan --node-configz                         # read every kubelet's live configuration (needs nodes/proxy)
kubepicket scan --format html -o report.html           # also: json, markdown, sarif, junit, mermaid, dot
kubepicket scan --namespace shop,payments              # only what belongs to these namespaces
kubepicket explain R06                                 # what a check looks for and how to fix it
kubepicket images                                      # container images in use, and the add-ons recognised among them
kubepicket images --format json > images.cdx.json      # the same as a CycloneDX inventory for an image scanner
kubepicket scan --assume-fixed ClusterRoleBinding/ops   # which paths are left if this object were fixed
kubepicket scan --verify                               # have the API server confirm the permissions behind each path
kubepicket scan --ignore-policies                      # trust Pod Security Admission only, not Kyverno or Gatekeeper
kubepicket scan --baseline report.json --fail-on high  # CI: fail only on new high findings
kubepicket collect -o snap.json                        # collect in an air-gapped site ...
kubepicket analyze snap.json                           # ... analyze elsewhere
kubepicket diff old.json new.json                      # what appeared and what was fixed
kubepicket paths --from ServiceAccount/ci/ci-bot --to cluster-admin
kubepicket checks                                      # the 54 built-in checks
```

Pod mode, in a pod you start yourself (kubepicket never creates anything):

```sh
kubectl run kubepicket --rm -it --restart=Never --image=<your-registry>/kubepicket -- scan --pod
```

As a kubectl plugin: put the binary on your PATH under the name `kubectl-picket`, then `kubectl picket scan`.

Settings and accepted findings can live in `.kubepicket.yaml` next to where you run it (or `--config <file>`).
The command line overrides the file. The file can shape the report only; it cannot choose scan targets.

```yaml
skip: [W11, W12]
severity: medium
failOn: high
namespace: [shop, payments]
ignore:                          # reported as SUPPRESSED; the fingerprint is in the report
  - fingerprint: b684238fc54c
    reason: "backup job needs the host disk; reviewed 2026-12"
```

Exit codes: 0 ok, 1 `--fail-on` matched, 2 error.

Try it on a deliberately vulnerable cluster: `make demo`, then `make demo-clean`.

## Safety

- Every request to the Kubernetes API passes a transport guard that refuses anything but GET
  before it is sent. The exceptions are two review requests the API only answers to a POST and never stores:
  pod mode's SelfSubjectRulesReview, and SubjectAccessReview when you pass `--verify`.
- Secrets are not read. With `--include-secrets` only the metadata of service account token
  Secrets is requested. RBAC has no metadata-only permission, so the role in
  [deploy/clusterrole-secrets.yaml](deploy/clusterrole-secrets.yaml) could read values; the guard is what
  stops kubepicket from asking for them.
- Snapshots contain no container env values, args or raw component flags, and are written with mode 0600.
- A scan contacts nothing but the cluster. CVE data is embedded in the binary.
- Remote mode has no default scope, looks at a fixed port list, caps a scan at 1024 addresses and asks for confirmation.
- No command execution, no resource creation, no reuse of found tokens, no exploits.

See [SECURITY.md](SECURITY.md).

## Reading the result

| Status | Meaning |
| --- | --- |
| OPEN | open by configuration |
| UNKNOWN | the check's input could not be read (no permission, managed control plane, `--include-secrets` not given) |
| SUPPRESSED | shipped by Kubernetes or the installer, or present in `--baseline`. Shown in JSON only |

Suppression applies to findings, not to the graph. A privileged kube-proxy is not reported as a
finding, but the path through it exists and `--all` shows it.

## Checks

54 checks in four areas: RBAC (R), workloads (W), control plane (C), network (N). Each is one YAML
file with a CEL expression, its own test fixtures and an OWASP Kubernetes Top 10 mapping.
To add one, see [docs/checks.md](docs/checks.md). `--checks-dir` loads checks from outside the binary.

## Limits

- Group membership lives outside the cluster (OIDC, certificates) and is not visible.
- A workload counts as exposed when a NodePort or LoadBalancer Service, an Ingress, a Gateway API
  HTTPRoute or GRPCRoute, or an Istio VirtualService bound to a gateway reaches it. Whether that
  gateway is itself internal-only is not checked.
- Permissions granted outside RBAC (EKS access entries, GKE IAM) are not visible.
- Kyverno policies (ClusterPolicy, Policy, ValidatingPolicy) and Gatekeeper constraints are recognized by
  the fields they mention, not evaluated rule by rule. A namespace counts as protected only when
  enforcing policies deny privileged containers, hostPath volumes and host namespaces there; policies
  scoped by label selectors, and Kubernetes ValidatingAdmissionPolicy, are not counted.
  `--ignore-policies` shows the result as if no such policy existed.
- Pod mode reviews permissions per namespace and can usually not list namespaces. Name them with
  `--namespaces` or merge with a kubeconfig snapshot.
- CVE matching uses the API server's version and each node's kubelet version; other components are assumed to match the API server.
- Add-ons (Cilium, Istio, Argo CD, CoreDNS, ingress-nginx and about twenty more) are matched by the
  version in their image tag against advisories from [OSV](https://osv.dev/). An image tagged `latest`
  or built in-house is not judged; a vendor build that backports fixes under the same tag still
  matches; an advisory about an optional feature matches whether or not the feature is on.
- Findings and paths that belong to a well-known add-on (Argo CD, Velero, Flux, Prometheus operator
  and others, named by image path) are marked as such, not hidden: their broad rights are often by
  design. The name comes from the image path, so it is a label, never a reason to trust the workload.
- `images --format json` lists images, not the packages inside them: kubepicket never pulls an image.
- Built for self-managed clusters. Default-install noise was verified on kubeadm (kind, Kubernetes 1.34 to 1.37)
  and k3s. Other installers and managed services (EKS, GKE, AKS) are not covered: their own components may be
  reported, so review the first report and keep it as `--baseline`.
- Not in scope: scanning image contents, full CIS compliance, runtime detection, admission control.

Docs: [docs/](docs/index.md) · Design: [docs/design.md](docs/design.md) · License: Apache 2.0
