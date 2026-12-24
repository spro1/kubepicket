<p align="center">
  <img src="docs/assets/banner.svg" alt="kubepicket: find the path to cluster-admin and cut it" width="100%">
</p>

<p align="center">
  <b>Finds what is open in a Kubernetes cluster and shows how it leads to cluster-admin.</b><br>
  One Go binary. No agent, no database, nothing installed in the cluster. It only reads.
</p>

<p align="center">
  <a href="https://github.com/spro1/kubepicket/releases/latest"><img alt="Release" src="https://img.shields.io/github/v/release/spro1/kubepicket?color=58a6ff"></a>
  <a href="https://github.com/spro1/kubepicket/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/spro1/kubepicket/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="License: Apache 2.0" src="https://img.shields.io/badge/license-Apache%202.0-blue">
  <img alt="Go 1.27" src="https://img.shields.io/badge/go-1.27-00ADD8">
  <img alt="Kubernetes 1.34 to 1.37" src="https://img.shields.io/badge/kubernetes-1.34%20to%201.37-326CE5">
  <img alt="54 checks" src="https://img.shields.io/badge/checks-54-success">
  <img alt="Read-only" src="https://img.shields.io/badge/cluster%20access-read--only-success">
</p>

<p align="center">
  <a href="https://spro1.github.io/kubepicket/"><b>Documentation site</b></a> ·
  <a href="docs/getting-started.md">Getting started</a> ·
  <a href="docs/usage.md">Usage</a> ·
  <a href="docs/check-reference.md">Checks</a> ·
  <a href="docs/design.md">Design</a> ·
  <a href="SECURITY.md">Security</a>
</p>

> Use kubepicket only on clusters and hosts you own or are authorized to test.

## Why

Most scanners return a list. In that list, "this service account may create pods" and "this namespace
has no Pod Security Admission" are two unrelated medium findings. Together they are a route to the
control plane.

kubepicket connects the findings into a graph, and answers three questions:

1. **From where can an attacker start?** An anonymous user, a workload published outside the cluster, a service account.
2. **How far do they get?** To cluster-admin, to root on a node, or to every Secret.
3. **Which single fix cuts the most routes?**

```
$ kubepicket scan --include-secrets
Cluster kind-kubepicket-demo (v1.37.0, 2 nodes, 17 pods)  ·  kubeconfig mode  ·  read-only

Summary   Critical 2   High 7   Medium 12   Low 4   Unknown 0   (suppressed 59)

Privilege escalation paths  (7, 20 starting from system components hidden: --all)
  P-002  Deployment shop/web → cluster-admin  (5 steps)  0a004ce1fde0
      reachable from outside the cluster: Service/shop/web
      ─ USES                   → ServiceAccount shop/web
      ─ CAN_EXEC (R05)         → namespace ops: all pods
      ─ IN_SCOPE               → Pod ops/ops-controller-9b749f578-d6bp6
      ─ USES                   → ServiceAccount ops/ops-controller
      ─ CAN_ESCALATE (R01)     → cluster-admin
  P-006  ServiceAccount ci/ci-bot → cluster-admin  (4 steps)  b24b9aa6082b
      ─ CAN_CREATE_POD (R06)   → namespace monitoring: create pods
      ─ ESCAPES_TO (W06)       → any node
      ─ IN_SCOPE               → Node kubepicket-demo-control-plane
      ─ CONTROLS               → cluster-admin
  ...

Cut here first  (paths left with no other route once this is fixed)
  1. ClusterRoleBinding ops-admin  (paths blocked: 3)  remove the binding or reduce the role's permissions
  2. Namespace monitoring  (paths blocked: 3)  enforce pod-security baseline or stricter
  3. RoleBinding monitoring/ci-deploy  (paths blocked: 3)  remove the binding or reduce the role's permissions

Findings
  CRITICAL  W03   Sensitive hostPath mount
                  Pod ops/backup-0  [P-005]
                  hostPaths=[/]
                  fix: Remove the hostPath or replace it with a narrow read-only path.
  ...
```

The CI bot in path P-006 may only create pods in one namespace. That namespace has no Pod Security
Admission, so the bot can start a privileged pod on any node, including the control plane:

```mermaid
flowchart LR
  n0["ServiceAccount ci/ci-bot"]
  n1["namespace monitoring: create pods"]
  n0 -->|"CAN_CREATE_POD R06"| n1
  n2["any node"]
  n1 -->|"ESCAPES_TO W06"| n2
  n3["Node kubepicket-demo-control-plane"]
  n2 -->|"IN_SCOPE"| n3
  n4["cluster-admin"]
  n3 -->|"CONTROLS"| n4
```

(`kubepicket paths --from ServiceAccount/ci/ci-bot --format mermaid` draws this.)

<details>
<summary><b>The same scan as one HTML file</b> (<code>--format html</code>)</summary>
<br>
<img src="docs/assets/report.png" alt="kubepicket HTML report: escalation paths with the check behind each step" width="820">
</details>

## What it does

| | |
| --- | --- |
| **Escalation paths** | Every route from an entry point to cluster-admin, node root or all Secrets, with the check and the object behind each step. |
| **Fix ranking** | "Cut here first": the objects whose fix leaves the most paths with no other route. `--assume-fixed` shows what would be left. |
| **54 checks** | RBAC, workloads, control plane and network. Each is one YAML file with a CEL rule, test fixtures and an OWASP Kubernetes Top 10 mapping. |
| **Three viewpoints** | A read-only auditor (kubeconfig), a compromised pod (`--pod`), an outsider without credentials (`--remote`). They merge into one graph. |
| **Known vulnerabilities** | CVEs for the running Kubernetes version, and advisories for about twenty add-ons (Cilium, Istio, Argo CD, CoreDNS, ingress-nginx, ...) matched by image tag. The data is embedded; a scan contacts nothing but the cluster. |
| **Exposure** | Workloads published by a NodePort or LoadBalancer Service, an Ingress, a Gateway API route or an Istio VirtualService are listed first. |
| **Policy engines** | Namespaces where enforcing Kyverno policies, Gatekeeper constraints or Kubernetes ValidatingAdmissionPolicy bindings deny node access count as protected, like Pod Security Admission. |
| **Reports** | Table, JSON, Markdown, HTML, SARIF, JUnit, Mermaid, DOT, and a CycloneDX image inventory. |
| **CI and air-gapped use** | `--fail-on`, `--baseline`, `diff`; `collect` on site and `analyze` elsewhere. |

## Quick start

Download a binary for Linux, macOS or Windows from the
[releases page](https://github.com/spro1/kubepicket/releases/latest), or install with Go.
The container image is `ghcr.io/spro1/kubepicket`.

```sh
go install github.com/spro1/kubepicket/cmd/kubepicket@latest

kubepicket scan                               # the current kubeconfig context
kubepicket scan --format html -o report.html  # the same as one HTML file
kubepicket explain R06                        # what a check looks for and how to fix it
```

Building from source needs Go 1.27: `make build` writes `bin/kubepicket`.

No cluster at hand? `make demo` starts a deliberately vulnerable [kind](https://kind.sigs.k8s.io/) cluster
and scans it; `make demo-clean` removes it.

Cluster-admin rights are not needed. The scan runs with `get` and `list` on the resources in
[deploy/clusterrole.yaml](deploy/clusterrole.yaml); see [Getting started](docs/getting-started.md#permissions).

## Three viewpoints, one graph

| Mode | Assumes | Needs | Finds |
| --- | --- | --- | --- |
| `scan` | a read-only auditor | a kubeconfig with get/list | excessive RBAC, dangerous workloads, control plane flags, known vulnerabilities, all escalation paths |
| `scan --pod` | one pod is compromised | to run inside a pod | what the mounted token may do, whether the container reaches its node, kubelet, etcd and metadata reachability |
| `scan --remote <host\|CIDR>` | an outsider without credentials | a target you name | API servers, kubelets and etcd that answer, version disclosure, exposed dashboards |

Snapshots from different viewpoints of the same cluster merge into one graph:

```sh
kubepicket collect -o audit.json          # on your workstation
kubepicket collect --pod -o pod.json      # inside the pod
kubepicket analyze audit.json pod.json    # the pod's foothold, with the auditor's knowledge
```

`--active` (pod and remote mode) sends one unauthenticated read to each endpoint found, to tell
"the port is reachable" from "it really answers anonymous requests". Every request is listed in the report.

## Common tasks

```sh
# Look closer
kubepicket scan --include-secrets          # follow long-lived token Secrets (metadata only)
kubepicket scan --node-configz             # read every kubelet's live configuration (needs nodes/proxy)
kubepicket scan --verify                   # have the API server confirm the permissions behind each path
kubepicket scan --all                      # also show paths that start from system components

# Narrow down
kubepicket scan --namespace shop,payments  # only what belongs to these namespaces
kubepicket scan --severity high            # only high and critical findings
kubepicket paths --from ServiceAccount/ci/ci-bot --to cluster-admin

# Plan the fix
kubepicket scan --assume-fixed ClusterRoleBinding/ops-admin   # which paths are left afterwards
kubepicket diff old.json new.json                             # what appeared and what was fixed

# Automate
kubepicket scan --baseline report.json --fail-on high         # CI: fail only on new high findings
kubepicket scan --format sarif -o kubepicket.sarif            # code scanning; junit for test reports

# Schedule
kubectl apply -f deploy/clusterrole.yaml -f deploy/cronjob.yaml   # a daily scan inside the cluster

# Inventory
kubepicket images                                   # container images in use and the add-ons among them
kubepicket images --format json > images.cdx.json   # CycloneDX, as input for an image scanner
```

As a kubectl plugin: put the binary on your PATH as `kubectl-picket`, then run `kubectl picket scan`.

Every command, flag, output format and the settings file are described in [docs/usage.md](docs/usage.md).

## Safety

kubepicket is built to be run against production clusters by people who are careful with them.

- **Read-only, enforced.** Every request to the Kubernetes API passes a transport guard that refuses
  anything but GET before it is sent. Two review requests are the exceptions, because the API only
  answers them to a POST and stores nothing: pod mode's SelfSubjectRulesReview, and
  SubjectAccessReview when you pass `--verify`.
- **Secret values are never read.** With `--include-secrets` only the metadata of service account
  token Secrets is requested. RBAC has no metadata-only permission, so the role in
  [deploy/clusterrole-secrets.yaml](deploy/clusterrole-secrets.yaml) could read values; the guard is
  what stops kubepicket from asking for them.
- **Nothing sensitive is stored.** Snapshots hold no container env values, arguments or raw
  component flags, and are written with mode 0600.
- **Nothing is sent anywhere.** A scan contacts the cluster and nothing else. Vulnerability data is embedded in the binary.
- **Remote mode is opt-in.** No default scope, a fixed port list, at most 1024 addresses, and a confirmation question.
- **No exploitation.** No command execution, no resource creation, no reuse of tokens it finds.

Details and how to report a vulnerability: [SECURITY.md](SECURITY.md).

## Reading the result

| Status | Meaning |
| --- | --- |
| `OPEN` | open by configuration |
| `UNKNOWN` | the check's input could not be read (no permission, a control plane that is not visible, `--include-secrets` not given) |
| `SUPPRESSED` | shipped by Kubernetes or the installer, present in `--baseline`, or accepted in the settings file. JSON only |

Suppression applies to findings, not to the graph. A privileged kube-proxy is not reported as a
finding, but the path through it exists and `--all` shows it.

Findings and paths that belong to a well-known add-on (Argo CD, Velero, Flux and others) are marked
`add-on`, not hidden: their broad rights are often by design, and the mark lets you read your own
workloads first. The name comes from the image path, so it is a label, never a reason to trust the workload.

Exit codes: `0` ok, `1` `--fail-on` matched, `2` error.

## Checks

| Area | IDs | Examples |
| --- | --- | --- |
| RBAC | R01 to R20 | cluster-admin bindings, anonymous access, `escalate`/`bind`/`impersonate`, pod creation, `pods/exec`, token minting, Secret access, webhook and namespace modification |
| Workloads | W01 to W13 | privileged containers, host namespaces, sensitive hostPath mounts, dangerous capabilities, namespaces without Pod Security Admission |
| Control plane | C01 to C13 | anonymous API server or kubelet, open etcd, missing audit log or encryption at rest, known vulnerabilities in Kubernetes and add-ons |
| Network | N01 to N07 | namespaces without a NetworkPolicy, reachable cloud metadata, exposed management services, open kubelet ports |

The full list is in the [check reference](docs/check-reference.md); `kubepicket explain <ID>` prints one.
To add your own, see [Writing a check](docs/checks.md). `--checks-dir` loads checks from outside the binary.

## Scope and limits

kubepicket is built for **self-managed clusters**. Default-install noise is verified on kubeadm
(kind, Kubernetes 1.34 to 1.37) and k3s. On other installers and on managed services (EKS, GKE, AKS)
the distribution's own components may be reported: review the first report and keep it as `--baseline`.

What it cannot see or does not do:

- **Group membership** lives outside the cluster (OIDC, certificates) and is not visible. Neither
  are permissions granted outside RBAC, such as cloud IAM.
- **Exposure** means a Service, Ingress or route points at the workload. Whether the gateway behind
  it is internal-only is not checked.
- **Admission policies** (Kyverno, Gatekeeper, Kubernetes ValidatingAdmissionPolicy) are recognised
  by the fields they mention, not evaluated rule by rule. A namespace counts as protected only when
  enforcing policies deny privileged containers, hostPath volumes and host namespaces there.
  Policies scoped by label selectors are not counted; policy exceptions, match conditions and
  parameters are not evaluated. `--ignore-policies` gives the strict view.
- **Add-on vulnerabilities** are matched by the version in the image tag against advisories from
  [OSV](https://osv.dev/). An image tagged `latest` or built in-house is not judged; a vendor build
  that backports fixes under the same tag still matches; an advisory about an optional feature
  matches whether or not the feature is on.
- **Kubernetes CVEs** are matched by the API server's version and each node's kubelet version;
  other components are assumed to match the API server.
- **Images are listed, not opened.** kubepicket never pulls an image; pass the CycloneDX inventory
  to an image scanner for that.
- **Pod mode** reviews permissions per namespace and can usually not list namespaces. Name them
  with `--namespaces` or merge with a kubeconfig snapshot.
- **A path is a possibility, not a proof.** kubepicket reads configuration and never performs a
  technique. `--verify` confirms that the permissions were read correctly, not that the step works.

Not in scope: scanning image contents, full CIS compliance, runtime detection, admission control.

## Documentation

The pages below are also published at **[spro1.github.io/kubepicket](https://spro1.github.io/kubepicket/)**.

| Page | For |
| --- | --- |
| [Getting started](docs/getting-started.md) | installing, the permissions a scan needs, reading the first report |
| [Usage](docs/usage.md) | every command and flag, output formats, the settings file, CI, air-gapped sites |
| [Check reference](docs/check-reference.md) | what each check looks for and how to fix it |
| [Writing a check](docs/checks.md) | adding a check, the snapshot collections and their fields |
| [Schemas and compatibility](docs/schema.md) | the JSON report, snapshot versions, what will not change |
| [Design](docs/design.md) | pipeline, graph model, safety principles, what is and is not verified |

## Contributing

Issues and pull requests are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md). kubepicket stays
read-only; a change that sends anything other than a GET will not be merged.

## License

[Apache 2.0](LICENSE)
