# Writing a check

A check is one YAML file in `checks/`. It is evaluated against one collection of the snapshot and
produces findings. It never talks to the cluster and cannot define a request.

```yaml
id: R09                       # area letter + number: R RBAC, W workload, C control plane, N network
title: "Permission to create serviceaccounts/token"
severity: high                # low | medium | high | critical
input: grants                 # the snapshot collection whose items are evaluated
match: >                      # CEL, must return bool; `item` is one element of the collection
  !item.wildcard && item.apiGroups.exists(g, g in ['', '*'])
  && item.verbs.exists(v, v in ['create', '*'])
  && item.resources.exists(r, r in ['serviceaccounts/token', 'serviceaccounts/*', '*'])
mitre: ["credential-access"]
owasp: ["K02"]                # OWASP Kubernetes Top 10 (2025), optional
remediation: "Remove token creation or name the target service accounts in resourceNames."
references:
  - https://kubernetes.io/docs/concepts/security/rbac-good-practices/
tests:                        # required: at least one item that must match and one that must not
  match:
    - {"apiGroups": [""], "resources": ["serviceaccounts/token"], "verbs": ["create"]}
  nomatch:
    - {"apiGroups": [""], "resources": ["serviceaccounts"], "verbs": ["create"]}
```

Optional fields: `aggregate: true` (one finding listing all matching items, for cluster-wide posture
such as "namespaces without a NetworkPolicy") and `requires: [network]` (other collections the verdict
depends on; if one could not be read the check reports UNKNOWN instead of passing).

## Collections

| `input` | Item type (`snapshot/snapshot.go`) | Filled by |
| --- | --- | --- |
| `grants` | `Grant`: one subject × one RBAC rule | kubeconfig, pod |
| `workloads` | `Workload`: top-level owner with its pods | kubeconfig, pod (itself) |
| `namespaces` | `Namespace` | kubeconfig |
| `apiserver`, `kubelet` | `Component` | kubeconfig (kubeadm-style clusters) |
| `secrets` | `Secret`: token Secret metadata | kubeconfig with `--include-secrets` |
| `services` | `Service` | kubeconfig |
| `endpoints` | `Endpoint`: what answered a network probe | pod, remote |
| `cves` | `CVE`: matched against the cluster version | all modes that know the version |

Field names in `match` are the JSON names in `snapshot.go`. They are type-checked when the check is
loaded: a typo is an error, not a silent pass.

A check does not know which mode produced the snapshot. If a collection was not looked at in a mode,
checks on it are skipped; if it was looked at but could not be read, they report UNKNOWN.

## Rules

- Keep `match` to what one item shows. If a verdict needs two collections, add a derived field to the
  snapshot type and fill it in the collector (`wildcard`, `sensitiveHostPaths`, `allowsPrivileged` are examples).
- Grant checks start with `!item.wildcard`, so a cluster-admin subject is reported once (R01/R03), not by every check.
- Defaults shipped by Kubernetes or an installer are suppressed by the engine (`system` on the item), not by the check.
- A check does not add graph edges. An edge is an attack technique and lives in `graph/graph.go`, with a test.

## Try it

```sh
go test ./check                                      # type-checks every check and runs its fixtures
kubepicket checks --checks-dir ./my-checks           # load checks from outside the binary
kubepicket analyze snap.json --checks-dir ./my-checks --checks X01
```
