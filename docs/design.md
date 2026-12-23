# Design

kubepicket answers one question about a Kubernetes cluster: **from where an attacker can plausibly
start, how far do they get, and which single fix cuts the most routes.** A list of findings does not
answer that. "May create pods" and "namespace without pod security" are two medium items until you
see that together they are a route to the control plane.

## Pipeline

```
collect  ->  snapshot  ->  checks (CEL)  ->  graph  ->  report
```

| Stage | Package | Rule |
| --- | --- | --- |
| Collect | `collect` | The only stage that talks to the cluster. GET only, enforced at the transport. |
| Snapshot | `snapshot` | Normalized, credential-free JSON. Everything after this runs offline. |
| Checks | `check`, `checks/*.yaml` | One YAML file per check: a CEL expression over one snapshot item, with its own fixtures. |
| Graph | `graph` | Edges are attack techniques, written in Go. Reverse breadth-first search from the targets. |
| Report | `report` | table, JSON, Markdown, SARIF, JUnit, HTML, Mermaid, DOT. |

Checks are data and edges are code on purpose. A check is a yes/no question about one object, which
contributors can add without knowing the engine. An edge claims "whoever holds A can take B", which
needs the compound reasoning RBAC requires (`bind` is harmless without the right to create a binding).

## Viewpoints

| Mode | Assumes | Reads |
| --- | --- | --- |
| kubeconfig | a read-only auditor | RBAC, workloads, namespaces, nodes, Services, Ingresses, Gateway API routes, Istio VirtualServices, static pod flags, kubelet config |
| pod | one pod is compromised | SelfSubjectRulesReview for the mounted token, `/proc` for the container's own isolation, the node's ports |
| remote | an outsider without credentials | a fixed list of ports on hosts you name |

Each mode fills the same snapshot collections, so the same checks and the same graph apply. A check
whose input collection a mode never fills is skipped silently; one whose collection could not be read
is reported as UNKNOWN. Snapshots of one cluster from different modes merge into one graph.

## Graph model

- **Targets**: `cluster-admin`, `node-root`, `all-secrets`.
- **Entries**: anonymous and any authenticated user (tier 0), running workloads (tier 1), service
  accounts no pod uses (tier 2). Workloads published by a NodePort or LoadBalancer Service, an
  Ingress, a Gateway API route or an Istio VirtualService are listed first within their tier, then workloads that run an add-on version with known
  vulnerabilities: a way in from outside and a known flaw make the likelier foothold.
- **Scope nodes** (`all pods of namespace X`, `any node`, ...) keep the graph at subjects + objects
  edges instead of subjects x objects.
- **Every edge names its cause**: the binding, workload, namespace, Secret or component to change.
- **Choke points** are computed, not counted: an object is reported only if removing its edges leaves
  the affected entries with no other route.

### Edge types

An edge reads "whoever holds the left side can take the right side". The check named on an edge is
the finding that explains it.

| Edge | Meaning | Behind it |
| --- | --- | --- |
| `USES` | a workload or pod acts as its service account | |
| `MEMBER_OF` | a subject belongs to a group | |
| `HOSTS` | root on a node reaches every pod on it | |
| `IN_SCOPE` | membership in a scope node (`all pods of namespace X`, `any node`) | |
| `CONTROLS` | a control plane node holds cluster-admin credentials | |
| `ESCAPES_TO` | a container, or whoever may create one, reaches the node | W01 to W04, W06, R18, R19 |
| `CAN_CREATE_POD` | may create workloads in a namespace | R06, R17 |
| `CAN_RUN_AS` | creating a pod means running as any service account of the namespace | |
| `CAN_EXEC` | may exec into pods | R05 |
| `CAN_READ_SECRET` | may read Secrets | R04, R13 |
| `TOKEN_OF` | a Secret holds a service account's long-lived token | R12 |
| `CAN_MINT_TOKEN` | may issue a token for a service account | R09, R15 |
| `CAN_IMPERSONATE` | may act as other users or groups | R07b, R11 |
| `CAN_ESCALATE` | may grant itself more rights, or already holds everything | R01, R03, R07a, C02 |
| `CAN_PROXY_NODE` | reaches the kubelet API | R08, C03 |
| `EXPOSES` | an endpoint answered without credentials | C01, C05, N05 |

Suppression (system components, baseline, `ignore`) applies to findings only. The graph always
contains every edge; `--all` shows the paths that start from system components.

## Safety principles

1. Read-only. A transport guard refuses anything but GET before it is sent. The one exception is the
   pod mode's SelfSubjectRulesReview and `--verify`'s SubjectAccessReview, which the API only answers to a POST.
2. Secret values are never requested. With `--include-secrets` only object metadata is asked for, and
   the guard refuses any other request for Secrets.
3. No exploitation: no command execution, no resource creation, no reuse of a token that was found.
4. A snapshot holds no container env values, arguments or raw component flags, and is written 0600.
5. Remote mode has no default scope, a fixed port list, a cap of 1024 addresses and a confirmation.
6. A scan contacts nothing but its target. CVE data is embedded and matched offline.
7. A settings file can shape the report but cannot choose what is scanned.

## Scope and status

Built for self-managed clusters. Default-install noise is verified on kubeadm (kind, Kubernetes 1.34
to 1.37) and k3s; the k3s default install is kept as a regression snapshot.

Not verified:

- Other installers (kubespray, RKE2) and managed services (EKS, GKE, AKS). On those the
  distribution's own components may be reported; review the first report and keep it as `--baseline`.
- The release workflow and goreleaser configuration have not been run, so there are no published binaries yet.
- The escalation edges for Secret creation (R15), webhook configuration (R17), CSR approval (R11),
  namespace relabelling (R18) and hostPath PersistentVolumes (R19) are covered by unit tests, not by
  performing the technique on a cluster. kubepicket never performs them either.
- Collection time on a large cluster. Analysis of a synthetic 5,000-pod snapshot takes under 0.1 s.

Policy engines: where Pod Security Admission is not set, a namespace still counts as protected when
enforcing Kyverno policies, Gatekeeper constraints or Kubernetes ValidatingAdmissionPolicy bindings
(action `Deny`) deny privileged containers, hostPath volumes and host namespaces there. A namespace
selector that only names namespaces (`kubernetes.io/metadata.name`) is followed; any other selector
leaves the policy uncounted. Policies are recognized by the fields they mention, not evaluated. Audit-mode policies, policies
scoped by label selectors, system namespaces and the engine's own namespace never count. On Kyverno
1.20 and later the `kyverno.io` ClusterPolicy and Policy kinds are not counted either: that version
keeps them readable but no longer executes them.

The reading was compared with what admission really does, by server-side dry run of a privileged, a
hostPath and a host-namespace pod on a kind cluster: Kyverno 1.14 (ClusterPolicy), Kyverno 1.20
(ValidatingPolicy, NamespacedValidatingPolicy), Gatekeeper 3.24 (the library's pod security
constraints) and a ValidatingAdmissionPolicy on Kubernetes 1.37, each in audit and in enforcing mode. Every namespace reported as protected denied all
three pods, and none reported as unprotected did. Policy exceptions, match conditions and parameters
were not part of that comparison. `--ignore-policies` gives the strict view.

`--verify` asks the API server (SubjectAccessReview) whether the permissions behind each path
really hold and marks the path `confirmed` or `denied`. It is the second and last write-shaped
request kubepicket can send, only on request; the server answers it and stores nothing. It confirms
that RBAC was read correctly, not that the technique built on the permission works.

`--assume-fixed` removes the named objects from the graph and reports the paths left, per target: a
subject that loses its route to cluster-admin may still reach a lesser target, which is only listed
once the greater one is gone.

Known limits: group membership and permissions granted outside RBAC are invisible; every Gateway and Ingress is taken as reachable from outside,
including internal-only ones; pod mode reviews permissions per namespace.

Out of scope: scanning image contents (add-ons are matched by image tag only), full CIS compliance, runtime detection, admission control.
