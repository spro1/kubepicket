# Getting started

This page takes you from nothing to a report you can act on: install, give the scan the rights it
needs, run it, read the result, fix, and check again.

> Use kubepicket only on clusters and hosts you own or are authorized to test.

## Install

Download the archive for your platform from the
[releases page](https://github.com/spro1/kubepicket/releases/latest) and put `kubepicket` on your PATH.
Each release carries `checksums.txt`, an SBOM per archive, and a keyless
[cosign](https://docs.sigstore.dev/) signature of the checksums:

```sh
sha256sum --check --ignore-missing checksums.txt
cosign verify-blob checksums.txt --signature checksums.txt.sig --certificate checksums.txt.pem \
  --certificate-identity-regexp '^https://github.com/spro1/kubepicket/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Or install with Go:

```sh
go install github.com/spro1/kubepicket/cmd/kubepicket@latest
```

Or build from source (Go 1.27):

```sh
git clone https://github.com/spro1/kubepicket && cd kubepicket
make build            # writes bin/kubepicket
make image            # optional: a distroless container image, for pod mode
```

kubepicket is a single static binary. It needs nothing in the cluster and no network access other
than to the cluster itself.

As a kubectl plugin, put the binary on your PATH under the name `kubectl-picket` and run `kubectl picket scan`.

## Permissions

A scan needs `get` and `list`, nothing more. Cluster-admin works but is not required.

| What you want | Apply | Grants |
| --- | --- | --- |
| A normal scan | [deploy/clusterrole.yaml](https://github.com/spro1/kubepicket/blob/main/deploy/clusterrole.yaml) | get/list on namespaces, nodes, pods, service accounts, RBAC objects, Services, Ingresses, routes, network policies, policy engine objects; get on the `kubelet-config` ConfigMap |
| `--include-secrets` | [deploy/clusterrole-secrets.yaml](https://github.com/spro1/kubepicket/blob/main/deploy/clusterrole-secrets.yaml) as well | list on Secrets. kubepicket asks for metadata only, but RBAC cannot express that: this role could read values |
| `--node-configz` | get on `nodes/proxy` | not in the minimal role, because `nodes/proxy` is itself a powerful permission |
| `--verify` | create on `subjectaccessreviews` | not in the minimal role |

Creating a dedicated identity for scans:

```sh
kubectl create namespace kubepicket
kubectl create serviceaccount scanner -n kubepicket
kubectl apply -f deploy/clusterrole.yaml
kubectl create clusterrolebinding kubepicket --clusterrole=kubepicket --serviceaccount=kubepicket:scanner
kubectl create rolebinding kubepicket-kubelet-config -n kube-system \
  --role=kubepicket-kubelet-config --serviceaccount=kubepicket:scanner
```

These commands are yours to run; kubepicket itself never creates anything.

If a permission is missing the scan still runs. The checks that depend on what could not be read
report `UNKNOWN` instead of passing silently.

## First scan

```sh
kubepicket scan                       # current kubeconfig context
kubepicket scan --context staging     # another context
kubepicket scan --kubeconfig ./admin.conf
```

To try it without touching a real cluster, `make demo` starts a deliberately vulnerable
[kind](https://kind.sigs.k8s.io/) cluster and scans it. The examples below come from that cluster.
`make demo-clean` removes it.

## Reading the report

The report has four parts, in the order you should read them.

### 1. Header and summary

```
Cluster kind-kubepicket-demo (v1.37.0, 2 nodes, 17 pods)  ·  kubeconfig mode  ·  read-only

Summary   Critical 2   High 7   Medium 12   Low 4   Unknown 0   (suppressed 59)
```

The summary counts `OPEN` findings. `suppressed` are defaults shipped by Kubernetes or the
installer, such as the privileged kube-proxy; they are left out so the report shows what you can change.

### 2. Privilege escalation paths

```
Privilege escalation paths  (7, 20 starting from system components hidden: --all)
  P-001  User system:anonymous → cluster-admin  (9 steps)  fafbf6d52546
      ─ MEMBER_OF              → Group system:unauthenticated
      ─ CAN_READ_SECRET (R04)  → all namespaces: secrets
      ─ IN_SCOPE               → namespace ci: secrets
      ─ IN_SCOPE               → Secret ci/ci-bot-token
      ─ TOKEN_OF (R12)         → ServiceAccount ci/ci-bot
      ─ CAN_CREATE_POD (R06)   → namespace monitoring: create pods
      ─ ESCAPES_TO (W06)       → any node
      ─ IN_SCOPE               → Node kubepicket-demo-control-plane
      ─ CONTROLS               → cluster-admin
  P-002  Deployment shop/web → cluster-admin  (5 steps)  0a004ce1fde0
      reachable from outside the cluster: Service/shop/web
      ─ USES                   → ServiceAccount shop/web
      ─ CAN_EXEC (R05)         → namespace ops: all pods
      ...
```

Each path reads top to bottom: who starts, what each step lets them take, and where they end.

- **The first line** names the entry point and the target (`cluster-admin`, `node-root` or
  `all-secrets`). The hex string is the path's fingerprint, stable across runs; the `P-001` number is not.
- **Each step** is an edge. The ID in brackets is the check behind it: `kubepicket explain R06` tells you what it means.
- **Order is likelihood.** Anonymous and any-authenticated entries come first, then running
  workloads, then service accounts no pod uses. Within a tier, workloads reachable from outside the
  cluster come first, then workloads running an add-on version with known vulnerabilities, then shorter paths.
- **Lines under the first one** tell you more about the entry point: `reachable from outside the cluster`,
  `runs a version with known vulnerabilities`, `starts at a well-known add-on` (its rights are often
  by design), and with `--verify`, `permissions checked with the API server: confirmed` or `denied`.

Paths that start from Kubernetes' own components are hidden, because you cannot usefully change
them. `--all` lists them.

### 3. Cut here first

```
Cut here first  (paths left with no other route once this is fixed)
  1. ClusterRoleBinding ops-admin  (paths blocked: 3)  remove the binding or reduce the role's permissions
  2. Namespace monitoring  (paths blocked: 3)  enforce pod-security baseline or stricter
  3. RoleBinding monitoring/ci-deploy  (paths blocked: 3)  remove the binding or reduce the role's permissions
  4. Secret ci/ci-bot-token  (paths blocked: 2)  delete the long-lived token Secret
```

This is the work list. An object is listed only if fixing it leaves the affected entry points with
**no other route**: the count is computed by removing the object and searching again, not by
counting how often it appears.

### 4. Findings

```
Findings
  HIGH      R06   Permission to create pods or workloads (run as another service account; node escape where PSA is absent)
                  ServiceAccount ci/ci-bot  ←  RoleBinding monitoring/ci-deploy  [P-001 P-006 P-007]
                  Role/monitoring/deployer ns=monitoring verbs=[create get list] resources=[pods]
                  fix: Limit workload creation to the namespaces that need it and enforce PSA baseline or stricter there.
```

Each finding shows the check, who is affected and through which binding, the evidence, the fix, and
the paths it takes part in. Subjects that hold the same role are listed together on one finding.
A finding with no path in brackets is a weakness that does not, by itself or with what else was
found, lead to a target.

## Fix and check again

Before changing anything, ask what the change would achieve:

```sh
kubepicket scan --assume-fixed ClusterRoleBinding/ops-admin,Namespace/monitoring
```

kubepicket removes those objects from the graph and reports the paths left, per target. A subject
that loses its route to cluster-admin may still reach a lesser target; that path only appears once
the greater one is gone.

After the change, compare:

```sh
kubepicket collect -o before.json     # before the fix
kubepicket collect -o after.json      # after
kubepicket diff before.json after.json
```

## Keep it quiet: baseline and accepted findings

The first report of a real cluster usually contains findings you have reviewed and accept. Two ways
to keep them out of the next report:

```sh
kubepicket scan --format json -o baseline.json     # once
kubepicket scan --baseline baseline.json           # later: only what is new
```

Or accept single findings, with a reason, in `.kubepicket.yaml`:

```yaml
ignore:
  - fingerprint: b684238fc54c
    reason: "backup job needs the host disk; reviewed 2026-12"
```

Both report the finding as `SUPPRESSED` instead of dropping it, and neither removes anything from
the graph: an accepted weakness still shows up in the paths it enables.

## Next

- Every command, flag and output format: [Usage](usage.md)
- What each check means: [Check reference](check-reference.md)
- How the paths are computed and what is not verified: [Design](design.md)
