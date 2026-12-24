# Usage

Every command, flag and output format. For a first run, start with [Getting started](getting-started.md).

## Commands

| Command | Does |
| --- | --- |
| `kubepicket scan` | collect from the cluster, run the checks, build the graph, print the report |
| `kubepicket collect -o snap.json` | collect only, and save a snapshot |
| `kubepicket analyze a.json [b.json ...]` | analyze saved snapshots offline; several viewpoints of one cluster merge into one graph |
| `kubepicket diff old.json new.json` | findings that appeared and findings that were fixed between two snapshots |
| `kubepicket paths --from <subject> [--to <target>] [snap.json]` | only the paths from one subject, optionally to one target |
| `kubepicket images [snap.json]` | container images in use, the workloads that run them, and the add-ons recognised |
| `kubepicket checks` | list the built-in checks |
| `kubepicket explain <check-id>` | what one check looks for, its rule, its mapping and how to fix it |
| `kubepicket version` | the version of the binary |

`kubepicket <command> -h` prints the flags. Commands that take a snapshot read the cluster instead when none is given.

## Viewpoints

### kubeconfig mode (default)

```sh
kubepicket scan [--kubeconfig <file>] [--context <name>]
```

Reads the cluster as a read-only auditor. The rights it needs are in
[Getting started](getting-started.md#permissions).

| Flag | Effect |
| --- | --- |
| `--include-secrets` | also collect the metadata of service account token Secrets, so paths can pass through a long-lived token (R12). Values are never requested |
| `--node-configz` | read each kubelet's live configuration instead of the ConfigMap kubeadm publishes. Needs get on `nodes/proxy` |
| `--verify` | ask the API server, with SubjectAccessReview, whether the permissions behind each path hold; paths are marked `confirmed` or `denied`. Live scans only |
| `--ignore-policies` | judge namespaces by Pod Security Admission only, as if no Kyverno, Gatekeeper or ValidatingAdmissionPolicy policy existed |

### Pod mode

```sh
kubectl run kubepicket --rm -it --restart=Never --image=ghcr.io/spro1/kubepicket -- scan --pod
```

Assumes the pod it runs in is compromised. It asks what the mounted token may do
(SelfSubjectRulesReview), reads `/proc` to see how isolated the container is, and checks whether the
node's kubelet, etcd and the cloud metadata address are reachable. You start the pod; kubepicket
never creates one. The image is published with every release as `ghcr.io/spro1/kubepicket:<version>` (linux/amd64 and
linux/arm64, distroless, not root, signed with cosign); `make image` builds it yourself.

A pod can usually not list namespaces, so permissions are reviewed in its own namespace only. Name
more with `--namespaces a,b`, or merge the result with a kubeconfig snapshot:

```sh
kubepicket collect --pod -o pod.json          # inside the pod
kubepicket analyze audit.json pod.json        # elsewhere
```

### Remote mode

```sh
kubepicket scan --remote 192.0.2.10,198.51.100.0/28
```

Looks at hosts from outside, without credentials: which of them answer as an API server, a kubelet,
etcd or a dashboard, and whether the version is disclosed.

- There is no default target. You name hosts or CIDRs, at most 1024 addresses in one scan.
- The port list is fixed: 443, 6443, 8443, 8080, 8001, 10250, 10255, 2379.
- kubepicket states the scope and asks whether you are authorized before any packet leaves. `--yes` answers for scripts.
- The settings file cannot set a target.

### Active validation

`--active`, in pod and remote mode, sends one unauthenticated GET to each endpoint found, for
example the kubelet's pod list. It turns "the port is open" into "it answers anonymous requests".
It is experimental. Every request sent is listed under `requests` in the JSON report.

## Shaping the report

| Flag | Effect |
| --- | --- |
| `--format <f>` | `table` (default), `json`, `markdown`, `html`, `sarif`, `junit`, `mermaid`, `dot` |
| `-o <file>` | write to a file instead of stdout |
| `--severity <s>` | show findings at or above `low`, `medium`, `high` or `critical` |
| `--namespace a,b` | only findings and paths of these namespaces; cluster-scoped findings are left out |
| `--checks R01,R06` | run only these checks |
| `--skip W11,W12` | run all but these |
| `--all` | also show paths that start from system components |
| `--baseline <report.json>` | findings present in an earlier JSON report are reported as `SUPPRESSED` |
| `--assume-fixed <objects>` | remove these objects from the graph and show the paths left. Named as under "Cut here first": `ClusterRoleBinding/name`, `Namespace/name`, `Deployment/ns/name`, ... |
| `--fail-on <s>` | exit 1 if an `OPEN` finding at or above this severity exists |
| `--checks-dir <dir>` | load additional check files ([Writing a check](checks.md)) |
| `--cve-feed <file>` | use this vulnerability data instead of the embedded data (`hack/cvegen` produces it) |
| `--config <file>` | settings file; default `.kubepicket.yaml` in the current directory, if present |

## Output formats

| Format | Use |
| --- | --- |
| `table` | reading in a terminal. Subjects that hold the same role share one finding |
| `markdown` | pull requests, wikis, tickets |
| `html` | one self-contained file to hand to someone |
| `json` | automation, `--baseline`. Its fields are a stable interface: [Schemas](schema.md) |
| `sarif` | code scanning views |
| `junit` | CI systems that show test reports |
| `mermaid`, `dot` | the path graph as a diagram |

`kubepicket images --format json` writes a [CycloneDX](https://cyclonedx.org/) 1.5 inventory of the
images in use. kubepicket never pulls an image; give this file to an image scanner to look inside them.

## Settings file

`.kubepicket.yaml` in the directory you run from, or `--config <file>`. The command line overrides it.

```yaml
checks: []                       # run only these
skip: [W11, W12]                 # or all but these
severity: medium
failOn: high
namespace: [shop, payments]
ignore:                          # reported as SUPPRESSED, not dropped
  - fingerprint: b684238fc54c    # from the report
    reason: "backup job needs the host disk; reviewed 2026-12"
```

- Unknown keys are an error, so a typo does not silently change a scan.
- Every `ignore` entry needs a reason.
- The file can shape the report only. It cannot name a kubeconfig, a context or a remote target: a
  file checked into a repository must not be able to point a scan somewhere.

## In CI

Fail a pipeline only on what is new:

```sh
kubepicket scan --format json -o baseline.json                 # once, reviewed and committed
kubepicket scan --baseline baseline.json --fail-on high        # in the pipeline
```

Or compare two points in time:

```sh
kubepicket diff yesterday.json today.json --fail-on high       # exit 1 on a new high finding
```

| Exit code | Meaning |
| --- | --- |
| 0 | ran, and `--fail-on` did not match |
| 1 | an `OPEN` finding at or above `--fail-on` exists (for `diff`: a new one) |
| 2 | error |

`UNKNOWN` and `SUPPRESSED` findings never cause exit code 1.

## Scheduled scans in the cluster

[deploy/cronjob.yaml](https://github.com/spro1/kubepicket/blob/main/deploy/cronjob.yaml) runs a
scan once a day from inside the cluster:

```sh
kubectl apply -f deploy/clusterrole.yaml     # the read-only roles
kubectl apply -f deploy/cronjob.yaml         # the daily scan, with the released image
kubectl create job first-run --from=cronjob/kubepicket -n kubepicket   # do not wait for the schedule
kubectl logs job/first-run -n kubepicket
```

- Without a kubeconfig, `scan` uses the pod's service account. The example binds it to the minimal
  roles only, and the report names the cluster `in-cluster`.
- The report goes to the job's log. With `--fail-on` the job fails when such a finding is open, so
  an existing alert on failed jobs covers it.
- The pod runs in a namespace that enforces the `restricted` Pod Security Standard: not root, no
  capabilities, read-only root filesystem.
- A cluster's own version usually has known CVEs. To be alerted only about configuration, add
  `--skip C07,C13`, or keep a reviewed baseline.

## Air-gapped sites

Collection and analysis are separate, and analysis needs no network:

```sh
kubepicket collect -o snap.json      # on site
kubepicket analyze snap.json         # anywhere else, any time later
```

A snapshot holds no Secret values, tokens, container env values, arguments or raw component flags,
and is written with mode 0600. It does hold names: namespaces, workloads, service accounts, roles,
images and node names. Treat it as internal.

Vulnerability data is embedded at build time. To use newer data without a new binary, run
`go run ./hack/cvegen > cves.json` on a connected machine and pass `--cve-feed cves.json`.

## Recipes

```sh
# What can this service account reach?
kubepicket paths --from ServiceAccount/ci/ci-bot

# Is anything outside kube-system able to reach all Secrets?
kubepicket paths --to all-secrets

# What is left after the two top fixes?
kubepicket scan --assume-fixed ClusterRoleBinding/ops-admin,Namespace/monitoring

# A report for one team
kubepicket scan --namespace payments --format html -o payments.html

# A diagram of every path
kubepicket scan --format mermaid -o paths.mmd
```
