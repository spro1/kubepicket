# Schemas and compatibility

Three formats are public interfaces. Each carries a version and follows the same rule:
**within a version, fields are only added.** Removing or renaming a field, or changing what a value
means, needs a new version.

| Format | Version field | Current | Defined in |
| --- | --- | --- | --- |
| Snapshot (`collect -o`) | `schemaVersion` | `1` | `snapshot/snapshot.go` |
| JSON report (`--format json`) | `schemaVersion` | `1` | `report/report.go` |
| Check file (`checks/*.yaml`) | none: unknown fields are rejected | | `check/check.go`, [checks.md](checks.md) |

- A build refuses a snapshot whose version it does not know, instead of guessing.
- `--baseline` reads only `findings[].fingerprint` from a report, so a baseline survives report additions.
- A finding's `fingerprint` is the hash of check ID, subject and resource. A path's `fingerprint` is
  the hash of its node sequence. Both are stable across runs; path IDs (`P-001`) are not.
- Check IDs are never reused. A check that is withdrawn leaves a gap.
- `TestFrozenInterfaces` fails when a report field disappears or the check reference is stale.

## JSON report

| Field | Content |
| --- | --- |
| `cluster` | `context`, `mode`, `uid`, `version`, `nodes`, `pods`, `collectedAt`, `collected` (collection → `ok`, `forbidden`, `absent`, `skipped`) |
| `summary` | count of OPEN findings per severity, plus `unknown` and `suppressed` |
| `paths[]` | `id`, `fingerprint`, `from`, `target`, `tier`, `addOn` (the starting workload is this well-known add-on, named by its image), `vulnerable` (add-on versions with known vulnerabilities the starting workload runs), `verified` (set by `--verify`), `exposed` (Services that publish the starting workload outside the cluster), `edges[]` (`type`, `from`, `to`, `check`, `cause`) |
| `hiddenSystemPaths` | paths that start from system components and were not listed (`--all` lists them) |
| `chokePoints[]` | `cause` (the object to fix) and `blocks` (reported paths left with no other route) |
| `findings[]` | `check`, `title`, `severity`, `status`, `subject`, `namespace`, `resource`, `evidence`, `reproduce`, `remediation`, `fingerprint`, `paths` |
| `policyProtectedNamespaces` | namespace → policy engine (`Kyverno`, `Gatekeeper`, `ValidatingAdmissionPolicy`) taken to deny node access there; absent when none |
| `requests[]` | every network probe sent outside the Kubernetes API: `level`, `method`, `url`, `status` |

## Exit codes

0: ran, and `--fail-on` did not match. 1: an OPEN finding at or above `--fail-on` exists (for `diff`: a new one). 2: error.
UNKNOWN and SUPPRESSED findings never cause exit code 1.
