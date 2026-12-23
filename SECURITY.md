# Security policy

## Reporting a vulnerability in kubepicket

Use GitHub's private vulnerability reporting on this repository (Security → Report a vulnerability).
Do not open a public issue. You will get an answer within 7 days, and a fix or a mitigation plan within 30.

In scope:

- kubepicket sending anything other than a GET (the documented exceptions: pod mode's SelfSubjectRulesReview, and SubjectAccessReview with `--verify`)
- kubepicket requesting or storing Secret values, tokens or other credentials
- a check or data file that makes kubepicket run code or contact a host that was not given as a target
- output (report, snapshot) that leaks credentials

Not a vulnerability: a finding you disagree with, or a path kubepicket misses. Open a normal issue.

## What kubepicket does to a cluster

- kubeconfig mode: `get` and `list` on the resources in `deploy/clusterrole.yaml`. Nothing is created, changed or deleted.
- pod mode: the above for what the pod's token allows, plus SelfSubjectRulesReview and TCP connects to the node and the metadata address.
- remote mode: TCP connects to a fixed port list on the targets you name, and a GET of public paths (`/version`).
- `--active`: one unauthenticated GET per endpoint found (`/pods`, object metadata lists). Every request is written to the report.

No mode executes commands, creates resources, reuses a token it found, or runs an exploit.

## Authorized use

Run kubepicket only against clusters and hosts you own or have written permission to test.
Remote mode refuses to start without an explicit target and asks for confirmation.
