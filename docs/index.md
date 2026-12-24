![kubepicket: find the path to cluster-admin and cut it](assets/banner.svg)

# kubepicket documentation

kubepicket finds what is open in a Kubernetes cluster and shows how it leads to cluster-admin.
It is one binary, installs nothing in the cluster and only reads.

> Use kubepicket only on clusters and hosts you own or are authorized to test.

## Start here

| Page | For |
| --- | --- |
| [Getting started](getting-started.md) | installing, the permissions a scan needs, reading the first report, fixing and checking again |
| [Usage](usage.md) | every command and flag, the three viewpoints, output formats, the settings file, CI, air-gapped sites |

## Reference

| Page | For |
| --- | --- |
| [Check reference](check-reference.md) | what each of the 54 built-in checks looks for and how to fix it |
| [Writing a check](checks.md) | adding a check, the snapshot collections and their fields |
| [Schemas and compatibility](schema.md) | the JSON report, snapshot versions, exit codes, what will not change |

## Background

| Page | For |
| --- | --- |
| [Design](design.md) | pipeline, graph model, edge types, safety principles, what is and is not verified |
| [Security policy](https://github.com/spro1/kubepicket/blob/main/SECURITY.md) | what kubepicket does to a cluster, authorized use, reporting a vulnerability |

Source: [github.com/spro1/kubepicket](https://github.com/spro1/kubepicket)
