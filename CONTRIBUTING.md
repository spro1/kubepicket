# Contributing

- `make test` must pass. `make e2e` runs the whole tool against a throwaway kind cluster.
- A new check needs fixtures in its own file: see [docs/checks.md](docs/checks.md).
- A new graph edge is a new attack technique: add it in `graph/graph.go` with a test that shows the path
  appears and disappears when the weakness is fixed.
- kubepicket stays read-only. A change that sends anything other than a GET will not be merged.
- No exploitation, persistence or lateral-movement automation.
