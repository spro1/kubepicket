package checks

import "embed"

// FS holds the built-in checks, one YAML file each.
//
//go:embed *.yaml
var FS embed.FS
