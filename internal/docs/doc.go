// Package docs embeds the Coffer HTTP API reference so cofferd can serve it.
package docs

import _ "embed"

// API is the full HTTP API reference (Markdown).
//
//go:embed api.md
var API string
