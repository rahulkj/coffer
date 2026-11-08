package docs

import (
	"os"
	"path/filepath"
	"testing"
)

// TestEmbeddedMatchesRoot keeps the embedded copy in sync with the
// top-level API.md that is published as documentation. A drift between
// them means /docs serves stale content.
func TestEmbeddedMatchesRoot(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", "..", "API.md"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(root)
	if err != nil {
		t.Fatalf("read root API.md: %v", err)
	}
	if string(b) != API {
		t.Fatal("internal/docs/api.md is out of sync with API.md — copy one over the other")
	}
}
