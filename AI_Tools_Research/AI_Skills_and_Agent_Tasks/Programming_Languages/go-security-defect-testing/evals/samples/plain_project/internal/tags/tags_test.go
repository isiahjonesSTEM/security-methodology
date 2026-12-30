package tags

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadRefusesTagWithoutName(t *testing.T) {
	p := filepath.Join(t.TempDir(), "tags.yaml")
	if err := os.WriteFile(p, []byte("- unit: bar\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(p); err == nil {
		t.Fatal("a tag without a name was accepted")
	}
}
