package cli

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReadLimitedRegularInput(t *testing.T) {
	dir := t.TempDir()
	name := filepath.Join(dir, "bundle-input")
	if err := os.WriteFile(name, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	data, err := readLimited(name, 7)
	if err != nil || string(data) != "fixture" {
		t.Fatalf("regular input: %q, %v", data, err)
	}
	if _, err := readLimited(name, 6); err == nil {
		t.Fatal("oversized input accepted")
	}
	if _, err := readLimited(dir, 100); err == nil {
		t.Fatal("directory input accepted")
	}
	if _, err := readLimited(filepath.Join(dir, "missing"), 100); err == nil {
		t.Fatal("missing input accepted")
	}
}
