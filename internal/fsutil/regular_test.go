package fsutil

import (
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestOpenRegularInputs(t *testing.T) {
	dir := t.TempDir()
	name := filepath.Join(dir, "input")
	if err := os.WriteFile(name, []byte("fixture input"), 0600); err != nil {
		t.Fatal(err)
	}
	assertContents := func(name string) {
		t.Helper()
		f, err := OpenRegular(name)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		data, err := io.ReadAll(f)
		if err != nil || string(data) != "fixture input" {
			t.Fatalf("regular input read: %q, %v", data, err)
		}
	}
	assertContents(name)
	link := filepath.Join(dir, "link")
	if err := os.Symlink(name, link); err == nil {
		assertContents(link)
	}
	for _, name := range []string{dir, filepath.Join(dir, "missing")} {
		if f, err := OpenRegular(name); err == nil {
			f.Close()
			t.Fatalf("non-file input accepted: %s", name)
		}
	}
}
