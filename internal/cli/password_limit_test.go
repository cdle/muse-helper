package cli

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSecretFileAcceptsSingleCharacter(t *testing.T) {
	name := filepath.Join(t.TempDir(), "secret-input")
	if err := os.WriteFile(name, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	value, err := readSecret(name)
	if err != nil || value != "x" {
		t.Fatalf("single-character secret rejected: %q, %v", value, err)
	}
	if err = os.WriteFile(name, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = readSecret(name); err == nil {
		t.Fatal("empty secret accepted")
	}
}
