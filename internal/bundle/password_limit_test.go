package bundle

import "testing"

func TestMigrationPassphraseAcceptsSingleCharacter(t *testing.T) {
	if _, err := Seal(fixture(), ""); err == nil {
		t.Fatal("empty migration passphrase accepted")
	}
	data, err := Seal(fixture(), "x")
	if err != nil {
		t.Fatalf("single-character migration passphrase rejected: %v", err)
	}
	if _, err = Open(data, "x"); err != nil {
		t.Fatalf("single-character migration passphrase failed to open: %v", err)
	}
}
