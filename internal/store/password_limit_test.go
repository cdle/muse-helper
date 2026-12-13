package store

import (
	"context"
	"testing"
)

func TestAdminPasswordAcceptsSingleCharacter(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	if err := s.SetAdmin(ctx, ""); err == nil {
		t.Fatal("empty administrator password accepted")
	}
	if err := s.SetAdmin(ctx, "x"); err != nil {
		t.Fatalf("single-character administrator password rejected: %v", err)
	}
}
