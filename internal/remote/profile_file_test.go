package remote

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"muse-helper/internal/model"
)

func TestProfileFileRequiresRegularInput(t *testing.T) {
	dir := t.TempDir()
	cfg := Config{Mock: true, ProfileFile: dir, BaseURL: "http://127.0.0.1:1", GatewayURL: "ws://127.0.0.1:1", IPURL: "http://127.0.0.1:1"}
	if _, err := New(cfg, model.Proxy{Mode: "direct"}); err == nil {
		t.Fatal("directory profile input accepted")
	}
	cfg.ProfileFile = filepath.Join(dir, "profile.json")
	if _, err := New(cfg, model.Proxy{Mode: "direct"}); err == nil {
		t.Fatal("missing profile input accepted")
	}
	data, err := json.Marshal(MockProfile())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.ProfileFile, data, 0600); err != nil {
		t.Fatal(err)
	}
	c, err := New(cfg, model.Proxy{Mode: "direct"})
	if err != nil {
		t.Fatalf("regular profile input rejected: %v", err)
	}
	c.Close()
}
