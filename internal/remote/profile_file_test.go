package remote

import (
	"bytes"
	"encoding/json"
	"errors"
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

func TestProtocolStatusAndClientChecks(t *testing.T) {
	path := filepath.Join(t.TempDir(), "offline.json")
	local := Config{Mock: true, BaseURL: "http://127.0.0.1:1", GatewayURL: "ws://127.0.0.1:1", IPURL: "http://127.0.0.1:1"}
	live := Config{EnableLive: true, ProfileFile: path, BaseURL: "https://127.0.0.1:1", GatewayURL: "wss://127.0.0.1:1", IPURL: "https://127.0.0.1:1"}
	check := func(cfg Config, want string, allowed bool) {
		t.Helper()
		if got := cfg.ProtocolStatus(); got != want {
			t.Fatalf("status = %q, want %q", got, want)
		}
		c, err := New(cfg, model.Proxy{Mode: "direct"})
		if c != nil {
			c.Close()
		}
		if (err == nil) != allowed {
			t.Fatalf("status %s, client creation error = %v", want, err)
		}
		if want == "profile_unverified" && !errors.Is(err, ErrLiveDisabled) {
			t.Fatalf("unverified profile returned %v", err)
		}
	}
	check(Config{}, "disabled", false)
	check(Config{EnableLive: true}, "profile_missing", false)
	check(live, "invalid_config", false) // file does not exist
	check(local, "mock", true)
	local.EnableLive = true
	check(local, "mock", true)
	local.IPURL = "http://example.invalid"
	check(local, "invalid_config", false)

	// Replace the same file between checks to exercise refresh, without dialing.
	fixture, err := os.ReadFile(filepath.Join("..", "..", "testdata", "live-audit-20261213", "profile.json"))
	if err != nil {
		t.Fatal(err)
	}
	write := func(data []byte) {
		t.Helper()
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(fixture)
	check(live, "profile_unverified", false)
	var profile Profile
	if err := json.Unmarshal(fixture, &profile); err != nil {
		t.Fatal(err)
	}
	profile.Audited = true
	for _, tc := range []struct{ name, reference, want string }{
		{"offline", " \t", "profile_unverified"},
		{" mock-v1 ", "offline", "profile_unverified"},
		{" ", "offline", "invalid_config"},
		{"offline", "offline", "local_checks_passed"},
	} {
		profile.Name, profile.AuditReference = tc.name, tc.reference
		data, err := json.Marshal(profile)
		if err != nil {
			t.Fatal(err)
		}
		write(data)
		check(live, tc.want, tc.want == "local_checks_passed")
	}
	insecure := live
	insecure.GatewayURL = "ws://127.0.0.1:1"
	check(insecure, "invalid_config", false)
	write([]byte(`{"version":`))
	check(live, "invalid_config", false)
}

func TestProfileSizeBoundary(t *testing.T) {
	cfg := Config{Mock: true, ProfileFile: filepath.Join(t.TempDir(), "sample.json"), BaseURL: "http://127.0.0.1:1", GatewayURL: "ws://127.0.0.1:1", IPURL: "http://127.0.0.1:1"}
	data, err := json.Marshal(MockProfile())
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, bytes.Repeat([]byte(" "), (128<<10)-len(data))...)
	for _, suffix := range []string{"", " ", "{}"} {
		if err := os.WriteFile(cfg.ProfileFile, append(data, suffix...), 0600); err != nil {
			t.Fatal(err)
		}
		c, err := New(cfg, model.Proxy{Mode: "direct"})
		if c != nil {
			c.Close()
		}
		if (err == nil) != (suffix == "") {
			t.Fatalf("128 KiB + %q: %v", suffix, err)
		}
	}
}
