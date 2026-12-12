package bundle

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"muse-helper/internal/model"
	"muse-helper/internal/store"
)

func extensionBundleStore(t *testing.T) *store.Store {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func extensionBundleAccount(t *testing.T, s *store.Store) model.Account {
	t.Helper()
	a := fixture().Accounts[0]
	a.Gadget = model.GadgetConfig{
		Name:            "fixture migration device",
		Root:            s.Dir(),
		Autostart:       true,
		AllowFileRead:   true,
		AllowFileWrite:  true,
		AllowSystemRun:  true,
		AllowedCommands: []string{"echo migration-fixture"},
		Pairing:         json.RawMessage(`{"node_id":"fixture-aabbcc","access_token":"fixture-bundle-access-material","refresh_token":"fixture-bundle-refresh-material","access_token_saved_at":1,"extra":{"fixture":"preserve-unknown-fields"}}`),
		Identity:        json.RawMessage(`{"mac":"02:00:00:00:00:02","extra":"fixture-bundle-identity-material"}`),
		SDKToken:        "mgst_" + strings.Repeat("B", 42) + "A",
	}
	// These key strings are inert storage fixtures, never parsed or used to dial.
	a.SSHHosts = []model.SSHHost{{
		ID:                 "fixture-migration-host",
		Name:               "fixture SSH migration",
		Address:            "127.0.0.1",
		Port:               22,
		User:               "fixture",
		PrivateKey:         "fixture-bundle-private-material",
		PublicKey:          "fixture-bundle-public-material",
		HasPrivateKey:      true,
		HostFingerprint:    "SHA256:fixture-pinned",
		PendingFingerprint: "SHA256:fixture-observed",
		HostKeyChanged:     true,
		AllowedCommands:    []string{"whoami"},
		TimeoutSeconds:     15,
	}}
	if err := s.SaveAccount(context.Background(), a); err != nil {
		t.Fatal(err)
	}
	return a
}

func extensionBundleAssertNoPlaintext(t *testing.T, raw []byte, a model.Account) {
	t.Helper()
	for _, secret := range []string{"fixture-bundle-access-material", "fixture-bundle-refresh-material", "fixture-bundle-identity-material", a.Gadget.SDKToken, a.SSHHosts[0].PrivateKey} {
		if bytes.Contains(raw, []byte(secret)) {
			t.Fatal("encrypted storage contains plaintext extension credentials")
		}
	}
}

func TestExtensionBundleModesAndRestoreTrust(t *testing.T) {
	ctx := context.Background()
	source := extensionBundleStore(t)
	before := extensionBundleAccount(t, source)
	passphrase := "fixture-extension-migration-passphrase"
	for _, mode := range []string{"full", "config"} {
		t.Run(mode, func(t *testing.T) {
			data, err := Export(ctx, source, mode, passphrase)
			if err != nil {
				t.Fatal(err)
			}
			extensionBundleAssertNoPlaintext(t, data, before)
			snapshot, err := Open(data, passphrase)
			if err != nil || snapshot.Mode != mode || len(snapshot.Accounts) != 1 {
				t.Fatal("extension export failed to reopen", err)
			}
			wantGadget, wantHost := before.Gadget, before.SSHHosts[0]
			if mode == "config" {
				wantGadget.Pairing, wantGadget.Identity, wantGadget.SDKToken, wantGadget.Autostart = nil, nil, "", false
				wantHost.PrivateKey, wantHost.HasPrivateKey, wantHost.PendingFingerprint = "", false, ""
			}
			exported := snapshot.Accounts[0]
			if !reflect.DeepEqual(exported.Gadget, wantGadget) || !reflect.DeepEqual(exported.SSHHosts, []model.SSHHost{wantHost}) {
				t.Fatal("bundle changed extension policy, trust, or credential retention")
			}
			target := extensionBundleStore(t)
			result, err := Import(ctx, target, data, passphrase, false)
			if err != nil || result.Accounts != 1 || result.BackupPath == "" {
				t.Fatal("extension bundle import failed", err)
			}
			restored, err := target.Account(ctx, before.ID)
			if err != nil {
				t.Fatal(err)
			}
			wantGadget.Autostart = false
			wantHost.PendingFingerprint = ""
			if !reflect.DeepEqual(restored.Gadget, wantGadget) || !reflect.DeepEqual(restored.SSHHosts, []model.SSHHost{wantHost}) {
				t.Fatal("restore lost fixed trust or credentials, retained pending trust, or enabled Gadget autostart")
			}
		})
	}
	unchanged, err := source.Account(ctx, before.ID)
	if err != nil || !reflect.DeepEqual(unchanged.Gadget, before.Gadget) || !reflect.DeepEqual(unchanged.SSHHosts, before.SSHHosts) {
		t.Fatal("export modified the source extension configuration", err)
	}
}

func TestExtensionCredentialsEncryptedInSQLite(t *testing.T) {
	ctx := context.Background()
	s := extensionBundleStore(t)
	before := extensionBundleAccount(t, s)
	checkFiles := func() {
		t.Helper()
		for _, name := range []string{"muse-helper.db", "muse-helper.db-wal"} {
			raw, err := os.ReadFile(filepath.Join(s.Dir(), name))
			if name == "muse-helper.db-wal" && os.IsNotExist(err) {
				continue
			}
			if err != nil {
				t.Fatal(err)
			}
			extensionBundleAssertNoPlaintext(t, raw, before)
		}
	}
	checkFiles()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	checkFiles()
	reopened, err := store.Open(s.Dir())
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	got, err := reopened.Account(ctx, before.ID)
	if err != nil || !reflect.DeepEqual(got.Gadget, before.Gadget) || !reflect.DeepEqual(got.SSHHosts, before.SSHHosts) {
		t.Fatal("encrypted extension materials did not survive a database restart", err)
	}
}

func TestConfigBundleRejectsInjectedExtensionCredentials(t *testing.T) {
	ctx := context.Background()
	s := extensionBundleStore(t)
	before := extensionBundleAccount(t, s)
	cases := []struct {
		name   string
		inject func(*model.Account)
	}{
		{"pairing", func(a *model.Account) { a.Gadget.Pairing = before.Gadget.Pairing }},
		{"identity", func(a *model.Account) { a.Gadget.Identity = before.Gadget.Identity }},
		{"sdk_token", func(a *model.Account) { a.Gadget.SDKToken = before.Gadget.SDKToken }},
		{"ssh_private_key", func(a *model.Account) { a.SSHHosts[0].PrivateKey = before.SSHHosts[0].PrivateKey }},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			snapshot, err := s.Snapshot(ctx, "config")
			if err != nil {
				t.Fatal(err)
			}
			test.inject(&snapshot.Accounts[0])
			if _, err := Seal(snapshot, "fixture-extension-migration-passphrase"); err == nil {
				t.Fatal("config bundle accepted injected extension credentials")
			}
			if err := s.Restore(ctx, snapshot); err == nil {
				t.Fatal("config restore accepted injected extension credentials")
			}
			got, err := s.Account(ctx, before.ID)
			if err != nil || !reflect.DeepEqual(got.Gadget, before.Gadget) || !reflect.DeepEqual(got.SSHHosts, before.SSHHosts) {
				t.Fatal("rejected restore changed existing extension state", err)
			}
		})
	}
}
