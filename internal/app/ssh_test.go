package app

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"muse-helper/internal/bundle"
	"muse-helper/internal/model"
	"muse-helper/internal/panel"
)

func sshCall(t *testing.T, a *App, p panel.Principal, op string, input any) map[string]json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	out, err := a.Handle(context.Background(), p, op, raw)
	if err != nil {
		t.Fatalf("%s failed: %v", op, err)
	}
	encoded, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	var result map[string]json.RawMessage
	if err = json.Unmarshal(encoded, &result); err != nil {
		t.Fatal(err)
	}
	return result
}

func savedSSHHost(t *testing.T, a *App) model.SSHHost {
	t.Helper()
	result := sshCall(t, a, panel.Principal{Admin: true}, "ssh_host_save", map[string]any{
		"account_id": "one",
		"host":       map[string]any{"name": "测试主机", "address": "127.0.0.1", "user": "fixture"},
	})
	var host model.SSHHost
	if err := json.Unmarshal(result["host"], &host); err != nil || host.ID == "" {
		t.Fatal("host save did not return a public host", err)
	}
	return host
}

func TestSSHPrivateStorageScopesAndEncryptedMigration(t *testing.T) {
	a := fixtureApp(t)
	ctx := context.Background()
	admin := panel.Principal{Admin: true}
	host := savedSSHHost(t, a)
	if host.Port != 22 || host.TimeoutSeconds != 15 || !host.Allows("whoami") || host.AllowAnyCommand {
		t.Fatal("SSH defaults are not minimal")
	}
	result := sshCall(t, a, admin, "ssh_key_generate", map[string]string{"account_id": "one", "host_id": host.ID})
	if bytes.Contains(result["host"], []byte("PRIVATE KEY")) || bytes.Contains(result["host"], []byte(`"private_key"`)) {
		t.Fatal("private key appeared in key generation response")
	}
	account, err := a.Store.Account(ctx, "one")
	if err != nil {
		t.Fatal(err)
	}
	stored, err := sshHost(account, host.ID)
	if err != nil || stored.PrivateKey == "" || !strings.HasPrefix(stored.PublicKey, ssh.KeyAlgoED25519+" ") {
		t.Fatal("key not persisted", err)
	}
	if _, err = ssh.ParsePrivateKey([]byte(stored.PrivateKey)); err != nil {
		t.Fatal("stored private key invalid")
	}
	for _, name := range []string{"muse-helper.db", "muse-helper.db-wal"} {
		raw, readErr := os.ReadFile(filepath.Join(a.Store.Dir(), name))
		if readErr != nil && !os.IsNotExist(readErr) {
			t.Fatal(readErr)
		}
		if bytes.Contains(raw, []byte(stored.PrivateKey)) || bytes.Contains(raw, []byte("BEGIN OPENSSH PRIVATE KEY")) {
			t.Fatal("SQLite contains plaintext private material")
		}
	}
	scoped := panel.Principal{AccountID: "one"}
	for _, op := range []string{"ssh_hosts", "ssh_test", "ssh_run"} {
		input, _ := json.Marshal(map[string]string{"account_id": "two", "host_id": host.ID, "command": "whoami"})
		if _, err = a.CallTool(ctx, scoped, op, input); err == nil {
			t.Fatal("SSH MCP crossed account boundary", op)
		}
	}
	for _, op := range []string{"ssh_host_save", "ssh_host_delete", "ssh_key_generate", "ssh_key_import", "ssh_host_confirm"} {
		input, _ := json.Marshal(map[string]string{"account_id": "one", "host_id": host.ID})
		if _, err = a.Handle(ctx, scoped, op, input); err == nil {
			t.Fatal("scoped credential changed SSH security policy", op)
		}
	}
	if _, err = a.CallTool(ctx, scoped, "ssh_hosts", json.RawMessage(`{"private_key":"fixture"}`)); err == nil {
		t.Fatal("SSH MCP accepted secret fields")
	}
	out, err := a.CallTool(ctx, scoped, "ssh_hosts", json.RawMessage(`{}`))
	if err != nil {
		t.Fatal("scoped SSH host list failed", err)
	}
	encoded, _ := json.Marshal(out)
	if bytes.Contains(encoded, []byte("PRIVATE KEY")) || bytes.Contains(encoded, []byte(`"private_key"`)) || !bytes.Contains(encoded, []byte(host.ID)) {
		t.Fatal("scoped SSH list exposed private material")
	}
	public, _ := json.Marshal(account.Public())
	if bytes.Contains(public, []byte("PRIVATE KEY")) {
		t.Fatal("public account exposed SSH private key")
	}
	data, err := bundle.Export(ctx, a.Store, "full", "fixture-migration-passphrase")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte(stored.PrivateKey)) {
		t.Fatal("bundle exposed plaintext private key")
	}
	snapshot, err := bundle.Open(data, "fixture-migration-passphrase")
	if err != nil {
		t.Fatal(err)
	}
	var fullHost model.SSHHost
	for _, v := range snapshot.Accounts {
		if v.ID == "one" {
			fullHost, err = sshHost(v, host.ID)
		}
	}
	if err != nil || fullHost.PrivateKey != stored.PrivateKey {
		t.Fatal("full encrypted migration dropped SSH identity")
	}
	config, err := a.Store.Snapshot(ctx, "config")
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range config.Accounts {
		for _, h := range v.SSHHosts {
			if h.PrivateKey != "" {
				t.Fatal("config-only migration retained SSH private material")
			}
		}
	}
	audits, err := a.Store.Audits(ctx, "one", 100)
	if err != nil || len(audits) < 4 {
		t.Fatal("SSH security operations not audited", err)
	}
	encoded, _ = json.Marshal(audits)
	if bytes.Contains(encoded, []byte("PRIVATE KEY")) {
		t.Fatal("audit contains private key")
	}
}

func TestSSHTrustConfirmationCannotClearChangedHostAlert(t *testing.T) {
	a := fixtureApp(t)
	ctx := context.Background()
	admin := panel.Principal{Admin: true}
	host := savedSSHHost(t, a)
	if _, err := a.Handle(ctx, admin, "ssh_host_confirm", json.RawMessage(`{"account_id":"one","host_id":"`+host.ID+`","fingerprint":"unseen"}`)); err == nil {
		t.Fatal("unseen fingerprint was trusted")
	}
	err := a.Store.UpdateAccount(ctx, "one", func(account *model.Account) error {
		host.PendingFingerprint = "SHA256:fixture-first"
		replaceSSHHost(account, host)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sshCall(t, a, admin, "ssh_host_confirm", map[string]string{"account_id": "one", "host_id": host.ID, "fingerprint": host.PendingFingerprint})
	account, err := a.Store.Account(ctx, "one")
	if err != nil {
		t.Fatal(err)
	}
	host, err = sshHost(account, host.ID)
	if err != nil || host.HostFingerprint != "SHA256:fixture-first" || host.PendingFingerprint != "" {
		t.Fatal("TOFU decision not pinned", err)
	}
	err = a.Store.UpdateAccount(ctx, "one", func(account *model.Account) error {
		host.PendingFingerprint = "SHA256:fixture-changed"
		host.HostKeyChanged = true
		replaceSSHHost(account, host)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	input, _ := json.Marshal(map[string]string{"account_id": "one", "host_id": host.ID, "fingerprint": host.PendingFingerprint})
	if _, err = a.Handle(ctx, admin, "ssh_host_confirm", input); err == nil {
		t.Fatal("host-key change alert was silently cleared")
	}
	result := sshCall(t, a, admin, "ssh_test", map[string]string{"account_id": "one", "host_id": host.ID})
	if string(result["status"]) != `"changed"` {
		t.Fatal("latched host-key alert not visible in panel")
	}
}

func TestSSHRejectedCommandAuditOmitsCommandAndSecrets(t *testing.T) {
	a := fixtureApp(t)
	ctx := context.Background()
	admin := panel.Principal{Admin: true}
	host := savedSSHHost(t, a)
	command := "echo fixture-command-secret"
	input, _ := json.Marshal(map[string]string{"account_id": "one", "host_id": host.ID, "command": command})
	if _, err := a.Handle(ctx, admin, "ssh_run", input); err == nil {
		t.Fatal("non-whitelisted command was accepted")
	}
	audits, err := a.Store.Audits(ctx, "one", 100)
	if err != nil {
		t.Fatal(err)
	}
	var requested, failed bool
	for _, entry := range audits {
		if entry.Action != "ssh_run" {
			continue
		}
		if entry.Result == "requested" {
			requested = len(entry.Scope) > 0 && entry.Target == host.ID
		}
		if entry.Result == "failed" {
			failed = true
		}
	}
	encoded, _ := json.Marshal(audits)
	if !requested || !failed || bytes.Contains(encoded, []byte(command)) || bytes.Contains(encoded, []byte("fixture-command-secret")) {
		t.Fatal("command rejection audit was missing or retained command secrets")
	}
}
