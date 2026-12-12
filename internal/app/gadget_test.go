package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"muse-helper/internal/mcp"
	"muse-helper/internal/model"
	"muse-helper/internal/panel"
	"muse-helper/internal/remote"
)

func extensionJSON(t *testing.T, value any) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func extensionErrorCode(t *testing.T, err error, code string) {
	t.Helper()
	var clientError *panel.ClientError
	if !errors.As(err, &clientError) || clientError.Code != code {
		t.Fatalf("expected %s error, got %v", code, err)
	}
}

func extensionGadgetFixture(root string) model.GadgetConfig {
	return model.GadgetConfig{
		Name:            "fixture-device",
		Root:            root,
		AllowedCommands: []string{"echo fixture"},
		Pairing:         json.RawMessage(`{"node_id":"fixture-aabbcc","access_token":"fixture-gadget-access-material","refresh_token":"fixture-gadget-refresh-material","access_token_saved_at":1,"extra":{"fixture":"preserved"}}`),
		Identity:        json.RawMessage(`{"mac":"02:00:00:00:00:01","extra":"fixture-gadget-identity-material"}`),
		SDKToken:        "mgst_" + strings.Repeat("A", 43),
	}
}

func extensionSSHFixture() model.SSHHost {
	return model.SSHHost{
		ID:                 "fixture-host",
		Name:               "fixture SSH",
		Address:            "127.0.0.1",
		Port:               22,
		User:               "fixture",
		PrivateKey:         "fixture-ssh-private-material",
		PublicKey:          "fixture-ssh-public-material",
		HostFingerprint:    "SHA256:fixture-pinned",
		PendingFingerprint: "SHA256:fixture-observed",
		HostKeyChanged:     true,
		AllowedCommands:    []string{"whoami"},
		TimeoutSeconds:     15,
	}
}

func extensionAssertPublic(t *testing.T, value any, cfg model.GadgetConfig, privateKey string) {
	t.Helper()
	raw := extensionJSON(t, value)
	for _, secret := range []string{"fixture-gadget-access-material", "fixture-gadget-refresh-material", "fixture-gadget-identity-material", cfg.SDKToken, privateKey} {
		if secret != "" && bytes.Contains(raw, []byte(secret)) {
			t.Fatal("public response or audit retained extension credentials")
		}
	}
}

func TestGadgetScopeAndAdminCredentialBoundary(t *testing.T) {
	a := fixtureApp(t)
	ctx := context.Background()
	cfg := extensionGadgetFixture(a.Store.Dir())
	if err := a.Store.UpdateAccount(ctx, "one", func(account *model.Account) error {
		account.Gadget = cfg
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	token, err := a.CreateToken(ctx, "one")
	if err != nil {
		t.Fatal(err)
	}
	scoped, err := a.Authenticate(ctx, token)
	if err != nil || scoped.Admin || scoped.AccountID != "one" {
		t.Fatal("wrong scoped principal", err)
	}
	for _, op := range []string{"gadget_status", "gadget_start", "gadget_stop", "gadget_get", "gadget_save", "gadget_import", "gadget_export"} {
		t.Run(op, func(t *testing.T) {
			_, err := a.Handle(ctx, scoped, op, extensionJSON(t, map[string]string{"account_id": "two"}))
			extensionErrorCode(t, err, "scope")
		})
	}
	for _, op := range []string{"gadget_get", "gadget_save", "gadget_import", "gadget_export"} {
		input := map[string]any{"account_id": "one"}
		if op == "gadget_save" {
			input["config"] = model.GadgetConfig{Root: a.Store.Dir(), AllowSystemRun: true, AllowFileRead: true, AllowFileWrite: true, AllowedCommands: []string{"echo changed"}}
		}
		if op == "gadget_import" {
			input["pairing"], input["identity"], input["sdk_token"] = cfg.Pairing, cfg.Identity, cfg.SDKToken
		}
		_, err := a.Handle(ctx, scoped, op, extensionJSON(t, input))
		extensionErrorCode(t, err, "scope")
	}
	for _, name := range []string{"gadget_status", "gadget_start", "gadget_stop"} {
		_, err := a.CallTool(ctx, scoped, name, extensionJSON(t, map[string]string{"account_id": "two"}))
		extensionErrorCode(t, err, "scope")
		out, err := a.CallTool(ctx, scoped, name, json.RawMessage(`{}`))
		if name == "gadget_start" {
			extensionErrorCode(t, err, "upstream")
			if err.Error() != remote.ErrLiveDisabled.Error() {
				t.Fatal("start did not reach the disabled live transport")
			}
		} else if err != nil {
			t.Fatal(name, err)
		}
		var status struct {
			AccountID string `json:"account_id"`
			State     string `json:"state"`
		}
		if err := json.Unmarshal(extensionJSON(t, out), &status); err != nil || status.AccountID != "one" || status.State != "stopped" {
			t.Fatal("MCP lifecycle did not resolve the authorized account", name, err)
		}
		extensionAssertPublic(t, out, cfg, "")
	}
	stored, err := a.Store.Account(ctx, "one")
	if err != nil || !reflect.DeepEqual(stored.Gadget, cfg) {
		t.Fatal("scoped operations changed credentials or capabilities", err)
	}
}

func TestGadgetAdminImportSaveAndPublicProjection(t *testing.T) {
	a := fixtureApp(t)
	ctx := context.Background()
	admin := panel.Principal{Admin: true}
	cfg := extensionGadgetFixture(a.Store.Dir())
	out, err := a.Handle(ctx, admin, "gadget_import", extensionJSON(t, map[string]any{"account_id": "one", "pairing": cfg.Pairing, "identity": cfg.Identity, "sdk_token": cfg.SDKToken}))
	if err != nil {
		t.Fatal("admin import failed", err)
	}
	extensionAssertPublic(t, out, cfg, "")
	var imported struct {
		Config struct {
			HasPairing  bool `json:"has_pairing"`
			HasIdentity bool `json:"has_identity"`
			HasSDKToken bool `json:"has_sdk_token"`
		} `json:"config"`
	}
	if err := json.Unmarshal(extensionJSON(t, out), &imported); err != nil || !imported.Config.HasPairing || !imported.Config.HasIdentity || !imported.Config.HasSDKToken {
		t.Fatal("public credential-presence flags missing", err)
	}
	policy := model.GadgetConfig{Name: "renamed fixture", Root: a.Store.Dir(), Autostart: true, AllowedCommands: []string{"echo allowed"}}
	out, err = a.Handle(ctx, admin, "gadget_save", extensionJSON(t, map[string]any{"account_id": "one", "config": policy}))
	if err != nil {
		t.Fatal("admin policy save failed", err)
	}
	extensionAssertPublic(t, out, cfg, "")
	want := policy
	want.Pairing, want.Identity, want.SDKToken = cfg.Pairing, cfg.Identity, cfg.SDKToken
	stored, err := a.Store.Account(ctx, "one")
	if err != nil || !reflect.DeepEqual(stored.Gadget, want) {
		t.Fatal("policy save failed to preserve imported materials", err)
	}
	for _, field := range []string{"pairing", "identity", "sdk_token"} {
		t.Run("save_rejects_"+field, func(t *testing.T) {
			input := map[string]any{"name": "rejected replacement", "root": a.Store.Dir()}
			if field == "sdk_token" {
				input[field] = cfg.SDKToken
			} else {
				input[field] = cfg.Identity
			}
			if _, err := a.Handle(ctx, admin, "gadget_save", extensionJSON(t, map[string]any{"account_id": "one", "config": input})); err == nil {
				t.Fatal("general Gadget policy endpoint accepted credential material")
			}
			got, err := a.Store.Account(ctx, "one")
			if err != nil || !reflect.DeepEqual(got.Gadget, want) {
				t.Fatal("rejected credential save changed configuration", err)
			}
		})
	}
	for _, op := range []string{"gadget_get", "account_get", "overview"} {
		input := json.RawMessage(`{}`)
		if op != "overview" {
			input = extensionJSON(t, map[string]string{"account_id": "one"})
		}
		out, err := a.Handle(ctx, admin, op, input)
		if err != nil {
			t.Fatal(op, err)
		}
		extensionAssertPublic(t, out, cfg, "")
	}
	out, err = a.CallTool(ctx, admin, "list_accounts", json.RawMessage(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	extensionAssertPublic(t, out, cfg, "")
	out, err = a.Handle(ctx, admin, "gadget_export", extensionJSON(t, map[string]string{"account_id": "one"}))
	if err != nil {
		t.Fatal("admin pairing export failed", err)
	}
	var exported struct {
		Pairing json.RawMessage `json:"pairing"`
	}
	if err := json.Unmarshal(extensionJSON(t, out), &exported); err != nil || !bytes.Equal(exported.Pairing, cfg.Pairing) {
		t.Fatal("pairing export lost material or unknown fields", err)
	}
	audits, err := a.Store.Audits(ctx, "one", 100)
	if err != nil {
		t.Fatal(err)
	}
	extensionAssertPublic(t, audits, cfg, "")
}

func TestAccountSavePreservesAndCannotInjectExtensions(t *testing.T) {
	a := fixtureApp(t)
	ctx := context.Background()
	admin := panel.Principal{Admin: true}
	cfg, host := extensionGadgetFixture(a.Store.Dir()), extensionSSHFixture()
	if err := a.Store.UpdateAccount(ctx, "one", func(account *model.Account) error {
		account.Gadget, account.SSHHosts = cfg, []model.SSHHost{host}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	stored, err := a.Store.Account(ctx, "one")
	if err != nil {
		t.Fatal(err)
	}
	for _, replacement := range []bool{true, false} {
		input := stored.Public()
		input.Alias = "renamed account"
		if replacement {
			input.Gadget = model.GadgetConfig{Name: "injected", Root: a.Store.Dir(), Pairing: cfg.Pairing, Identity: cfg.Identity, SDKToken: "injected-material", AllowSystemRun: true, AllowedCommands: []string{"echo injected"}}
			replacedHost := host
			replacedHost.ID, replacedHost.PrivateKey, replacedHost.AllowAnyCommand = "injected-host", "injected-private-material", true
			input.SSHHosts = []model.SSHHost{replacedHost}
		} else {
			input.Gadget, input.SSHHosts = model.GadgetConfig{}, nil
		}
		if _, err := a.Handle(ctx, admin, "account_save", extensionJSON(t, map[string]any{"account": input})); err != nil {
			t.Fatal("ordinary account save failed", err)
		}
		got, err := a.Store.Account(ctx, "one")
		if err != nil || got.Alias != input.Alias || !reflect.DeepEqual(got.Gadget, cfg) || !reflect.DeepEqual(got.SSHHosts, []model.SSHHost{host}) {
			t.Fatal("account edit replaced or erased dedicated extension state", err)
		}
	}
	for _, id := range []string{"", "caller-supplied-fixture"} {
		input := model.Account{ID: id, Alias: "new fixture", Proxy: model.Proxy{Mode: "direct"}, Policy: model.DefaultPolicy(), Gadget: cfg, SSHHosts: []model.SSHHost{host}}
		out, err := a.Handle(ctx, admin, "account_save", extensionJSON(t, map[string]any{"account": input}))
		if err != nil {
			t.Fatal("new account save failed", err)
		}
		var created struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(extensionJSON(t, out), &created); err != nil || created.ID == "" {
			t.Fatal("new account id missing", err)
		}
		got, err := a.Store.Account(ctx, created.ID)
		if err != nil || !reflect.DeepEqual(got.Gadget, model.GadgetConfig{}) || len(got.SSHHosts) != 0 {
			t.Fatal("generic account creation injected extension credentials or policy", err)
		}
	}
}

func TestExtensionMCPRoutesAndRejectsSecretArguments(t *testing.T) {
	a := fixtureApp(t)
	ctx := context.Background()
	host := extensionSSHFixture()
	if err := a.Store.UpdateAccount(ctx, "one", func(account *model.Account) error {
		account.SSHHosts = []model.SSHHost{host}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	names := []string{"gadget_status", "gadget_start", "gadget_stop", "ssh_hosts", "ssh_test", "ssh_run"}
	secrets := map[string]any{"pairing": json.RawMessage(`{"fixture":true}`), "identity": json.RawMessage(`{"fixture":true}`), "sdk_token": "fixture-token-material", "private_key": "fixture-private-material", "passphrase": "fixture-key-passphrase", "config": map[string]bool{"allow_system_run": true}, "host": map[string]bool{"allow_any_command": true}}
	for _, admin := range []bool{false, true} {
		principal := panel.Principal{Admin: admin, AccountID: "one"}
		tools := map[string]mcp.Tool{}
		for _, tool := range mcp.Tools(admin) {
			tools[tool.Name] = tool
		}
		for _, name := range names {
			tool, ok := tools[name]
			if !ok || tool.InputSchema["additionalProperties"] != false {
				t.Fatal("extension MCP schema is missing or accepts extra fields", name)
			}
			properties, ok := tool.InputSchema["properties"].(map[string]any)
			if !ok {
				t.Fatal("invalid MCP properties", name)
			}
			for field, value := range secrets {
				if _, ok := properties[field]; ok {
					t.Fatal("MCP advertised extension credentials or security policy", name, field)
				}
				input := map[string]any{"account_id": "one", "host_id": host.ID, "command": "whoami", field: value}
				_, err := a.CallTool(ctx, principal, name, extensionJSON(t, input))
				extensionErrorCode(t, err, "input")
			}
		}
	}
	scoped := panel.Principal{AccountID: "one"}
	out, err := a.CallTool(ctx, scoped, "ssh_hosts", json.RawMessage(`{}`))
	if err != nil {
		t.Fatal("SSH host MCP route missing", err)
	}
	var listed struct {
		Hosts []model.SSHHost `json:"hosts"`
	}
	if err := json.Unmarshal(extensionJSON(t, out), &listed); err != nil || len(listed.Hosts) != 1 || listed.Hosts[0].ID != host.ID || !listed.Hosts[0].HasPrivateKey {
		t.Fatal("SSH host MCP route lost public host state", err)
	}
	extensionAssertPublic(t, out, model.GadgetConfig{}, host.PrivateKey)
	args := extensionJSON(t, map[string]string{"host_id": host.ID, "command": "whoami"})
	out, err = a.CallTool(ctx, scoped, "ssh_test", args)
	if err != nil {
		t.Fatal("SSH test MCP route missing", err)
	}
	var tested struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal(extensionJSON(t, out), &tested); err != nil || tested.Status != "changed" {
		t.Fatal("SSH test did not preserve the latched host-key rejection", err)
	}
	_, err = a.CallTool(ctx, scoped, "ssh_run", args)
	extensionErrorCode(t, err, "ssh_trust")
}
