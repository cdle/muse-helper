package app

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"muse-helper/internal/bundle"
	"muse-helper/internal/model"
	"muse-helper/internal/panel"
	"muse-helper/internal/remote"
	"muse-helper/internal/store"
)

func fixtureApp(t *testing.T) *App {
	t.Helper()
	dir, err := os.MkdirTemp(os.Getenv("TMPDIR"), "app-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	s, err := store.Open(filepath.Join(dir, "state"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	a := New(s, Options{})
	t.Cleanup(a.Close)
	for _, id := range []string{"one", "two"} {
		account := model.Account{ID: id, Alias: "fixture", Contact: "fixture@example.invalid", Enabled: true, Proxy: model.Proxy{Mode: "direct", Password: "fixture-proxy"}, Policy: model.DefaultPolicy(), Session: "fixture-session"}
		if err = s.SaveAccount(context.Background(), account); err != nil {
			t.Fatal(err)
		}
	}
	return a
}

func TestProtocolStatusIsLocalAndConsistent(t *testing.T) {
	a := fixtureApp(t)
	ctx := context.Background()
	admin := panel.Principal{Admin: true}
	scoped := panel.Principal{AccountID: "one"}
	empty := json.RawMessage(`{}`)
	if _, err := a.Handle(ctx, scoped, "overview", empty); err == nil {
		t.Fatal("account link could read admin overview")
	}
	check := func(want string) {
		t.Helper()
		overview, err := a.Handle(ctx, admin, "overview", empty)
		if err != nil {
			t.Fatal(err)
		}
		status, err := a.CallTool(ctx, scoped, "get_status", empty)
		if err != nil {
			t.Fatal(err)
		}
		for _, result := range []any{overview, status} {
			out := result.(map[string]any)
			if out["protocol_status"] != want || out["protocol_verified"] != false || out["live_enabled"] != a.opts.Remote.EnableLive || out["mock"] != a.opts.Remote.Mock {
				t.Fatalf("want %s with no verification claim, got status %v, verified %v", want, out["protocol_status"], out["protocol_verified"])
			}
			b, err := json.Marshal(out)
			if err != nil || strings.Contains(string(b), "offline-private") || strings.Contains(string(b), "__offline_fixture__") {
				t.Fatal("status serialization failed or exposed configuration details")
			}
		}
	}
	check("disabled")
	a.opts.Remote = remote.Config{EnableLive: true, BaseURL: "https://127.0.0.1:1/offline-private", GatewayURL: "wss://127.0.0.1:1", IPURL: "https://127.0.0.1:1"}
	check("profile_missing")
	path := filepath.Join(t.TempDir(), "offline-private.json")
	a.opts.Remote.ProfileFile = path
	check("invalid_config")
	data, err := os.ReadFile(filepath.Join("..", "..", "testdata", "live-audit-20261213", "profile.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	check("profile_unverified")
	a.opts.Remote.Mock = true
	check("mock")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	check("invalid_config")
}

func TestScopedMCPAndSingleUseLink(t *testing.T) {
	a := fixtureApp(t)
	ctx := context.Background()
	token, err := a.CreateToken(ctx, "one")
	if err != nil {
		t.Fatal(err)
	}
	p, err := a.Authenticate(ctx, token)
	if err != nil || p.Admin || p.AccountID != "one" {
		t.Fatal("wrong scope")
	}
	out, err := a.CallTool(ctx, p, "list_accounts", json.RawMessage(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(out)
	if strings.Contains(string(raw), "fixture-session") || strings.Contains(string(raw), "fixture-proxy") || strings.Contains(string(raw), `"two"`) {
		t.Fatal("MCP leaked accounts or secrets")
	}
	for _, op := range []string{"get_status", "list_audit", "set_policy", "create_login_link", "approve_once"} {
		if _, err = a.CallTool(ctx, p, op, json.RawMessage(`{"account_id":"two"}`)); err == nil {
			t.Fatal("cross account accepted", op)
		}
	}
	if _, err = a.CallTool(ctx, p, "set_proxy", json.RawMessage(`{"account_id":"one","password":"fixture-only"}`)); err == nil {
		t.Fatal("MCP accepted password")
	}
	if _, err = a.ConsumeLoginLink(ctx, token); err == nil {
		t.Fatal("MCP token accepted as login link")
	}
	if _, err = a.Authenticate(ctx, token); err != nil {
		t.Fatal("wrong-kind proof consumed real token")
	}
	link, err := a.credential(ctx, "login", "one", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if id, err := a.ConsumeLoginLink(ctx, link); err != nil || id != "one" {
		t.Fatal("link failed", err)
	}
	if _, err = a.ConsumeLoginLink(ctx, link); err == nil {
		t.Fatal("link replay accepted")
	}
	if _, err = a.Handle(ctx, p, "pause_all", json.RawMessage(`{}`)); err == nil {
		t.Fatal("scoped global pause accepted")
	}
}
func TestImportRevokesTokensAndDisablesAutomation(t *testing.T) {
	a := fixtureApp(t)
	ctx := context.Background()
	token, _ := a.CreateToken(ctx, "")
	settings, _ := a.Store.Settings(ctx)
	settings.GlobalAutoApprove = true
	a.Store.SaveSettings(ctx, settings)
	data, err := bundle.Export(ctx, a.Store, "full", "fixture-passphrase")
	if err != nil {
		t.Fatal(err)
	}
	input, _ := json.Marshal(map[string]any{"data": data, "passphrase": "fixture-passphrase", "vm_mode": false})
	if _, err = a.Handle(ctx, panel.Principal{Admin: true}, "bundle_import", input); err != nil {
		t.Fatal(err)
	}
	if _, err = a.Authenticate(ctx, token); err == nil {
		t.Fatal("old token survived import")
	}
	settings, _ = a.Store.Settings(ctx)
	if settings.GlobalAutoApprove {
		t.Fatal("automation restored enabled")
	}
}
func TestPanelLoginStateMachineWithLocalMock(t *testing.T) {
	a := fixtureApp(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/auth/native/restart":
			json.NewEncoder(w).Encode(map[string]any{"csrf": "fixture-csrf", "public_key": strings.Repeat("01", 32), "key_id": 7, "stage": "otp"})
		case "/api/auth/native/send-otp":
			ioJSON(w, `{"stage":"otp"}`)
		case "/mock/confirm-otp":
			http.SetCookie(w, &http.Cookie{Name: "hatch_sess", Value: "fixture-session", Path: "/", MaxAge: 3600})
			ioJSON(w, `{"stage":"done"}`)
		case "/api/session":
			ioJSON(w, `{"vms":[{"id":"vm-a","name":"fixture VM","is_preferred":true}]}`)
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	a.opts.Remote = remote.Config{Mock: true, BaseURL: srv.URL, GatewayURL: "ws" + strings.TrimPrefix(srv.URL, "http") + "/v1/noise", IPURL: srv.URL + "/ip"}
	admin := panel.Principal{Admin: true}
	for _, step := range []struct{ op, input string }{{"login_start", `{"account_id":"one","contact":"fixture@example.invalid","remember_password":false}`}, {"login_continue", `{"account_id":"one","kind":"otp","value":"000000"}`}} {
		out, err := a.Handle(context.Background(), admin, step.op, json.RawMessage(step.input))
		if err != nil {
			t.Fatal(step.op, err)
		}
		b, _ := json.Marshal(out)
		if strings.Contains(string(b), "fixture-session") || strings.Contains(string(b), "fixture-csrf") {
			t.Fatal("login secret exposed")
		}
	}
	account, err := a.Store.Account(context.Background(), "one")
	if err != nil || account.Session != "fixture-session" || len(account.VMs) != 1 || account.VMs[0].AutoApprove {
		t.Fatal("login was not persisted safely", err)
	}
}
func ioJSON(w http.ResponseWriter, s string) { w.Write([]byte(s)) }
