package cli

import (
	"bytes"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"muse-helper/internal/app"
	"muse-helper/internal/model"
	"muse-helper/internal/store"
)

func withBootstrapApp(t *testing.T, state string, check func(*app.App)) {
	t.Helper()
	s, err := store.Open(state)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}()
	a := app.New(s, app.Options{})
	defer a.Close()
	check(a)
}

func bootstrapState(t *testing.T) string {
	t.Helper()
	state := filepath.Join(t.TempDir(), "state")
	withBootstrapApp(t, state, func(a *app.App) {
		if err := a.SetupAdmin(t.Context(), "bootstrap-admin-fixture"); err != nil {
			t.Fatal(err)
		}
	})
	return state
}

func runBootstrapForTest(t *testing.T, dataDir, tokenFile string, extra ...string) (bootstrapResult, string, error) {
	t.Helper()
	var out, stderr bytes.Buffer
	args := []string{
		"bootstrap",
		"--data-dir", dataDir,
		"--name", "自助账号",
		"--contact", "Fixture@Example.invalid",
		"--proxy-url", "socks5://198.51.100.10:1080",
		"--public-url", "http://192.0.2.10:8787",
		"--token-file", tokenFile,
	}
	args = append(args, extra...)
	err := Run(args, "test", &out, &stderr)
	var result bootstrapResult
	if err == nil {
		var fields map[string]json.RawMessage
		if stderr.Len() != 0 || json.Unmarshal(out.Bytes(), &fields) != nil || len(fields) != 3 || json.Unmarshal(out.Bytes(), &result) != nil || result.AccountID == "" || result.LoginURL == "" || result.ExpiresIn != 600 {
			t.Fatal("unexpected bootstrap output")
		}
	} else if out.Len() != 0 {
		t.Fatal("failed bootstrap wrote to stdout")
	}
	return result, out.String(), err
}

func checkTokenFileMode(t *testing.T, path string) {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		t.Fatal("token file must be a regular file")
	}
	if runtime.GOOS == "windows" || info.Mode().Perm() == 0600 {
		return
	}
	// Only accept the extra owner execute bit if this filesystem also reports
	// it on a separate, empty file explicitly set to 0600.
	probe := filepath.Join(filepath.Dir(path), "permission-probe")
	if err := os.WriteFile(probe, nil, 0600); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(probe)
	if err := os.Chmod(probe, 0600); err != nil {
		t.Fatal(err)
	}
	reference, err := os.Stat(probe)
	if err != nil || reference.Mode().Perm() != 0700 || info.Mode().Perm() != 0700 {
		t.Fatalf("expected token file mode 0600, got %04o", info.Mode().Perm())
	}
}

func TestBootstrapCreatesIdempotentlyAndIssuesSingleUseLinks(t *testing.T) {
	state := bootstrapState(t)
	token := filepath.Join(t.TempDir(), "mcp-token")
	first, output, err := runBootstrapForTest(t, state, token)
	if err != nil {
		t.Fatal(err)
	}
	initial := readTokenFixture(t, token)
	checkTokenFileMode(t, token)
	repeat, secondOutput, err := runBootstrapForTest(t, state, token, "--contact", " fixture@EXAMPLE.invalid ", "--name", "新名称")
	if err != nil || repeat.AccountID != first.AccountID || repeat.LoginURL == first.LoginURL {
		t.Fatalf("repeat must reuse account and issue a fresh link: %v", err)
	}
	if !bytes.Equal(initial, readTokenFixture(t, token)) {
		t.Fatal("repeat changed token file")
	}
	tokenValue := strings.TrimSpace(string(initial))
	if strings.Contains(output, tokenValue) || strings.Contains(secondOutput, tokenValue) {
		t.Fatal("bootstrap output exposed MCP token")
	}
	withBootstrapApp(t, state, func(a *app.App) {
		accounts, err := a.Store.Accounts(t.Context())
		if err != nil || len(accounts) != 1 {
			t.Fatalf("expected one persisted account, got %d: %v", len(accounts), err)
		}
		saved := accounts[0]
		if saved.ID != first.AccountID || saved.Alias != "自助账号" || saved.Contact != "fixture@example.invalid" || !saved.Enabled || saved.AutoApprove || saved.Policy.Mode != "observe" || saved.UseDefaultProxy || saved.Proxy.Mode != "socks5" || saved.Proxy.Address != "198.51.100.10:1080" {
			t.Fatal("unexpected persisted account defaults")
		}
		checkAdminToken(t, a, tokenValue)
		for _, link := range []string{first.LoginURL, repeat.LoginURL} {
			fragment, ok := strings.CutPrefix(link, "http://192.0.2.10:8787/#login=")
			linkToken, err := url.PathUnescape(fragment)
			if !ok || err != nil || linkToken == "" {
				t.Fatal("invalid login URL format")
			}
			if id, err := a.ConsumeLoginLink(t.Context(), linkToken); err != nil || id != first.AccountID {
				t.Fatal("link did not authorize the selected account")
			}
			if _, err := a.ConsumeLoginLink(t.Context(), linkToken); err == nil {
				t.Fatal("one-time link replay accepted")
			}
		}
	})
}

func checkAdminToken(t *testing.T, a *app.App, token string) {
	t.Helper()
	if p, err := a.Authenticate(t.Context(), token); err != nil || !p.Admin || p.AccountID != "" {
		t.Fatal("admin MCP token not valid")
	}
}

func TestBootstrapRotatesAdminTokenAndUpdatesProxy(t *testing.T) {
	state := bootstrapState(t)
	path := filepath.Join(t.TempDir(), "mcp-token")
	first, _, err := runBootstrapForTest(t, state, path)
	if err != nil {
		t.Fatal(err)
	}
	original := strings.TrimSpace(string(readTokenFixture(t, path)))
	var other string
	withBootstrapApp(t, state, func(a *app.App) {
		checkAdminToken(t, a, original)
		other, err = a.CreateToken(t.Context(), "")
		if err != nil {
			t.Fatal(err)
		}
		if err := a.Store.UpdateAccount(t.Context(), first.AccountID, func(account *model.Account) error {
			account.VMs = []model.VM{{ID: "vm-fixture", Name: "测试 VM", Enabled: true}}
			account.Session = "bootstrap-public-session-fixture"
			account.Enabled = false
			account.Policy.PollSeconds = 33
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	})
	if _, _, err := runBootstrapForTest(t, state, path, "--rotate", "--proxy-url", "http://proxy.example.invalid:8080"); err != nil {
		t.Fatal(err)
	}
	replacement := strings.TrimSpace(string(readTokenFixture(t, path)))
	checkTokenFileMode(t, path)
	if _, _, err := runBootstrapForTest(t, state, path, "--proxy-url", ""); err != nil {
		t.Fatal(err)
	}
	withBootstrapApp(t, state, func(a *app.App) {
		if _, err := a.Authenticate(t.Context(), original); err == nil {
			t.Fatal("rotated admin token remained valid")
		}
		checkAdminToken(t, a, replacement)
		checkAdminToken(t, a, other)
		saved, err := a.Store.Account(t.Context(), first.AccountID)
		if err != nil || saved.Session != "bootstrap-public-session-fixture" || saved.Proxy.Mode != "http" || saved.Proxy.Address != "proxy.example.invalid:8080" || len(saved.VMs) != 1 || saved.VMs[0].ID != "vm-fixture" || saved.Enabled || saved.Policy.PollSeconds != 33 {
			t.Fatal("proxy update changed unrelated account state")
		}
	})
}

func TestBootstrapDisablesAutomationAndSetsExistingAccountToObserve(t *testing.T) {
	state := bootstrapState(t)
	tokenPath := filepath.Join(t.TempDir(), "mcp-token")
	withBootstrapApp(t, state, func(a *app.App) {
		if err := a.Store.SaveSettings(t.Context(), model.Settings{GlobalAutoApprove: true}); err != nil {
			t.Fatal(err)
		}
		id, err := store.RandomID()
		if err != nil {
			t.Fatal(err)
		}
		account := model.Account{
			ID: id, Alias: "既有账号", Contact: "fixture@example.invalid",
			Enabled: true, AutoApprove: true, UseDefaultProxy: true,
			Proxy: model.Proxy{Mode: "direct"}, Policy: model.DefaultPolicy(),
			VMs: []model.VM{{ID: "vm-fixture", Enabled: true, AutoApprove: true}},
		}
		account.Policy.Mode = "network"
		if err := a.Store.SaveAccount(t.Context(), account); err != nil {
			t.Fatal(err)
		}
	})
	first, _, err := runBootstrapForTest(t, state, tokenPath, "--proxy-url", "")
	if err != nil {
		t.Fatal(err)
	}
	withBootstrapApp(t, state, func(a *app.App) {
		settings, err := a.Store.Settings(t.Context())
		if err != nil || settings.GlobalAutoApprove {
			t.Fatalf("global auto-approval remained enabled: %v", err)
		}
		account, err := a.Store.Account(t.Context(), first.AccountID)
		if err != nil || account.Policy.Mode != "observe" || account.AutoApprove || len(account.VMs) != 1 || account.VMs[0].AutoApprove {
			t.Fatalf("existing account was not reset to observe-only: %v", err)
		}
	})
	updated, _, err := runBootstrapForTest(t, state, tokenPath, "--proxy-url", "")
	if err != nil || updated.AccountID != first.AccountID {
		t.Fatalf("repeat did not reuse the existing account: %v", err)
	}
}

func TestBootstrapRejectsMissingAdminAndBadProxy(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "token")
	if _, _, err := runBootstrapForTest(t, filepath.Join(dir, "state"), path); err == nil || !strings.Contains(err.Error(), "管理员尚未设置") {
		t.Fatalf("missing administrator not rejected clearly: %v", err)
	}
	state := bootstrapState(t)
	for _, proxy := range []string{"http://127.0.0.1:1080", "http://[::1]:1080", "ftp://proxy.invalid:12", "https://proxy.invalid:0", "http://proxy.invalid:65536", "http://proxy.invalid:80/path"} {
		if _, _, err := runBootstrapForTest(t, state, path, "--proxy-url", proxy); err == nil {
			t.Fatal("invalid proxy accepted")
		}
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatal("rejected request created a token file")
	}
}

func TestBootstrapRejectsWrongTokenWithoutChangingAccount(t *testing.T) {
	state := bootstrapState(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "admin")
	first, _, err := runBootstrapForTest(t, state, path)
	if err != nil {
		t.Fatal(err)
	}
	var scoped string
	withBootstrapApp(t, state, func(a *app.App) {
		scoped, err = a.CreateToken(t.Context(), first.AccountID)
		if err != nil {
			t.Fatal(err)
		}
	})
	bad := filepath.Join(dir, "scoped")
	if err := os.WriteFile(bad, []byte(scoped), 0600); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{bad, dir} {
		if _, _, err := runBootstrapForTest(t, state, target, "--rotate", "--proxy-url", "direct"); err == nil {
			t.Fatal("invalid token file accepted")
		}
	}
	if string(readTokenFixture(t, bad)) != scoped {
		t.Fatal("scoped token file changed")
	}
	withBootstrapApp(t, state, func(a *app.App) {
		if p, err := a.Authenticate(t.Context(), scoped); err != nil || p.Admin || p.AccountID != first.AccountID {
			t.Fatal("scoped credential changed")
		}
		if saved, err := a.Store.Account(t.Context(), first.AccountID); err != nil || saved.Proxy.Mode != "socks5" {
			t.Fatal("invalid token caused proxy update")
		}
	})
}

func TestBootstrapTokenFileChangedDuringRotation(t *testing.T) {
	state := bootstrapState(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "admin")
	if _, _, err := runBootstrapForTest(t, state, path); err != nil {
		t.Fatal(err)
	}
	previous := strings.TrimSpace(string(readTokenFixture(t, path)))
	withBootstrapApp(t, state, func(a *app.App) {
		if err := os.WriteFile(path, []byte("concurrent edit"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := issueBootstrapToken(t.Context(), a, path, previous); err == nil {
			t.Fatal("overwrote a concurrently changed token file")
		}
		checkAdminToken(t, a, previous)
		entries, err := os.ReadDir(dir)
		if err != nil || len(entries) != 1 || string(readTokenFixture(t, path)) != "concurrent edit" {
			t.Fatal("failed rotation left a temporary file or changed the destination")
		}
	})
}

func TestBootstrapRejectsInsecureTokenFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix file permissions")
	}
	state := bootstrapState(t)
	path := filepath.Join(t.TempDir(), "admin")
	if _, _, err := runBootstrapForTest(t, state, path); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm()&0077 == 0 {
		t.Skip("filesystem enforces owner-only permissions")
	}
	if _, _, err := runBootstrapForTest(t, state, path, "--rotate"); err == nil {
		t.Fatal("loose token file accepted")
	}
}

func readTokenFixture(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
