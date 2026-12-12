package panel

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type fakeBackend struct {
	admin     bool
	calls     int
	principal Principal
	input     json.RawMessage
	linkUsed  bool
	response  any
}

func (f *fakeBackend) HasAdmin(context.Context) (bool, error)   { return f.admin, nil }
func (f *fakeBackend) SetupAdmin(context.Context, string) error { f.admin = true; return nil }
func (f *fakeBackend) CheckAdmin(context.Context, string) bool  { return true }
func (f *fakeBackend) ConsumeLoginLink(context.Context, string) (string, error) {
	if f.linkUsed {
		return "", NewError("used", "used")
	}
	f.linkUsed = true
	return "account-one", nil
}
func (f *fakeBackend) Handle(_ context.Context, p Principal, op string, input json.RawMessage) (any, error) {
	f.calls++
	f.principal = p
	f.input = append([]byte(nil), input...)
	if f.response != nil {
		return f.response, nil
	}
	if op == "overview" {
		return map[string]any{"accounts": []any{map[string]any{"contact": "example@example.invalid", "session": "mock-session", "password": "mock-secret", "proxy": map[string]any{"password": "mock-proxy-secret"}}}}, nil
	}
	return map[string]any{"done": true}, nil
}

type testClient struct {
	s      *Server
	cookie *http.Cookie
	csrf   string
}

func (c *testClient) request(method, path, body string, origin string, withCSRF bool) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "http://127.0.0.1:8080"+path, strings.NewReader(body))
	r.RemoteAddr = "127.0.0.1:12345"
	if c.cookie != nil {
		r.AddCookie(c.cookie)
	}
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	if origin != "" {
		r.Header.Set("Origin", origin)
	}
	if withCSRF {
		r.Header.Set("X-CSRF-Token", c.csrf)
	}
	w := httptest.NewRecorder()
	c.s.ServeHTTP(w, r)
	for _, cookie := range w.Result().Cookies() {
		if cookie.MaxAge < 0 {
			c.cookie = nil
		} else {
			c.cookie = cookie
		}
	}
	var out struct {
		CSRF string `json:"csrf"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if out.CSRF != "" {
		c.csrf = out.CSRF
	}
	return w
}
func client(t *testing.T) (*testClient, *fakeBackend) {
	t.Helper()
	backend := &fakeBackend{}
	s, e := New(backend, Options{})
	if e != nil {
		t.Fatal(e)
	}
	c := &testClient{s: s}
	if w := c.request("GET", "/api/session", "", "", false); w.Code != 200 {
		t.Fatal(w.Code)
	}
	return c, backend
}
func TestSessionCSRFOriginAndRotation(t *testing.T) {
	c, b := client(t)
	original := c.cookie.Value
	csrf := c.csrf
	if !c.cookie.HttpOnly || c.cookie.SameSite != http.SameSiteStrictMode {
		t.Fatal("weak cookie")
	}
	body := `{"password":"fixed-mock-input"}`
	for _, tt := range []struct {
		origin string
		csrf   bool
	}{{"http://evil.invalid", true}, {"http://127.0.0.1:8080", false}} {
		if w := c.request("POST", "/api/setup", body, tt.origin, tt.csrf); w.Code != 403 {
			t.Fatalf("cross-site or CSRF-less setup accepted: %d", w.Code)
		}
	}
	if b.admin {
		t.Fatal("blocked setup reached backend")
	}
	if w := c.request("POST", "/api/setup", body, "http://127.0.0.1:8080", true); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if c.cookie.Value == original || c.csrf == csrf {
		t.Fatal("session did not rotate on authentication")
	}
	if w := c.request("POST", "/api/call", `{"op":"overview","input":{}}`, "http://127.0.0.1:8080", true); w.Code != 200 || strings.Contains(w.Body.String(), "mock-secret") || strings.Contains(w.Body.String(), "mock-session") || strings.Contains(w.Body.String(), "mock-proxy-secret") || strings.Contains(w.Body.String(), "example@example.invalid") {
		t.Fatalf("overview leak or failure: %d %s", w.Code, w.Body.String())
	}
	stale := &testClient{s: c.s, cookie: &http.Cookie{Name: "muse_helper_panel", Value: original}, csrf: csrf}
	if w := stale.request("POST", "/api/call", `{"op":"overview"}`, "", true); w.Code != 401 {
		t.Fatal("old session still valid")
	}
}
func TestOneTimeLinkScope(t *testing.T) {
	c, b := client(t)
	payload := `{"token":"` + strings.Repeat("m", 48) + `"}`
	if w := c.request("POST", "/api/login-link", payload, "", true); w.Code != 200 {
		t.Fatal(w.Code)
	}
	if w := c.request("POST", "/api/call", `{"op":"overview","input":{}}`, "", true); w.Code != 403 {
		t.Fatal("scoped principal got overview")
	}
	if w := c.request("POST", "/api/call", `{"op":"proxy_test","input":{"account_id":"account-two"}}`, "", true); w.Code != 403 {
		t.Fatal("cross-account action accepted")
	}
	if w := c.request("POST", "/api/call", `{"op":"proxy_test","input":{}}`, "", true); w.Code != 200 {
		t.Fatal(w.Code)
	}
	var in struct {
		AccountID string `json:"account_id"`
	}
	_ = json.Unmarshal(b.input, &in)
	if in.AccountID != "account-one" || b.principal.Admin || b.principal.AccountID != "account-one" {
		t.Fatal("scope not enforced")
	}
	if w := c.request("POST", "/api/login-link", payload, "", true); w.Code != 401 {
		t.Fatal("one-time link replay")
	}
}
func TestHostQueryAndMethodGuards(t *testing.T) {
	c, _ := client(t)
	r := httptest.NewRequest("GET", "http://evil.invalid/", nil)
	w := httptest.NewRecorder()
	c.s.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatal("DNS rebinding host accepted")
	}
	if w = c.request("GET", "/?token=mock", "", "", false); w.Code != 400 {
		t.Fatal("URL credentials accepted")
	}
	if w = c.request("GET", "/api/call", "", "", false); w.Code != 405 {
		t.Fatal("mutation via GET accepted")
	}
	for _, addr := range []string{"0.0.0.0:8080", ":8080", "8.8.8.8:8080", "[::]:8080"} {
		if ValidateListenAddress(addr) == nil {
			t.Fatalf("unsafe bind %s", addr)
		}
	}
	for _, addr := range []string{"127.0.0.1:8080", "192.168.1.2:8080", "10.99.0.5:8080", "[::1]:8080"} {
		if e := ValidateListenAddress(addr); e != nil {
			t.Fatal(e)
		}
	}
}

func TestImportInvalidatesOtherPanelSessions(t *testing.T) {
	c, _ := client(t)
	if w := c.request("POST", "/api/setup", `{"password":"fixed-mock-input"}`, "", true); w.Code != 200 {
		t.Fatal(w.Code)
	}
	other := &testClient{s: c.s, cookie: c.cookie, csrf: c.csrf}
	if w := c.request("POST", "/api/call", `{"op":"bundle_import","input":{}}`, "", true); w.Code != 200 {
		t.Fatal(w.Code)
	}
	if c.cookie != nil {
		t.Fatal("import did not expire caller cookie")
	}
	if w := other.request("POST", "/api/call", `{"op":"overview","input":{}}`, "", true); w.Code != 401 {
		t.Fatal("existing panel session survived import")
	}
}

func TestExtensionOperationsRequireAdminAndProtectSecrets(t *testing.T) {
	c, backend := client(t)
	ops := []string{
		"gadget_get", "gadget_save", "gadget_import", "gadget_export", "gadget_start", "gadget_stop",
		"ssh_hosts", "ssh_host_save", "ssh_host_delete", "ssh_key_generate", "ssh_key_import", "ssh_host_confirm", "ssh_test", "ssh_run",
	}
	for _, op := range ops {
		body := `{"op":"` + op + `","input":{"account_id":"account-one"}}`
		if w := c.request("POST", "/api/call", body, "", true); w.Code != 401 {
			t.Fatalf("anonymous %s returned %d", op, w.Code)
		}
	}
	if w := c.request("POST", "/api/login-link", `{"token":"`+strings.Repeat("m", 48)+`"}`, "", true); w.Code != 200 {
		t.Fatal(w.Code)
	}
	for _, op := range ops {
		before := backend.calls
		body := `{"op":"` + op + `","input":{"account_id":"account-one"}}`
		if w := c.request("POST", "/api/call", body, "", true); w.Code != 403 || backend.calls != before {
			t.Fatalf("login-only link reached %s backend: %d", op, w.Code)
		}
	}
	if w := c.request("POST", "/api/setup", `{"password":"`+strings.Repeat("x", 24)+`"}`, "", true); w.Code != 200 {
		t.Fatal(w.Code)
	}
	for _, op := range ops {
		body := `{"op":"` + op + `","input":{"account_id":"account-one"}}`
		if w := c.request("POST", "/api/call", body, "", true); w.Code != 200 {
			t.Fatalf("administrator %s returned %d: %s", op, w.Code, w.Body.String())
		}
	}
	marker := strings.Repeat("sensitive-", 6)
	backend.response = map[string]any{
		"config": map[string]any{"name": "visible-name", "sdk_token": marker, "pairing": map[string]any{"nested": marker}, "identity": map[string]any{"nested": marker}},
		"hosts":  []any{map[string]any{"private_key": marker, "public_key": "visible-public-key"}},
	}
	for _, op := range append([]string{"overview", "account_get"}, ops...) {
		if op == "gadget_export" || op == "ssh_run" {
			continue
		}
		body := `{"op":"` + op + `","input":{"account_id":"account-one"}}`
		w := c.request("POST", "/api/call", body, "", true)
		if w.Code != 200 || strings.Contains(w.Body.String(), marker) || !strings.Contains(w.Body.String(), "visible-public-key") || !strings.Contains(w.Body.String(), "visible-name") {
			t.Fatalf("%s redaction failed: %d %s", op, w.Code, w.Body.String())
		}
	}
	// Pairing export is a separate, explicit administrator action.
	backend.response = map[string]any{"pairing": map[string]any{"device_id": "example-device"}}
	w := c.request("POST", "/api/call", `{"op":"gadget_export","input":{"account_id":"account-one"}}`, "", true)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "example-device") {
		t.Fatalf("explicit pairing export failed: %d %s", w.Code, w.Body.String())
	}
}

func TestExtensionAssetEmbeddedAndServed(t *testing.T) {
	c, _ := client(t)
	w := c.request("GET", "/extensions.js", "", "", false)
	if w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Type"), "application/javascript") || !strings.Contains(w.Body.String(), "showGadget") || !strings.Contains(w.Body.String(), "showSSH") {
		t.Fatalf("extension asset unavailable: %d", w.Code)
	}
	if !strings.Contains(w.Header().Get("Content-Security-Policy"), "script-src 'self'") {
		t.Fatal("extension asset lost CSP")
	}
	w = c.request("HEAD", "/extensions.js", "", "", false)
	if w.Code != 200 || w.Body.Len() != 0 || w.Header().Get("Content-Length") == "" {
		t.Fatal("extension HEAD response invalid")
	}
}
