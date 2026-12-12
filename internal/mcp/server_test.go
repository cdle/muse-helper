package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http/httptest"
	"strings"
	"testing"

	"muse-helper/internal/panel"
)

type backend struct{}

func (backend) Authenticate(_ context.Context, token string) (panel.Principal, error) {
	if token != "fixture-only-token" {
		return panel.Principal{}, errors.New("bad token")
	}
	return panel.Principal{AccountID: "one"}, nil
}
func (backend) CallTool(_ context.Context, _ panel.Principal, name string, _ json.RawMessage) (any, error) {
	return map[string]string{"tool": name}, nil
}
func TestStreamableHTTPAuthVersionAndScope(t *testing.T) {
	s := New(backend{}, []string{"127.0.0.1"}, "test")
	call := func(body, token, origin, version string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "http://127.0.0.1/mcp", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Accept", "application/json, text/event-stream")
		r.Header.Set("Authorization", "Bearer "+token)
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		if version != "" {
			r.Header.Set("MCP-Protocol-Version", version)
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w
	}
	init := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","clientInfo":{"name":"test","version":"1"},"capabilities":{}}}`
	if call(init, "invalid", "", "").Code != 401 {
		t.Fatal("missing auth accepted")
	}
	if call(init, "fixture-only-token", "http://evil.invalid", "").Code != 403 {
		t.Fatal("origin accepted")
	}
	if call(init, "fixture-only-token", "", "2099-01-01").Code != 400 {
		t.Fatal("unknown version accepted")
	}
	w := call(init, "fixture-only-token", "", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "2025-11-25") {
		t.Fatal(w.Code, w.Body.String())
	}
	w = call(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`, "fixture-only-token", "", "")
	if w.Code != 200 || strings.Contains(w.Body.String(), `"name":"pause_all"`) {
		t.Fatal("scoped tools wrong")
	}
	w = call(`{"jsonrpc":"2.0","method":"notifications/initialized"}`, "fixture-only-token", "", "")
	if w.Code != 202 {
		t.Fatal("notification not accepted")
	}
	w = call(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"pause_all","arguments":{}}}`, "fixture-only-token", "", "")
	if !strings.Contains(w.Body.String(), "-32602") {
		t.Fatal("scoped pause advertised")
	}
}
func TestStdioForwardProducesOnlyJSON(t *testing.T) {
	srv := httptest.NewServer(New(backend{}, []string{"127.0.0.1"}, "test"))
	defer srv.Close()
	input := strings.NewReader("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n")
	var out bytes.Buffer
	if err := ForwardStdio(context.Background(), input, &out, srv.URL+"/mcp", "fixture-only-token"); err != nil {
		t.Fatal(err)
	}
	d := json.NewDecoder(&out)
	var response map[string]any
	if d.Decode(&response) != nil || response["jsonrpc"] != "2.0" || d.Decode(new(any)) != io.EOF {
		t.Fatal("stdio contaminated")
	}
}
func TestStdioRejectsPublicServer(t *testing.T) {
	if ForwardStdio(context.Background(), strings.NewReader(""), io.Discard, "https://example.com/mcp", "fixture") == nil {
		t.Fatal("public endpoint accepted")
	}
}
