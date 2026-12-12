package remote

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"golang.org/x/crypto/nacl/box"
	"muse-helper/internal/model"
	"muse-helper/internal/protocol"
)

type fixture struct {
	t        *testing.T
	srv      *httptest.Server
	mu       sync.Mutex
	approved bool
	touches  int
	pub      string
	secret   [32]byte
	prefixes []string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{t: t}
	for i := range f.secret {
		f.secret[i] = byte(i)
	}
	var pub [32]byte
	pubPtr, _, err := box.GenerateKey(strings.NewReader(strings.Repeat("a", 32)))
	if err != nil {
		t.Fatal(err)
	}
	pub = *pubPtr
	f.pub = fmtHex(pub[:])
	f.srv = httptest.NewServer(http.HandlerFunc(f.handle))
	t.Cleanup(f.srv.Close)
	return f
}
func fmtHex(b []byte) string {
	const chars = "0123456789abcdef"
	s := make([]byte, len(b)*2)
	for i, v := range b {
		s[2*i] = chars[v>>4]
		s[2*i+1] = chars[v&15]
	}
	return string(s)
}
func (f *fixture) config() Config {
	return Config{Mock: true, BaseURL: f.srv.URL, GatewayURL: "ws" + strings.TrimPrefix(f.srv.URL, "http") + "/v1/noise", IPURL: f.srv.URL + "/ip"}
}
func respond(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}
func (f *fixture) handle(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.prefixes = append(f.prefixes, r.URL.Path)
	f.mu.Unlock()
	switch r.URL.Path {
	case "/":
		respond(w, map[string]any{"ok": true})
	case "/ip":
		respond(w, map[string]any{"ip": "203.0.113.7"})
	case "/api/auth/native/restart":
		respond(w, map[string]any{"csrf": "mock-csrf", "public_key": f.pub, "key_id": 7, "stage": "otp"})
	case "/api/auth/native/send-otp":
		respond(w, map[string]any{"stage": "otp"})
	case "/api/auth/native/confirm-password":
		var m map[string]string
		if json.NewDecoder(r.Body).Decode(&m) != nil || !strings.HasPrefix(m["password"], "#PWD_BROWSER:5:") {
			w.WriteHeader(400)
			return
		}
		respond(w, map[string]any{"stage": "two_factor"})
	case "/mock/two-factor":
		respond(w, map[string]any{"stage": "account_selection", "choices": []Choice{{ID: "choice-1", Name: "fixture"}}})
	case "/mock/select-account":
		http.SetCookie(w, &http.Cookie{Name: "hatch_sess", Value: "fixture-session", Path: "/", MaxAge: 3600})
		respond(w, map[string]any{"stage": "done"})
	case "/mock/confirm-otp":
		http.SetCookie(w, &http.Cookie{Name: "hatch_sess", Value: "fixture-session", Path: "/", MaxAge: 3600})
		respond(w, map[string]any{"stage": "done"})
	case "/api/session":
		if _, e := r.Cookie("hatch_sess"); e != nil {
			w.WriteHeader(401)
			return
		}
		respond(w, map[string]any{"vms": []map[string]any{{"id": "vm-a", "name": "fixture-vm", "is_preferred": true}}})
	case "/api/hatch/token":
		if r.Header.Get("Sec-Fetch-Site") != "same-origin" {
			w.WriteHeader(400)
			return
		}
		if _, e := r.Cookie("hatch_sess"); e != nil {
			w.WriteHeader(401)
			return
		}
		f.mu.Lock()
		f.touches++
		f.mu.Unlock()
		http.SetCookie(w, &http.Cookie{Name: "hatch_sess", Value: "fixture-rotated", Path: "/", MaxAge: 3600})
		respond(w, map[string]any{"token": "fixture-token", "expires_at": time.Now().Add(time.Hour).Format(time.RFC3339)})
	case "/v1/noise":
		f.gateway(w, r)
	default:
		w.WriteHeader(404)
	}
}
func (f *fixture) approval() model.Approval {
	f.mu.Lock()
	defer f.mu.Unlock()
	status := "pending"
	if f.approved {
		status = "approved"
	}
	return model.Approval{ID: "approval-1", Status: status, Payload: model.Payload{Type: "network", Destination: "example.com", Port: 443}, Options: []model.Option{{ID: "once", Decision: "allow_once", Scope: json.RawMessage(`{"kind":"destination_domain","value":"example.com"}`)}}}
}
func (f *fixture) gateway(w http.ResponseWriter, r *http.Request) {
	ws, e := websocket.Accept(w, r, nil)
	if e != nil {
		return
	}
	defer ws.CloseNow()
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	ws.SetReadLimit(65536)
	x, e := protocol.NewXX(false, nil, nil)
	if e != nil {
		return
	}
	_, msg, e := ws.Read(ctx)
	if e != nil {
		return
	}
	payload, e := x.Read(msg)
	if e != nil {
		return
	}
	fields, e := protocol.Parse(payload)
	if e != nil || len(fields) != 1 || len(fields[0].Bytes) != 32 {
		return
	}
	msg, e = x.Write([]byte("mock-evidence"))
	if e != nil || ws.Write(ctx, websocket.MessageBinary, msg) != nil {
		return
	}
	_, msg, e = ws.Read(ctx)
	if e != nil {
		return
	}
	if _, e = x.Read(msg); e != nil {
		return
	}
	transport, e := x.Split()
	if e != nil {
		return
	}
	decoder := protocol.Decoder{}
	for {
		_, msg, e = ws.Read(ctx)
		if e != nil {
			return
		}
		b, e := transport.Open(msg)
		if e != nil {
			return
		}
		frames, e := decoder.Feed(b)
		if e != nil {
			return
		}
		for _, frame := range frames {
			req, e := protocol.DecodeRPC(protocol.MockProfile(), frame)
			if e != nil {
				return
			}
			var body any
			switch {
			case req.Method == "GET" && req.Path == "/approvals":
				body = map[string]any{"approvals": []model.Approval{f.approval()}}
			case req.Method == "GET" && req.Path == "/approvals/approval-1":
				body = f.approval()
			case req.Method == "POST" && req.Path == "/approvals/approval-1/decide":
				f.mu.Lock()
				f.approved = true
				f.mu.Unlock()
				body = map[string]any{"ok": true}
			default:
				return
			}
			rb, _ := json.Marshal(body)
			reply := protocol.Pack(protocol.EncodeRPC(protocol.MockProfile(), protocol.RPC{ID: req.ID, Service: "sentinel", Status: 200, Body: rb}))
			// Deliberately fragment within the four-byte stream length and protobuf.
			for len(reply) > 0 {
				size := 3
				if size > len(reply) {
					size = len(reply)
				}
				enc, e := transport.Seal(reply[:size])
				if e != nil || ws.Write(ctx, websocket.MessageBinary, enc) != nil {
					return
				}
				reply = reply[size:]
			}
		}
	}
}
func TestMockLoginNoiseApprovalAndRotation(t *testing.T) {
	f := newFixture(t)
	c, e := New(f.config(), model.Proxy{Mode: "direct"})
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	state, e := c.StartLogin(ctx, "fake@example.test")
	if e != nil || state.Stage != "otp" {
		t.Fatal(state.Stage, e)
	}
	state, e = c.ContinueLogin(ctx, state, "password", "fixture-only")
	if e != nil || state.Stage != "two_factor" {
		t.Fatal(state.Stage, e)
	}
	state, e = c.ContinueLogin(ctx, state, "two_factor", "000000")
	if e != nil || state.Stage != "account_selection" {
		t.Fatal(state.Stage, e)
	}
	if _, e = c.ContinueLogin(ctx, state, "account_selection", "unoffered"); e == nil {
		t.Fatal("unoffered account accepted")
	}
	state, e = c.ContinueLogin(ctx, state, "account_selection", "choice-1")
	if e != nil || state.Stage != "done" || state.Session == "" || len(state.VMs) != 1 {
		t.Fatal(state.Stage, e)
	}
	if state.VMs[0].Enabled || state.VMs[0].AutoApprove {
		t.Fatal("discovered VM enabled by default")
	}
	public, _ := json.Marshal(state)
	if strings.Contains(string(public), "fixture-session") || strings.Contains(string(public), "mock-csrf") {
		t.Fatal("private login fields exposed")
	}
	conn, e := c.Connect(ctx, state.Session, "vm-a")
	if e != nil {
		t.Fatal(e)
	}
	defer conn.Close()
	rotation, _ := c.SessionRotation()
	if rotation != "fixture-rotated" {
		t.Fatal("session rotation lost")
	}
	if again, expiry := c.SessionRotation(); again != "" || !expiry.IsZero() {
		t.Fatal("consumed cookie rotation replayed")
	}
	list, e := conn.List(ctx)
	if e != nil || len(list) != 1 {
		t.Fatal(e)
	}
	bad := list[0].Options[0]
	bad.Scope = json.RawMessage(`"invented"`)
	if conn.Decide(ctx, list[0].ID, bad) == nil {
		t.Fatal("invented scope accepted")
	}
	if e = conn.Decide(ctx, list[0].ID, list[0].Options[0]); e != nil {
		t.Fatal(e)
	}
	got, e := conn.Get(ctx, list[0].ID)
	if e != nil || got.Status != "approved" {
		t.Fatal(e)
	}
	result, e := c.TestProxy(ctx)
	if e != nil || !result.Reachable || result.ExitIP != "203.0.113.7" {
		t.Fatal(result, e)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.prefixes) < 2 || f.prefixes[0] != "/api/auth/native/restart" || f.prefixes[1] != "/api/auth/native/send-otp" {
		t.Fatal("login predecessor ordering")
	}
}
func TestFailClosedProxyAndLiveGate(t *testing.T) {
	f := newFixture(t)
	if _, e := New(Config{}, model.Proxy{}); e != ErrLiveDisabled {
		t.Fatal("live enabled without profile", e)
	}
	cfg := f.config()
	cfg.BaseURL = "http://example.test"
	if _, e := New(cfg, model.Proxy{}); e == nil {
		t.Fatal("nonlocal mock accepted")
	}
	cfg = f.config()
	cfg.VMMode = true
	if _, e := New(cfg, model.Proxy{}); e == nil {
		t.Fatal("VM direct allowed")
	}
	if _, e := New(cfg, model.Proxy{Mode: "http", Address: "127.0.0.1:1"}); e == nil {
		t.Fatal("VM loopback proxy allowed")
	}
	c, e := New(f.config(), model.Proxy{Mode: "http", Address: "127.0.0.1:1"})
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, e = c.TestProxy(ctx); e == nil {
		t.Fatal("proxy failure fell back to direct")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.prefixes) != 0 {
		t.Fatal("target was reached despite failed proxy")
	}
}
func newConnectProxy(t *testing.T, counter *atomic.Int64) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "CONNECT" {
			w.WriteHeader(405)
			return
		}
		counter.Add(1)
		target, e := net.DialTimeout("tcp", r.Host, time.Second)
		if e != nil {
			w.WriteHeader(502)
			return
		}
		h, ok := w.(http.Hijacker)
		if !ok {
			target.Close()
			return
		}
		client, rw, e := h.Hijack()
		if e != nil {
			target.Close()
			return
		}
		rw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
		rw.Flush()
		go func() { defer target.Close(); defer client.Close(); io.Copy(target, rw) }()
		go func() { defer target.Close(); defer client.Close(); io.Copy(client, target) }()
	}))
	t.Cleanup(srv.Close)
	return srv
}
func TestHTTPProxyUsedForHTTPAndWebSocket(t *testing.T) {
	f := newFixture(t)
	var count atomic.Int64
	p := newConnectProxy(t, &count)
	c, e := New(f.config(), model.Proxy{Mode: "http", Address: strings.TrimPrefix(p.URL, "http://")})
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if _, e = c.TestProxy(ctx); e != nil {
		t.Fatal(e)
	}
	conn, e := c.Connect(ctx, "fixture-session", "vm-a")
	if e != nil {
		t.Fatal(e)
	}
	defer conn.Close()
	if _, e = conn.List(ctx); e != nil {
		t.Fatal(e)
	}
	if count.Load() < 2 {
		t.Fatal("HTTP and websocket did not both use account proxy")
	}
}
func TestSOCKS5UsesRemoteDNS(t *testing.T) {
	ln, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer ln.Close()
	got := make(chan string, 1)
	go func() {
		conn, e := ln.Accept()
		if e != nil {
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		br := bufio.NewReader(conn)
		head := make([]byte, 2)
		if _, e = io.ReadFull(br, head); e != nil {
			return
		}
		methods := make([]byte, int(head[1]))
		io.ReadFull(br, methods)
		conn.Write([]byte{5, 0})
		h := make([]byte, 4)
		if _, e = io.ReadFull(br, h); e != nil {
			return
		}
		if h[3] != 3 {
			got <- "not-domain"
			return
		}
		n, _ := br.ReadByte()
		host := make([]byte, int(n))
		io.ReadFull(br, host)
		port := make([]byte, 2)
		io.ReadFull(br, port)
		if binary.BigEndian.Uint16(port) != 443 {
			got <- "bad-port"
			return
		}
		got <- string(host)
		conn.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
	}()
	d := proxyDial(model.Proxy{Mode: "socks5", Address: ln.Addr().String()}, (&net.Dialer{}).DialContext, false)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, e = d(ctx, "tcp", "unresolvable.invalid:443")
	if e == nil {
		t.Fatal("fixture rejection accepted")
	}
	select {
	case host := <-got:
		if host != "unresolvable.invalid" {
			t.Fatal("target resolved locally", host)
		}
	case <-ctx.Done():
		t.Fatal("SOCKS handshake timeout")
	}
}

func TestIncompleteProfileDoesNotInheritMockFields(t *testing.T) {
	cfg := Config{Mock: true, BaseURL: "http://127.0.0.1:1", GatewayURL: "ws://127.0.0.1:1", IPURL: "http://127.0.0.1:1"}
	cfg.ProfileFile = filepath.Join(t.TempDir(), "profile.json")
	data := []byte(`{"version":1,"name":"incomplete","audited":true,"audit_reference":"public-fixture"}`)
	if err := os.WriteFile(cfg.ProfileFile, data, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := New(cfg, model.Proxy{Mode: "direct"}); err == nil {
		t.Fatal("incomplete profile inherited mock defaults")
	}
	profile := MockProfile()
	full, err := json.Marshal(profile)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(cfg.ProfileFile, full, 0600); err != nil {
		t.Fatal(err)
	}
	c, err := New(cfg, model.Proxy{Mode: "direct"})
	if err != nil {
		t.Fatal("explicit complete fixture rejected", err)
	}
	c.Close()
}
