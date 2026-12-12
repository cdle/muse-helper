package gadget

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"muse-helper/internal/model"
	"muse-helper/internal/protocol"
	"muse-helper/internal/store"
)

// All identities, tokens and command/file contents below are public test data.
// No endpoint other than the explicit loopback httptest listeners is contacted.
const managerFixtureAccount = "home-link-fixture"
const managerFixtureNode = "testlink-012abc"
const managerFixtureVM = "vm-fixture"
const managerFixtureVMToken = "public-fixture-vm-token"

var managerFixtureAccess = [3]string{"public-fixture-access-before", "public-fixture-access-first", "public-fixture-access-second"}
var managerFixtureRefresh = [3]string{"hatch_refresh:public-fixture-refresh-before", "hatch_refresh:public-fixture-refresh-first", "hatch_refresh:public-fixture-refresh-second"}

func managerFixtureConfig(t *testing.T) model.GadgetConfig {
	t.Helper()
	material, err := json.Marshal(map[string]any{
		"node_id": managerFixtureNode, "access_token": managerFixtureAccess[0],
		"refresh_token": managerFixtureRefresh[0], "access_token_saved_at": time.Now().Unix(),
		"preferred_vm_id": managerFixtureVM, "unknown_fixture_field": "must-survive-refresh",
	})
	if err != nil {
		t.Fatal("could not encode public pairing fixture")
	}
	return model.GadgetConfig{
		Name: "Public Home Link fixture", Root: t.TempDir(), Pairing: material,
		Identity: json.RawMessage(`{"mac":"02:00:00:00:00:01","fixture":true}`),
		SDKToken: "mgst_" + strings.Repeat("A", 43),
	}
}

type managerFixture struct {
	ctx      context.Context
	cancel   context.CancelFunc
	store    *store.Store
	manager  *Manager
	server   *httptest.Server
	failures chan error
	request  []byte
	config   model.GadgetConfig
	api      func(*managerFixture, http.ResponseWriter, *http.Request) error
	script   func(*managerFixture, *managerWirePeer, int32) error
	connects atomic.Int32
	sockets  struct {
		sync.Mutex
		items map[*websocket.Conn]bool
	}
}

func newManagerFixture(t *testing.T, cfg model.GadgetConfig,
	api func(*managerFixture, http.ResponseWriter, *http.Request) error,
	script func(*managerFixture, *managerWirePeer, int32) error,
) *managerFixture {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal("could not open encrypted fixture store")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	f := &managerFixture{ctx: ctx, cancel: cancel, store: s, config: cfg,
		failures: make(chan error, 1), api: api, script: script,
		request: loadGadgetWireFixtures(t).Request}
	f.sockets.items = map[*websocket.Conn]bool{}
	t.Cleanup(func() {
		cancel()
		f.sockets.Lock()
		for ws := range f.sockets.items {
			_ = ws.CloseNow()
		}
		f.sockets.Unlock()
		// Cancel and join the manager before closing its database or listener.
		if f.manager != nil {
			f.stop(t)
		}
		if f.server != nil {
			f.server.Close()
		}
		if err := s.Close(); err != nil {
			t.Error("could not close fixture database")
		}
	})
	if err = s.SaveAccount(ctx, model.Account{ID: managerFixtureAccount, Alias: "Public fixture", Enabled: true,
		Proxy: model.Proxy{Mode: "direct"}, Policy: model.DefaultPolicy(), Gadget: cfg}); err != nil {
		t.Fatal("could not save fixture account")
	}
	f.server = httptest.NewServer(http.HandlerFunc(f.serve))
	f.manager = New(s, Options{Mock: true, APIURL: f.server.URL,
		NoiseURL: "ws" + strings.TrimPrefix(f.server.URL, "http"), RetryMin: 10 * time.Millisecond})
	return f
}

func (f *managerFixture) fail(err error) {
	if err == nil || f.ctx.Err() != nil {
		return
	}
	select {
	case f.failures <- err:
	default:
	}
}

func (f *managerFixture) serve(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/v1/noise" {
		if err := f.api(f, w, r); err != nil {
			f.fail(err)
			http.Error(w, "fixture rejected request", http.StatusBadRequest)
		}
		return
	}
	if r.Method != http.MethodGet || r.URL.Query().Get("vm_id") != managerFixtureVM ||
		r.Header.Get("Authorization") != "Bearer "+managerFixtureVMToken {
		f.fail(errors.New("Noise endpoint received the wrong VM lease or authentication shape"))
		http.Error(w, "fixture rejected lease", http.StatusUnauthorized)
		return
	}
	ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{CompressionMode: websocket.CompressionDisabled})
	if err != nil {
		f.fail(errors.New("loopback Noise WebSocket upgrade failed"))
		return
	}
	f.sockets.Lock()
	f.sockets.items[ws] = true
	f.sockets.Unlock()
	defer func() {
		_ = ws.CloseNow()
		f.sockets.Lock()
		delete(f.sockets.items, ws)
		f.sockets.Unlock()
	}()
	ws.SetReadLimit(128 << 10)
	peer, err := managerResponder(f.ctx, ws)
	if err != nil {
		f.fail(err)
		return
	}
	f.fail(f.script(f, peer, f.connects.Add(1)))
}

func (f *managerFixture) start(t *testing.T) {
	t.Helper()
	if err := f.manager.Start(f.ctx, managerFixtureAccount); err != nil {
		t.Fatal("could not start fixture Home Link manager")
	}
}

func (f *managerFixture) stop(t *testing.T) {
	t.Helper()
	done := make(chan struct{})
	go func() { f.manager.Stop(""); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Error("Home Link manager did not stop within its cleanup deadline")
	}
}

func (f *managerFixture) wait(t *testing.T, ready <-chan struct{}, message string) {
	t.Helper()
	select {
	case err := <-f.failures:
		t.Fatal(err)
	case <-ready:
		select {
		case err := <-f.failures:
			t.Fatal(err)
		default:
		}
	case <-f.ctx.Done():
		t.Fatal(message)
	}
}

func (f *managerFixture) until(t *testing.T, condition func() bool, message string) {
	t.Helper()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		if condition() {
			select {
			case err := <-f.failures:
				t.Fatal(err)
			default:
			}
			return
		}
		select {
		case err := <-f.failures:
			t.Fatal(err)
		case <-f.ctx.Done():
			t.Fatal(message)
		case <-ticker.C:
		}
	}
}

func managerReplyVM(w http.ResponseWriter) error {
	w.Header().Set("Content-Type", "application/json")
	return json.NewEncoder(w).Encode(map[string]any{"vm_list": []map[string]any{{
		"vm_id": managerFixtureVM, "vm_auth_token": managerFixtureVMToken, "default": true,
		// Discovery URLs are deliberately unusable. Mock dialing must use the
		// explicit loopback Noise root, while retaining this lease's VM ID.
		"vm_url": "https://vm-fixture.example.invalid", "vm_ws_url": "wss://vm-fixture.example.invalid",
	}}})
}

func (f *managerFixture) expectPersistedRotation(index int) error {
	a, err := f.store.Account(f.ctx, managerFixtureAccount)
	if err != nil {
		return errors.New("rotated pairing was unavailable before the next VM fetch")
	}
	var p struct {
		NodeID  string `json:"node_id"`
		Access  string `json:"access_token"`
		Refresh string `json:"refresh_token"`
		SavedAt int64  `json:"access_token_saved_at"`
		Unknown string `json:"unknown_fixture_field"`
	}
	if json.Unmarshal(a.Gadget.Pairing, &p) != nil || p.Access != managerFixtureAccess[index] ||
		p.Refresh != managerFixtureRefresh[index] || p.NodeID != managerFixtureNode ||
		p.Unknown != "must-survive-refresh" || p.SavedAt < time.Now().Add(-time.Minute).Unix() ||
		!bytes.Equal(a.Gadget.Identity, f.config.Identity) || a.Gadget.SDKToken != f.config.SDKToken {
		return errors.New("token rotation did not persist complete owner material before using it")
	}
	return nil
}

func TestManagerHomeLinkRefreshInvokesAndReconnect(t *testing.T) {
	cfg := managerFixtureConfig(t)
	var stale map[string]any
	if json.Unmarshal(cfg.Pairing, &stale) != nil {
		t.Fatal("could not decode public pairing fixture")
	}
	stale["access_token_saved_at"] = time.Now().Add(-4 * time.Hour).Unix()
	cfg.Pairing, _ = json.Marshal(stale)
	// A root test runner still exercises refresh, registration and reconnect.
	// Dangerous capabilities intentionally require a non-root Unix identity.
	dangerous := runtime.GOOS != "windows" && os.Geteuid() != 0
	if dangerous {
		cfg.AllowSystemRun, cfg.AllowFileRead, cfg.AllowFileWrite = true, true, true
		cfg.AllowedCommands = []string{"echo home-link-fixture"}
	} else {
		t.Log("system.run and file invokes require the non-root Unix acceptance runner")
	}
	var fetches, refreshes atomic.Int32
	ready := make(chan struct{})
	f := newManagerFixture(t, cfg, func(f *managerFixture, w http.ResponseWriter, r *http.Request) error {
		if r.Header.Get("X-API-Version") != "1.0.0" || r.Header.Get("User-Agent") == "" {
			return errors.New("device API request omitted its documented headers")
		}
		switch r.URL.Path {
		case "/device_token/refresh":
			index := int(refreshes.Add(1))
			if r.Method != http.MethodPost || index > 2 ||
				r.Header.Get("Authorization") != "Bearer "+managerFixtureRefresh[index-1] {
				return errors.New("refresh bearer was reused incorrectly or hatch_refresh prefix was duplicated")
			}
			var body map[string]string
			decoder := json.NewDecoder(io.LimitReader(r.Body, 16<<10))
			if decoder.Decode(&body) != nil || decoder.Decode(new(any)) != io.EOF || len(body) != 2 ||
				body["device_id"] != managerFixtureNode || body["sdk_token"] != cfg.SDKToken {
				return errors.New("refresh must name the paired node, not the MAC-shaped identity")
			}
			tokens := map[string]string{"access_token": managerFixtureAccess[index], "refresh_token": managerFixtureRefresh[index]}
			w.Header().Set("Content-Type", "application/json")
			if index == 1 {
				return json.NewEncoder(w).Encode(map[string]any{"payload": tokens})
			}
			return json.NewEncoder(w).Encode(tokens)
		case "/fetch_vms":
			call := fetches.Add(1)
			index := int(refreshes.Load())
			if r.Method != http.MethodGet || index < 1 || index > 2 || call > 3 ||
				r.Header.Get("Authorization") != "Bearer "+managerFixtureAccess[index] {
				return errors.New("VM fetch used an expired or unexpected device access token")
			}
			if err := f.expectPersistedRotation(index); err != nil {
				return err
			}
			if call == 2 {
				if index != 1 {
					return errors.New("reconnect refreshed a fresh token before its rejection")
				}
				w.WriteHeader(http.StatusUnauthorized)
				return nil
			}
			if call == 1 && index != 1 || call == 3 && index != 2 {
				return errors.New("expired-token and rejected-token refresh order was incorrect")
			}
			return managerReplyVM(w)
		default:
			return errors.New("unexpected path reached the fixture device API")
		}
	}, func(f *managerFixture, peer *managerWirePeer, connection int32) error {
		if connection > 2 {
			return errors.New("Home Link reconnected after its replacement session was healthy")
		}
		register, err := peer.register(f.ctx, f.request, cfg, dangerous)
		if err != nil {
			return err
		}
		// The official SDK accepts a register reply with no type or method.
		if err := peer.response(f.ctx, managerTestControl(map[string]any{"id": register.ID, "ok": true}), false); err != nil {
			return err
		}
		result, err := peer.invoke(f.ctx, "health", "device.health", map[string]any{})
		if err != nil || result.OK == nil || !*result.OK {
			return errors.New("top-level device.health invoke did not return success")
		}
		var health struct {
			Platform string `json:"platform"`
			Version  string `json:"version"`
		}
		if json.Unmarshal(result.Payload, &health) != nil || health.Platform != runtime.GOOS || health.Version == "" {
			return errors.New("device.health reply did not describe the running Go platform")
		}
		if connection == 1 {
			if dangerous {
				if err := peer.exerciseCapabilities(f.ctx, cfg.Root); err != nil {
					return err
				}
			}
			// A deliberate transport loss tests a real second handshake and
			// registration, rather than a manager-only state transition.
			return nil
		}
		close(ready)
		<-f.ctx.Done()
		return nil
	})
	f.start(t)
	f.wait(t, ready, "refresh/reconnect integration did not reach the second registered session")
	f.until(t, func() bool {
		status := f.manager.Status(managerFixtureAccount)
		return status.State == "online" && status.Reconnects >= 1
	}, "replacement Home Link session did not become online")
	if refreshes.Load() != 2 || fetches.Load() != 3 || f.connects.Load() != 2 {
		t.Fatal("refresh, fetch and full Noise reconnect counts did not match the acceptance sequence")
	}
	if err := f.expectPersistedRotation(2); err != nil {
		t.Fatal(err)
	}
	audits, err := f.store.Audits(f.ctx, managerFixtureAccount, 100)
	if err != nil {
		t.Fatal("could not read fixture audit results")
	}
	encoded, _ := json.Marshal(map[string]any{"status": f.manager.Status(managerFixtureAccount), "audits": audits})
	for _, secret := range append(append([]string{cfg.SDKToken, managerFixtureVMToken}, managerFixtureAccess[:]...), managerFixtureRefresh[:]...) {
		if bytes.Contains(encoded, []byte(secret)) {
			t.Fatal("Home Link status or audit retained fixture authentication material")
		}
	}
	registered, rotated := 0, 0
	for _, audit := range audits {
		if audit.Action == "gadget_register" && audit.Result == "online" {
			registered++
		}
		if audit.Action == "gadget_token_rotate" && audit.Result == "saved" {
			rotated++
		}
	}
	if registered != 2 || rotated != 2 {
		t.Fatal("successful registration and persisted rotations were not audited")
	}
	f.stop(t)
	if f.manager.Status(managerFixtureAccount).State != "stopped" {
		t.Fatal("explicit Gadget stop did not reach stopped state")
	}
}

func TestManagerFinalUnpairClearsOwnerAndStopsReconnect(t *testing.T) {
	for _, finalResponse := range []bool{false, true} {
		name := "final-body-chunk"
		if finalResponse {
			name = "final-initial-response"
		}
		t.Run(name, func(t *testing.T) {
			cfg := managerFixtureConfig(t)
			cfg.Autostart = true
			var fetches atomic.Int32
			sent := make(chan struct{})
			f := newManagerFixture(t, cfg, func(_ *managerFixture, w http.ResponseWriter, r *http.Request) error {
				if r.URL.Path != "/fetch_vms" || r.Method != http.MethodGet || fetches.Add(1) != 1 ||
					r.Header.Get("Authorization") != "Bearer "+managerFixtureAccess[0] {
					return errors.New("unpaired worker unexpectedly refreshed or fetched another VM")
				}
				return managerReplyVM(w)
			}, func(f *managerFixture, peer *managerWirePeer, connection int32) error {
				if connection != 1 {
					return errors.New("unpaired worker opened a replacement Noise session")
				}
				register, err := peer.register(f.ctx, f.request, cfg, false)
				if err != nil {
					return err
				}
				ack := managerTestControl(map[string]any{"id": register.ID, "ok": true})
				unpaired := managerTestControl(map[string]any{"event": "node.unpaired"})
				if finalResponse {
					err = peer.response(f.ctx, append(ack, unpaired...), true)
				} else if err = peer.response(f.ctx, ack, false); err == nil {
					err = peer.body(f.ctx, unpaired, true)
				}
				if err != nil {
					return err
				}
				close(sent)
				<-f.ctx.Done()
				return nil
			})
			f.start(t)
			f.wait(t, sent, "fixture did not send the final unpair message")
			f.until(t, func() bool {
				a, err := f.store.Account(f.ctx, managerFixtureAccount)
				return err == nil && len(a.Gadget.Pairing) == 0 && !a.Gadget.Autostart &&
					f.manager.Status(managerFixtureAccount).State == "error"
			}, "final end_body discarded the unpair event or retained active pairing")
			f.manager.mu.Lock()
			done := f.manager.items[managerFixtureAccount].done
			f.manager.mu.Unlock()
			f.wait(t, done, "unpaired worker did not finish")
			// RetryMin is 10ms; a retained worker would make an observable new
			// request within this bounded window. The terminal worker is joined.
			timer := time.NewTimer(100 * time.Millisecond)
			defer timer.Stop()
			select {
			case err := <-f.failures:
				t.Fatal(err)
			case <-timer.C:
			case <-f.ctx.Done():
				t.Fatal("fixture ended while checking terminal unpair state")
			}
			if fetches.Load() != 1 || f.connects.Load() != 1 {
				t.Fatal("unpair did not prevent a replacement fetch or connection")
			}
			a, err := f.store.Account(f.ctx, managerFixtureAccount)
			if err != nil || !bytes.Equal(a.Gadget.Identity, cfg.Identity) || a.Gadget.SDKToken != cfg.SDKToken {
				t.Fatal("unpair unexpectedly removed the separately imported identity or SDK configuration")
			}
		})
	}
}

func TestManagerProxyFailureNeverFallsBackToDirect(t *testing.T) {
	cfg := managerFixtureConfig(t)
	var direct atomic.Int32
	f := newManagerFixture(t, cfg, func(_ *managerFixture, w http.ResponseWriter, r *http.Request) error {
		direct.Add(1)
		return errors.New("failed account proxy was bypassed by a direct device request")
	}, func(*managerFixture, *managerWirePeer, int32) error {
		return errors.New("failed account proxy was bypassed by a direct Noise connection")
	})
	proxied := make(chan struct{}, 1)
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			f.fail(errors.New("account proxy did not receive a CONNECT request"))
		}
		select {
		case proxied <- struct{}{}:
		default:
		}
		w.WriteHeader(http.StatusProxyAuthRequired)
	}))
	t.Cleanup(proxy.Close)
	if err := f.store.UpdateAccount(f.ctx, managerFixtureAccount, func(a *model.Account) error {
		a.Proxy = model.Proxy{Mode: "http", Address: strings.TrimPrefix(proxy.URL, "http://")}
		return nil
	}); err != nil {
		t.Fatal("could not save loopback refusing proxy")
	}
	f.start(t)
	f.wait(t, proxied, "configured account proxy was never contacted")
	f.until(t, func() bool { return f.manager.Status(managerFixtureAccount).Reconnects >= 1 },
		"proxy rejection did not enter connection backoff")
	f.stop(t)
	if direct.Load() != 0 || f.connects.Load() != 0 {
		t.Fatal("proxy failure fell back to direct API or Noise traffic")
	}
}

// The test peer encodes the SDK's protobuf field numbers directly and parses
// device frames independently. Production sender, frameChunks, bodyEnvelope,
// decodeService and messageDecoder are deliberately not used by this peer.
type managerTestField struct {
	wire  uint64
	value uint64
	data  []byte
}

func managerTestFields(data []byte) (map[uint64]managerTestField, error) {
	out := map[uint64]managerTestField{}
	for len(data) != 0 {
		tag, n := binary.Uvarint(data)
		if n <= 0 || tag>>3 == 0 {
			return nil, errors.New("device sent an invalid protobuf tag")
		}
		data = data[n:]
		field := managerTestField{wire: tag & 7}
		value, size := binary.Uvarint(data)
		if size <= 0 {
			return nil, errors.New("device sent a truncated protobuf value")
		}
		data = data[size:]
		switch field.wire {
		case 0:
			field.value = value
		case 2:
			if value > uint64(len(data)) {
				return nil, errors.New("device sent a truncated protobuf byte field")
			}
			field.data, data = data[:int(value)], data[int(value):]
		default:
			return nil, errors.New("device sent an unexpected protobuf wire type")
		}
		if _, duplicate := out[tag>>3]; duplicate {
			return nil, errors.New("device sent duplicate protobuf fields")
		}
		out[tag>>3] = field
	}
	return out, nil
}

func managerTestUint(field, value uint64) []byte {
	out := binary.AppendUvarint(nil, field<<3)
	return binary.AppendUvarint(out, value)
}

func managerTestBytes(field uint64, data []byte) []byte {
	out := binary.AppendUvarint(nil, field<<3|2)
	out = binary.AppendUvarint(out, uint64(len(data)))
	return append(out, data...)
}

func managerTestControl(value any) []byte {
	data, _ := json.Marshal(value)
	return append(binary.LittleEndian.AppendUint32(nil, uint32(len(data))), data...)
}

type managerWirePeer struct {
	ws        *websocket.Conn
	transport *protocol.Transport
	nextID    uint64
	buffer    []byte
}

func managerReadWS(ctx context.Context, ws *websocket.Conn) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	kind, data, err := ws.Read(ctx)
	if err != nil || kind != websocket.MessageBinary {
		return nil, errors.New("device did not send the expected binary Noise message")
	}
	return data, nil
}

func managerWriteWS(ctx context.Context, ws *websocket.Conn, data []byte) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if ws.Write(ctx, websocket.MessageBinary, data) != nil {
		return errors.New("fixture could not send a binary Noise message")
	}
	return nil
}

func managerResponder(ctx context.Context, ws *websocket.Conn) (*managerWirePeer, error) {
	handshake, err := protocol.NewXX(false, nil, nil)
	if err != nil {
		return nil, errors.New("fixture responder could not initialize Noise")
	}
	first, err := managerReadWS(ctx, ws)
	if err != nil {
		return nil, err
	}
	if _, err := handshake.Read(first); err != nil {
		return nil, errors.New("fixture responder rejected Noise message one")
	}
	second, err := handshake.Write(nil)
	if err != nil {
		return nil, errors.New("fixture responder could not encode Noise message two")
	}
	if err := managerWriteWS(ctx, ws, second); err != nil {
		return nil, err
	}
	third, err := managerReadWS(ctx, ws)
	if err != nil {
		return nil, err
	}
	if _, err := handshake.Read(third); err != nil {
		return nil, errors.New("fixture responder rejected Noise message three")
	}
	transport, err := handshake.Split()
	if err != nil {
		return nil, errors.New("fixture responder could not split completed Noise handshake")
	}
	return &managerWirePeer{ws: ws, transport: transport}, nil
}

func (p *managerWirePeer) envelope(ctx context.Context) ([]byte, error) {
	data, err := managerReadWS(ctx, p.ws)
	if err != nil {
		return nil, err
	}
	plain, err := p.transport.Open(data)
	if err != nil {
		return nil, errors.New("device transport did not authenticate after Noise handshake")
	}
	fields, err := managerTestFields(plain)
	if err != nil {
		return nil, err
	}
	if fields[1].wire != 0 || fields[2].value != 0 || fields[3].wire != 0 || fields[3].value != 1 || fields[4].wire != 2 {
		return nil, errors.New("small device fixture message was not one valid Noise frame")
	}
	return fields[4].data, nil
}

type managerPeerMessage struct {
	Type    string          `json:"type"`
	ID      string          `json:"id"`
	Method  string          `json:"method"`
	OK      *bool           `json:"ok"`
	Params  json.RawMessage `json:"params"`
	Payload json.RawMessage `json:"payload"`
}

func (p *managerWirePeer) message(ctx context.Context) (managerPeerMessage, error) {
	for {
		if len(p.buffer) >= 4 {
			size := int(binary.LittleEndian.Uint32(p.buffer))
			if size > 256<<10 {
				return managerPeerMessage{}, errors.New("device control result exceeded its public message budget")
			}
			if len(p.buffer) >= size+4 {
				data := p.buffer[4 : size+4]
				p.buffer = p.buffer[size+4:]
				if size == 0 {
					continue
				}
				var message managerPeerMessage
				if json.Unmarshal(data, &message) != nil {
					return message, errors.New("device control message was not valid JSON")
				}
				return message, nil
			}
		}
		envelope, err := p.envelope(ctx)
		if err != nil {
			return managerPeerMessage{}, err
		}
		outer, err := managerTestFields(envelope)
		if err != nil || outer[1].wire != 0 || outer[1].value != 6 || outer[2].wire != 2 {
			return managerPeerMessage{}, errors.New("device control result used the wrong ServiceRequest service")
		}
		frame, err := managerTestFields(outer[2].data)
		if err != nil || frame[1].wire != 0 || frame[1].value != 1 || frame[4].wire != 2 {
			return managerPeerMessage{}, errors.New("device control result used the wrong stream or frame kind")
		}
		chunk, err := managerTestFields(frame[4].data)
		if err != nil || chunk[1].wire != 2 || chunk[2].value != 0 {
			return managerPeerMessage{}, errors.New("device control result used the wrong BodyChunk shape")
		}
		p.buffer = append(p.buffer, chunk[1].data...)
	}
}

func (p *managerWirePeer) register(ctx context.Context, expectedRequest []byte, cfg model.GadgetConfig, dangerous bool) (managerPeerMessage, error) {
	request, err := p.envelope(ctx)
	if err != nil || !bytes.Equal(request, expectedRequest) {
		return managerPeerMessage{}, errors.New("control POST opening differed from the independent official SDK vector")
	}
	message, err := p.message(ctx)
	if err != nil {
		return message, err
	}
	if message.Type != "req" || message.Method != "link.register" || message.ID == "" {
		return message, errors.New("control stream did not begin with link.register")
	}
	var params struct {
		Node     string                     `json:"node_id"`
		Name     string                     `json:"display_name"`
		Platform string                     `json:"platform"`
		Family   string                     `json:"device_family"`
		Wakeup   bool                       `json:"is_wakeup_supported"`
		Commands map[string]json.RawMessage `json:"commands_v2"`
	}
	if json.Unmarshal(message.Params, &params) != nil || params.Node != managerFixtureNode ||
		params.Name != cfg.Name || params.Platform != runtime.GOOS || params.Family != "gadget" || params.Wakeup {
		return message, errors.New("registration did not identify the configured paired node and platform")
	}
	expected := []string{"device.guide", "device.health"}
	if dangerous {
		expected = append(expected, "system.run", "file.read", "file.write")
	}
	if len(params.Commands) != len(expected) {
		return message, errors.New("registration advertised capabilities beyond the explicit owner policy")
	}
	for _, name := range expected {
		if len(params.Commands[name]) == 0 {
			return message, errors.New("registration omitted an expected owner-enabled capability")
		}
	}
	return message, nil
}

func (p *managerWirePeer) sendFrame(ctx context.Context, kind uint64, value []byte) error {
	frame := append(managerTestUint(1, 1), managerTestBytes(kind, value)...)
	envelope := managerTestBytes(1, frame) // ServiceResponse.payload, unlike request's field 2.
	p.nextID++
	noise := managerTestUint(1, p.nextID)
	noise = append(noise, managerTestUint(3, 1)...)
	noise = append(noise, managerTestBytes(4, envelope)...)
	sealed, err := p.transport.Seal(noise)
	if err != nil {
		return errors.New("fixture could not seal the independent service frame")
	}
	return managerWriteWS(ctx, p.ws, sealed)
}

func (p *managerWirePeer) response(ctx context.Context, data []byte, end bool) error {
	response := append(managerTestUint(1, 200), managerTestBytes(3, data)...)
	if end {
		response = append(response, managerTestUint(4, 1)...)
	}
	return p.sendFrame(ctx, 3, response)
}

func (p *managerWirePeer) body(ctx context.Context, data []byte, end bool) error {
	body := managerTestBytes(1, data)
	if end {
		body = append(body, managerTestUint(2, 1)...)
	}
	return p.sendFrame(ctx, 4, body)
}

func (p *managerWirePeer) invoke(ctx context.Context, id, command string, params map[string]any) (managerPeerMessage, error) {
	// Command and timeout are top-level SDK fields, not nested in params.
	data := managerTestControl(map[string]any{"method": "link.invoke", "id": id,
		"command": command, "params": params, "timeout_ms": 10000})
	if err := p.body(ctx, data, false); err != nil {
		return managerPeerMessage{}, err
	}
	message, err := p.message(ctx)
	if err != nil {
		return message, err
	}
	if message.Method != "link.result" || message.ID != id {
		return message, errors.New("invoke reply omitted link.result or changed its invocation ID")
	}
	return message, nil
}

func (p *managerWirePeer) exerciseCapabilities(ctx context.Context, root string) error {
	message, err := p.invoke(ctx, "echo", "system.run", map[string]any{"command": "echo home-link-fixture"})
	if err != nil || message.OK == nil || !*message.OK {
		return errors.New("owner-enabled system.run echo failed over Home Link")
	}
	var command struct {
		Stdout   string `json:"stdout"`
		Stderr   string `json:"stderr"`
		Exit     int    `json:"exit_code"`
		TimedOut bool   `json:"timed_out"`
	}
	if json.Unmarshal(message.Payload, &command) != nil || command.Stdout != "home-link-fixture\n" ||
		command.Stderr != "" || command.Exit != 0 || command.TimedOut {
		return errors.New("Home Link system.run did not preserve stdout and exit status")
	}
	first, last := []byte("first fixture "), []byte("second fixture")
	path := filepath.Join(root, "home-link", "roundtrip.txt")
	message, err = p.invoke(ctx, "write-first", "file.write", map[string]any{
		"path": path, "data_b64": base64.StdEncoding.EncodeToString(first), "create_parents": true,
	})
	if err != nil || message.OK == nil || !*message.OK {
		return errors.New("first Home Link file.write chunk failed")
	}
	var written struct {
		Received int64  `json:"received"`
		Complete bool   `json:"complete"`
		SHA256   string `json:"sha256"`
	}
	if json.Unmarshal(message.Payload, &written) != nil || written.Complete || written.Received != int64(len(first)) {
		return errors.New("first file.write reply did not retain the incomplete upload offset")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		return errors.New("incomplete Home Link file.write published the destination")
	}
	complete := append(append([]byte(nil), first...), last...)
	digest := sha256.Sum256(complete)
	expectedHash := hex.EncodeToString(digest[:])
	message, err = p.invoke(ctx, "write-final", "file.write", map[string]any{
		"path": path, "data_b64": base64.StdEncoding.EncodeToString(last), "offset": len(first),
		"final": true, "sha256": expectedHash,
	})
	if err != nil || message.OK == nil || !*message.OK || json.Unmarshal(message.Payload, &written) != nil ||
		!written.Complete || written.SHA256 != expectedHash {
		return errors.New("final Home Link file.write did not commit its complete checked content")
	}
	message, err = p.invoke(ctx, "read", "file.read", map[string]any{"path": path, "offset": 0, "limit": 65536})
	if err != nil || message.OK == nil || !*message.OK {
		return errors.New("Home Link file.read round trip failed")
	}
	var read struct {
		Data       string `json:"data_b64"`
		EOF        bool   `json:"eof"`
		NextOffset int64  `json:"next_offset"`
	}
	if json.Unmarshal(message.Payload, &read) != nil || read.Data != base64.StdEncoding.EncodeToString(complete) ||
		!read.EOF || read.NextOffset != int64(len(complete)) {
		return errors.New("Home Link file.read returned the wrong content, offset or end flag")
	}
	return nil
}
