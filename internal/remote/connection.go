package remote

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"muse-helper/internal/model"
	"muse-helper/internal/protocol"
)

func netIP(s string) string {
	ip := net.ParseIP(s)
	if ip == nil {
		return ""
	}
	return ip.String()
}

type noiseConnection struct {
	ws        *websocket.Conn
	transport *protocol.Transport
	profile   Profile
	mu        sync.Mutex
	nextID    uint64
	decoder   protocol.Decoder
	closed    atomic.Bool
}

func (c *Client) Connect(ctx context.Context, session, vmID string) (Connection, error) {
	token, e := c.Touch(ctx, session, vmID)
	if e != nil {
		return nil, e
	}
	u := *c.gateway
	q := u.Query()
	q.Set("vm_id", vmID)
	q.Set("auth_token", token.Value)
	u.RawQuery = q.Encode()
	hctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	ws, resp, e := websocket.Dial(hctx, u.String(), &websocket.DialOptions{HTTPClient: c.http})
	if resp != nil && resp.Body != nil {
		resp.Body.Close()
	}
	if e != nil {
		return nil, ErrNetwork
	}
	ok := false
	defer func() {
		if !ok {
			ws.CloseNow()
		}
	}()
	ws.SetReadLimit(65536)
	x, e := protocol.NewXX(true, nil, nil)
	if e != nil {
		return nil, ErrProtocol
	}
	nonce := make([]byte, 32)
	if _, e = io.ReadFull(rand.Reader, nonce); e != nil {
		return nil, ErrProtocol
	}
	msg, e := x.Write(protocol.Bytes(c.profile.Wire.Nonce, nonce))
	if e != nil {
		return nil, ErrProtocol
	}
	if ws.Write(hctx, websocket.MessageBinary, msg) != nil {
		return nil, ErrNetwork
	}
	typ, msg, e := ws.Read(hctx)
	if e != nil || typ != websocket.MessageBinary {
		return nil, ErrNetwork
	}
	// Server evidence remains opaque, as recorded by the local audit. A validated
	// live profile must document whether a newer server requires attestation.
	if _, e = x.Read(msg); e != nil {
		return nil, ErrProtocol
	}
	msg, e = x.Write(nil)
	if e != nil {
		return nil, ErrProtocol
	}
	if ws.Write(hctx, websocket.MessageBinary, msg) != nil {
		return nil, ErrNetwork
	}
	t, e := x.Split()
	if e != nil {
		return nil, ErrProtocol
	}
	ok = true
	return &noiseConnection{ws: ws, transport: t, profile: c.profile}, nil
}
func (n *noiseConnection) Close() error {
	n.closed.Store(true)
	return n.ws.CloseNow()
}
func (n *noiseConnection) call(ctx context.Context, method, path string, body any) (map[string]any, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed.Load() {
		return nil, ErrNetwork
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	var b []byte
	var e error
	if body != nil {
		b, e = json.Marshal(body)
		if e != nil {
			return nil, ErrProtocol
		}
	}
	n.nextID++
	if n.nextID == 0 {
		return nil, ErrProtocol
	}
	encoded := protocol.Pack(protocol.EncodeRPC(n.profile.Wire, protocol.RPC{ID: n.nextID, Service: "sentinel", Method: method, Path: path, Body: b}))
	fail := func(err error) (map[string]any, error) { n.closed.Store(true); n.ws.CloseNow(); return nil, err }
	if len(encoded) > protocol.MaxFrame {
		return fail(ErrProtocol)
	}
	for len(encoded) > 0 {
		size := n.profile.Wire.ChunkSize
		if len(encoded) < size {
			size = len(encoded)
		}
		sealed, e := n.transport.Seal(encoded[:size])
		if e != nil {
			return fail(ErrProtocol)
		}
		if n.ws.Write(ctx, websocket.MessageBinary, sealed) != nil {
			return fail(ErrNetwork)
		}
		encoded = encoded[size:]
	}
	for {
		typ, data, e := n.ws.Read(ctx)
		if e != nil || typ != websocket.MessageBinary {
			return fail(ErrNetwork)
		}
		b, e = n.transport.Open(data)
		if e != nil {
			return fail(ErrProtocol)
		}
		frames, e := n.decoder.Feed(b)
		if e != nil {
			return fail(ErrProtocol)
		}
		for _, frame := range frames {
			r, e := protocol.DecodeRPC(n.profile.Wire, frame)
			if e != nil || r.ID != n.nextID || r.Service != "sentinel" {
				return fail(ErrProtocol)
			}
			if r.Status == 401 || r.Status == 403 {
				return fail(ErrAuth)
			}
			if r.Status < 200 || r.Status >= 300 {
				return fail(ErrProtocol)
			}
			if len(frames) != 1 {
				return fail(ErrProtocol)
			}
			if len(r.Body) == 0 {
				return map[string]any{}, nil
			}
			var m map[string]any
			d := json.NewDecoder(bytes.NewReader(r.Body))
			d.UseNumber()
			if d.Decode(&m) != nil || d.Decode(new(any)) != io.EOF {
				return fail(ErrProtocol)
			}
			if len(frames) != 1 {
				return fail(ErrProtocol)
			}
			return m, nil
		}
	}
}
func (n *noiseConnection) List(ctx context.Context) ([]model.Approval, error) {
	m, e := n.call(ctx, "GET", n.profile.Paths.Approvals, nil)
	if e != nil {
		return nil, e
	}
	values, ok := field(m, n.profile.Fields.ApprovalList).([]any)
	if !ok || len(values) > 10000 {
		return nil, ErrProtocol
	}
	out := make([]model.Approval, 0, len(values))
	seen := map[string]bool{}
	for _, v := range values {
		a, e := parseApproval(n.profile, v)
		if e != nil || seen[a.ID] {
			return nil, ErrProtocol
		}
		seen[a.ID] = true
		out = append(out, a)
	}
	return out, nil
}
func (n *noiseConnection) Get(ctx context.Context, id string) (model.Approval, error) {
	if !safeID(id) {
		return model.Approval{}, errors.New("审批标识无效")
	}
	m, e := n.call(ctx, "GET", strings.ReplaceAll(n.profile.Paths.Approval, "{id}", id), nil)
	if e != nil {
		return model.Approval{}, e
	}
	a, e := parseApproval(n.profile, m)
	if e != nil || a.ID != id {
		return model.Approval{}, ErrProtocol
	}
	return a, nil
}
func (n *noiseConnection) Decide(ctx context.Context, id string, option model.Option) error {
	if !safeID(id) {
		return errors.New("审批标识无效")
	}
	// Refetch offered options before every mutation. Copying an option, rather
	// than constructing a scope, is required even for a manual decision.
	approval, e := n.Get(ctx, id)
	if e != nil {
		return e
	}
	if approval.Status != "pending" {
		return errors.New("审批已不在待批状态")
	}
	var selected *model.Option
	for i := range approval.Options {
		o := &approval.Options[i]
		if o.ID == option.ID && o.Decision == option.Decision && jsonEqual(o.Scope, option.Scope) {
			selected = o
			break
		}
	}
	if selected == nil {
		return errors.New("只能选择服务端实际提供的审批选项")
	}
	f := n.profile.Fields
	body := map[string]any{f.Decision: selected.Decision, f.Scope: selected.Scope}
	if selected.ID != "" {
		body[f.OptionID] = selected.ID
	}
	_, e = n.call(ctx, "POST", strings.ReplaceAll(n.profile.Paths.Decide, "{id}", id), body)
	return e
}
func safeID(id string) bool {
	if len(id) == 0 || len(id) > 200 {
		return false
	}
	for _, r := range id {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}
func jsonEqual(a, b []byte) bool {
	var x, y any
	da, db := json.NewDecoder(bytes.NewReader(a)), json.NewDecoder(bytes.NewReader(b))
	da.UseNumber()
	db.UseNumber()
	if da.Decode(&x) != nil || db.Decode(&y) != nil || da.Decode(new(any)) != io.EOF || db.Decode(new(any)) != io.EOF {
		return false
	}
	xx, _ := json.Marshal(x)
	yy, _ := json.Marshal(y)
	return bytes.Equal(xx, yy)
}
func parseApproval(p Profile, m any) (model.Approval, error) {
	f := p.Fields
	a := model.Approval{ID: text(m, f.ApprovalID), Status: text(m, f.ApprovalStatus), Payload: model.Payload{Type: text(m, f.PayloadType), Destination: text(m, f.Destination), Port: integer(m, f.Port)}}
	if !safeID(a.ID) || a.Status == "" || a.Payload.Type == "" {
		return a, ErrProtocol
	}
	// Unknown types are retained for observation; the policy engine skips them.
	options, ok := field(m, f.Options).([]any)
	if !ok || len(options) > 100 {
		return a, ErrProtocol
	}
	for _, v := range options {
		decision := text(v, f.Decision)
		scope := field(v, f.Scope)
		if decision == "" || scope == nil {
			return a, ErrProtocol
		}
		b, e := json.Marshal(scope)
		if e != nil {
			return a, ErrProtocol
		}
		a.Options = append(a.Options, model.Option{ID: text(v, f.OptionID), Decision: decision, Scope: b})
	}
	return a, nil
}
