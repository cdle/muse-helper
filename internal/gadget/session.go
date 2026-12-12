package gadget

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"runtime"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/google/uuid"
	"muse-helper/internal/model"
	"muse-helper/internal/protocol"
)

type sender struct {
	mu        sync.Mutex
	ws        *websocket.Conn
	transport *protocol.Transport
}

func (s *sender) send(ctx context.Context, data []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	frames, err := frameChunks(data)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	for _, frame := range frames {
		sealed, err := s.transport.Seal(frame)
		if err != nil {
			return err
		}
		if err = s.ws.Write(ctx, websocket.MessageBinary, sealed); err != nil {
			return errConnection
		}
	}
	return nil
}

func (s *sender) message(ctx context.Context, value any) error {
	data, err := encodeMessage(value)
	if err != nil {
		return err
	}
	return s.send(ctx, bodyEnvelope(data))
}

func handshake(ctx context.Context, ws *websocket.Conn) (*protocol.Transport, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	h, err := protocol.NewXX(true, nil, nil)
	if err != nil {
		return nil, err
	}
	msg, err := h.Write(nil)
	if err != nil {
		return nil, err
	}
	if err = ws.Write(ctx, websocket.MessageBinary, msg); err != nil {
		return nil, errConnection
	}
	kind, msg, err := ws.Read(ctx)
	if err != nil || kind != websocket.MessageBinary {
		return nil, errConnection
	}
	if _, err = h.Read(msg); err != nil {
		return nil, errWire
	}
	msg, err = h.Write(nil)
	if err != nil {
		return nil, errWire
	}
	if err = ws.Write(ctx, websocket.MessageBinary, msg); err != nil {
		return nil, errConnection
	}
	return h.Split()
}

type controlMessage struct {
	Type      string          `json:"type"`
	ID        json.RawMessage `json:"id"`
	Method    string          `json:"method"`
	OK        *bool           `json:"ok"`
	Event     string          `json:"event"`
	Params    json.RawMessage `json:"params"`
	Command   string          `json:"command"`
	TimeoutMS int             `json:"timeout_ms"`
	Error     json.RawMessage `json:"error"`
}

func validInvokeID(raw json.RawMessage) bool {
	var id string
	return len(raw) <= 256 && json.Unmarshal(raw, &id) == nil && id != ""
}

func (m *Manager) session(parent context.Context, client *http.Client, endpoint, token, id string, cfg model.GadgetConfig, pairing pairing, exec *Executor, item *running) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	// Long-lived sessions reconnect to rotate the device token before the next
	// three-hour interval; cancellation also kills all outstanding child commands.
	untilRefresh := max(time.Second, time.Until(time.Unix(int64(pairing.SavedAt), 0).Add(refreshAge)))
	rotation := time.AfterFunc(untilRefresh, cancel)
	defer rotation.Stop()
	dialCtx, dialCancel := context.WithTimeout(ctx, 20*time.Second)
	ws, resp, err := websocket.Dial(dialCtx, endpoint, &websocket.DialOptions{HTTPClient: client, HTTPHeader: http.Header{"Authorization": {"Bearer " + token}}, CompressionMode: websocket.CompressionDisabled})
	dialCancel()
	if err != nil {
		if resp != nil && resp.Body != nil {
			resp.Body.Close()
		}
		return errConnection
	}
	defer ws.CloseNow()
	ws.SetReadLimit(128 << 10)
	transport, err := handshake(ctx, ws)
	if err != nil {
		return err
	}
	send := &sender{ws: ws, transport: transport}
	if err = send.send(ctx, requestEnvelope()); err != nil {
		return err
	}
	registerID := uuid.NewString()
	name := cfg.Name
	if name == "" {
		name = "Muse Helper Gadget"
	}
	register := map[string]any{"type": "req", "id": registerID, "method": "link.register", "params": map[string]any{"node_id": pairing.NodeID, "display_name": name, "platform": runtime.GOOS, "version": "phase3-go", "device_family": "gadget", "model_id": "muse-helper-go", "metadata": map[string]string{"model_name": "Muse Helper Go"}, "is_wakeup_supported": false, "commands_v2": exec.Specs()}}
	if err = send.message(ctx, register); err != nil {
		return err
	}
	registerTimer := time.AfterFunc(30*time.Second, cancel)
	defer registerTimer.Stop()
	var workers sync.WaitGroup
	defer func() { cancel(); workers.Wait() }()
	workers.Go(func() {
		tick := time.NewTicker(20 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				pingCtx, pingCancel := context.WithTimeout(ctx, 15*time.Second)
				err := ws.Ping(pingCtx)
				pingCancel()
				if err != nil {
					cancel()
					return
				}
			}
		}
	})
	var chunks chunkDecoder
	var messages messageDecoder
	registered := false
	gotResponse := false
	slots := make(chan struct{}, 4)
	seen := map[string]bool{}
	for ctx.Err() == nil {
		kind, data, err := ws.Read(ctx)
		if err != nil || kind != websocket.MessageBinary {
			return errConnection
		}
		data, err = transport.Open(data)
		if err != nil {
			return errWire
		}
		data, err = chunks.feed(data)
		if err != nil {
			return err
		}
		if data == nil {
			continue
		}
		frame, err := decodeService(data)
		if err != nil || frame.stream != 1 || frame.kind == 5 {
			return errWire
		}
		if frame.kind == 3 {
			if gotResponse || frame.status < 200 || frame.status >= 300 {
				return errConnection
			}
			gotResponse = true
		} else if !gotResponse {
			return errWire
		}
		values, err := messages.feed(frame.body)
		if err != nil {
			return err
		}
		for _, value := range values {
			var msg controlMessage
			if json.Unmarshal(value, &msg) != nil {
				return errWire
			}
			var replyID string
			_ = json.Unmarshal(msg.ID, &replyID)
			if replyID == registerID && msg.Method == "" {
				if registered || msg.OK != nil && !*msg.OK || len(msg.Error) > 0 && string(msg.Error) != "null" && string(msg.Error) != "false" && string(msg.Error) != `""` {
					return errConnection
				}
				registered = true
				registerTimer.Stop()
				m.event(item, "online", "Home Link 注册成功")
				if err := m.audit(ctx, id, "gadget_register", "online"); err != nil {
					return err
				}
				continue
			}
			if msg.Event == "link.unpaired" || msg.Event == "node.unpaired" {
				return errUnpaired
			}
			if msg.Method != "link.invoke" {
				continue
			}
			if !registered || !validInvokeID(msg.ID) || len(seen) >= 4096 || seen[string(msg.ID)] {
				return errWire
			}
			seen[string(msg.ID)] = true
			if msg.Command == "" || len(msg.Command) > 64 || msg.TimeoutMS < 0 {
				return errWire
			}
			select {
			case slots <- struct{}{}:
			default:
				if err := send.message(ctx, map[string]any{"method": "link.result", "id": msg.ID, "ok": false, "error": "device is busy"}); err != nil {
					return err
				}
				continue
			}
			workers.Go(func() {
				defer func() { <-slots }()
				limit := msg.TimeoutMS
				if limit <= 0 {
					limit = 120000
				}
				invokeCtx, invokeCancel := context.WithTimeout(ctx, time.Duration(min(limit, 600000))*time.Millisecond)
				defer invokeCancel()
				known := msg.Command == "device.guide" || msg.Command == "device.health" || msg.Command == "system.run" || msg.Command == "file.read" || msg.Command == "file.write"
				action := "gadget_invoke_unknown"
				if known {
					action = "gadget_" + msg.Command
				}
				if ctx.Err() != nil || m.audit(ctx, id, action, "requested") != nil {
					cancel()
					return
				}
				result := exec.Run(invokeCtx, msg.Command, msg.Params, msg.TimeoutMS)
				outcome := "failed"
				if result["ok"] == true {
					outcome = "completed"
				}
				_ = m.audit(ctx, id, action, outcome)
				m.event(item, "", "设备调用已处理："+action+" / "+outcome)
				result["method"], result["id"] = "link.result", msg.ID
				if ctx.Err() == nil && send.message(ctx, result) != nil {
					cancel()
				}
			})
		}
		if frame.end {
			return errConnection
		}
	}
	return errors.New("Gadget 连接已取消")
}
