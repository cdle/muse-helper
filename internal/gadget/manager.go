// Package gadget implements the Home Link control surface. Voice, media,
// Bluetooth provisioning and interactive chat are deliberately out of scope.
package gadget

import (
	"context"
	"encoding/json"
	"errors"
	"math/rand/v2"
	"sync"
	"time"

	"muse-helper/internal/model"
	"muse-helper/internal/remote"
	"muse-helper/internal/store"
)

type Options struct {
	Mock, EnableLive bool
	APIURL, NoiseURL string // Overrides are accepted only in loopback mock mode.
	RetryMin         time.Duration
}

type Event struct {
	Time    time.Time `json:"time"`
	Message string    `json:"message"`
}

type Status struct {
	AccountID   string    `json:"account_id"`
	State       string    `json:"state"`
	LastError   string    `json:"last_error,omitempty"`
	ConnectedAt time.Time `json:"connected_at,omitempty"`
	Reconnects  int       `json:"reconnects"`
	Logs        []Event   `json:"logs"`
}

type running struct {
	cancel context.CancelFunc
	done   chan struct{}
	status Status
}

type Manager struct {
	store *store.Store
	opts  Options
	ops   sync.Mutex // Serialize start/stop and edits which invalidate ownership.
	mu    sync.Mutex
	ctx   context.Context
	items map[string]*running
}

func New(s *store.Store, opts Options) *Manager {
	return &Manager{store: s, opts: opts, ctx: context.Background(), items: map[string]*running{}}
}

func (m *Manager) Boot(ctx context.Context) {
	m.ops.Lock()
	defer m.ops.Unlock()
	m.ctx = ctx
	accounts, err := m.store.Accounts(ctx)
	if err != nil {
		return
	}
	for _, a := range accounts {
		if a.Gadget.Autostart {
			_ = m.startLocked(ctx, a.ID)
		}
	}
}

func (m *Manager) Start(ctx context.Context, id string) error {
	m.ops.Lock()
	defer m.ops.Unlock()
	return m.startLocked(ctx, id)
}

func (m *Manager) startLocked(ctx context.Context, id string) error {
	if !m.opts.Mock && !m.opts.EnableLive {
		return remote.ErrLiveDisabled
	}
	if m.ctx.Err() != nil {
		return errors.New("Gadget 服务正在停止")
	}
	account, err := m.store.Account(ctx, id)
	if err != nil {
		return err
	}
	if err = ValidateMaterials(account.Gadget); err != nil {
		return err
	}
	if _, err = NewExecutor(account.Gadget); err != nil {
		return err
	}
	settings, err := m.store.Settings(ctx)
	if err != nil {
		return err
	}
	proxy := account.Proxy
	if account.UseDefaultProxy {
		proxy = settings.DefaultProxy
	}
	if err = proxy.Validate(settings.VMMode); err != nil {
		return err
	}
	m.mu.Lock()
	old := m.items[id]
	if old != nil && old.cancel != nil {
		m.mu.Unlock()
		return nil
	}
	m.mu.Unlock()
	if err = m.audit(ctx, id, "gadget_start", "requested"); err != nil {
		return err
	}
	workerCtx, cancel := context.WithCancel(m.ctx)
	item := &running{cancel: cancel, done: make(chan struct{}), status: Status{AccountID: id, State: "starting", Logs: []Event{}}}
	m.mu.Lock()
	m.items[id] = item
	m.mu.Unlock()
	go m.run(workerCtx, id, item)
	return nil
}

func (m *Manager) Stop(id string) {
	m.ops.Lock()
	defer m.ops.Unlock()
	m.stopLocked(id)
}

func (m *Manager) stopLocked(id string) {
	m.mu.Lock()
	items := []*running{}
	for account, item := range m.items {
		if (id == "" || account == id) && item.cancel != nil {
			item.cancel()
			items = append(items, item)
		}
	}
	m.mu.Unlock()
	for _, item := range items {
		<-item.done
	}
}

// Edit stops connections and in-flight commands before replacing their owning
// configuration. Active devices reconnect afterward using the new account proxy.
func (m *Manager) Edit(ctx context.Context, id string, fn func() error) error {
	m.ops.Lock()
	defer m.ops.Unlock()
	m.mu.Lock()
	active := []string{}
	for account, item := range m.items {
		if (id == "" || account == id) && item.cancel != nil {
			active = append(active, account)
		}
	}
	m.mu.Unlock()
	m.stopLocked(id)
	err := fn()
	for _, account := range active {
		_ = m.startLocked(ctx, account)
	}
	return err
}

// Replace is used for migration: imported credentials never start implicitly.
func (m *Manager) Replace(fn func() error) error {
	m.ops.Lock()
	defer m.ops.Unlock()
	m.stopLocked("")
	err := fn()
	m.mu.Lock()
	m.items = map[string]*running{}
	m.mu.Unlock()
	return err
}

func (m *Manager) Status(id string) Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	if item := m.items[id]; item != nil {
		out := item.status
		out.Logs = append([]Event{}, out.Logs...)
		return out
	}
	return Status{AccountID: id, State: "stopped", Logs: []Event{}}
}

// event accepts only fixed local descriptions, never server strings or inputs.
func (m *Manager) event(item *running, state, message string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if state != "" {
		item.status.State = state
		item.status.LastError = ""
		if state == "error" || state == "reconnecting" {
			item.status.LastError = message
		}
		if state == "online" {
			item.status.ConnectedAt = time.Now().UTC()
		}
	}
	item.status.Logs = append(item.status.Logs, Event{Time: time.Now().UTC(), Message: message})
	if len(item.status.Logs) > 100 {
		item.status.Logs = append([]Event(nil), item.status.Logs[len(item.status.Logs)-100:]...)
	}
}

func (m *Manager) audit(ctx context.Context, id, action, result string) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	return m.store.AppendAudit(ctx, model.Audit{AccountID: id, Type: "gadget", Action: action, Result: result})
}

func (m *Manager) run(ctx context.Context, id string, item *running) {
	defer func() {
		if ctx.Err() != nil || m.Status(id).State != "error" {
			m.event(item, "stopped", "Gadget 已停止")
		}
		_ = m.audit(ctx, id, "gadget_stop", "stopped")
		m.mu.Lock()
		item.cancel = nil
		close(item.done)
		m.mu.Unlock()
	}()
	delay := m.opts.RetryMin
	if delay <= 0 {
		delay = time.Second
	}
	for ctx.Err() == nil {
		m.event(item, "connecting", "正在建立 Home Link 连接")
		started := time.Now()
		err := m.attempt(ctx, id, item)
		if ctx.Err() != nil {
			return
		}
		if errors.Is(err, errUnpaired) || errors.Is(err, errCredentials) || errors.Is(err, errPairing) {
			m.event(item, "error", "配对凭据已失效，请在面板重新导入")
			return
		}
		m.event(item, "reconnecting", "连接断开；将经同一账号代理退避重连")
		m.mu.Lock()
		item.status.Reconnects++
		m.mu.Unlock()
		if time.Since(started) > time.Minute {
			delay = time.Second
		}
		wait := delay + time.Duration(rand.Int64N(int64(delay/4+1)))
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		delay = min(time.Minute, delay*2)
	}
}

func (m *Manager) updatePairing(ctx context.Context, id string, previous, next json.RawMessage) error {
	return m.store.UpdateAccount(ctx, id, func(account *model.Account) error {
		if ctx.Err() != nil || !samePairing(account.Gadget.Pairing, previous) {
			return errCredentials
		}
		account.Gadget.Pairing = next
		return nil
	})
}
