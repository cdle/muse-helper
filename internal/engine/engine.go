package engine

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"math/big"
	"sort"
	"strings"
	"sync"
	"time"

	"muse-helper/internal/model"
	"muse-helper/internal/remote"
	"muse-helper/internal/store"
)

type Remote interface {
	StartLogin(context.Context, string) (remote.LoginState, error)
	ContinueLogin(context.Context, remote.LoginState, string, string) (remote.LoginState, error)
	Connect(context.Context, string, string) (remote.Connection, error)
	Touch(context.Context, string, string) (remote.Token, error)
	SessionRotation() (string, time.Time)
	Close()
}
type Factory func(model.Proxy, bool) (Remote, error)
type Options struct {
	Factory       Factory
	TouchInterval time.Duration
	RetryBase     time.Duration
	Notify        func(context.Context, model.Account, string)
}
type running struct {
	cancel      context.CancelFunc
	done        chan struct{}
	fingerprint [32]byte
}
type Engine struct {
	s          *store.Store
	opts       Options
	gate       sync.RWMutex
	mu         sync.Mutex
	workers    map[string]*running
	statuses   map[string]model.WorkerStatus
	pending    map[string][]model.Pending
	accountMu  map[string]*sync.Mutex
	decisionMu map[string]*sync.Mutex
	cancel     context.CancelFunc
	done       chan struct{}
}

func New(s *store.Store, opts Options) *Engine {
	if opts.TouchInterval <= 0 {
		opts.TouchInterval = 5 * time.Minute
	}
	if opts.RetryBase <= 0 {
		opts.RetryBase = time.Second
	}
	return &Engine{s: s, opts: opts, workers: map[string]*running{}, statuses: map[string]model.WorkerStatus{}, pending: map[string][]model.Pending{}, accountMu: map[string]*sync.Mutex{}, decisionMu: map[string]*sync.Mutex{}}
}
func (e *Engine) Start(ctx context.Context) {
	e.mu.Lock()
	if e.cancel != nil {
		e.mu.Unlock()
		return
	}
	ctx, e.cancel = context.WithCancel(ctx)
	e.done = make(chan struct{})
	e.mu.Unlock()
	go func() {
		defer close(e.done)
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			e.reconcile(ctx)
			select {
			case <-ctx.Done():
				e.stopWorkers()
				return
			case <-t.C:
			}
		}
	}()
}
func (e *Engine) Close() {
	e.mu.Lock()
	cancel, done := e.cancel, e.done
	e.mu.Unlock()
	if cancel != nil {
		cancel()
		<-done
	}
}
func (e *Engine) stopWorkers() {
	e.mu.Lock()
	all := []*running{}
	for _, r := range e.workers {
		r.cancel()
		all = append(all, r)
	}
	e.workers = map[string]*running{}
	e.mu.Unlock()
	for _, r := range all {
		<-r.done
	}
	e.mu.Lock()
	e.pending = map[string][]model.Pending{}
	e.mu.Unlock()
}
func (e *Engine) Edit(fn func() error) error { e.gate.Lock(); defer e.gate.Unlock(); return fn() }
func (e *Engine) AccountLock(id string) func() {
	e.mu.Lock()
	m := e.accountMu[id]
	if m == nil {
		m = &sync.Mutex{}
		e.accountMu[id] = m
	}
	e.mu.Unlock()
	m.Lock()
	return m.Unlock
}

// decisionLock serializes fresh reads and decisions for a single account/VM.
func (e *Engine) decisionLock(id, vm string) func() {
	e.mu.Lock()
	key := id + "/" + vm
	m := e.decisionMu[key]
	if m == nil {
		m = &sync.Mutex{}
		e.decisionMu[key] = m
	}
	e.mu.Unlock()
	m.Lock()
	return m.Unlock
}
func effective(a model.Account, s model.Settings) model.Proxy {
	if a.UseDefaultProxy {
		return s.DefaultProxy
	}
	return a.Proxy
}
func fingerprint(a model.Account, v model.VM, s model.Settings) [32]byte {
	b, _ := json.Marshal(struct {
		Enabled bool
		Proxy   model.Proxy
		VM      model.VM
		Mode    bool
		Policy  model.Policy
	}{a.Enabled, effective(a, s), v, s.VMMode, a.Policy})
	return sha256.Sum256(b)
}
func (e *Engine) reconcile(ctx context.Context) {
	accounts, err := e.s.Accounts(ctx)
	if err != nil {
		return
	}
	settings, err := e.s.Settings(ctx)
	if err != nil {
		return
	}
	type plan struct {
		a  model.Account
		v  model.VM
		fp [32]byte
	}
	plans := map[string]plan{}
	for _, a := range accounts {
		if !a.Enabled {
			continue
		}
		for _, v := range a.VMs {
			if v.Enabled {
				plans[a.ID+"/"+v.ID] = plan{a, v, fingerprint(a, v, settings)}
			}
		}
	}
	e.mu.Lock()
	stop := map[string]*running{}
	for k, r := range e.workers {
		p, ok := plans[k]
		if !ok || p.fp != r.fingerprint {
			r.cancel()
			stop[k] = r
			delete(e.workers, k)
		}
	}
	e.mu.Unlock()
	for k, r := range stop {
		<-r.done
		e.mu.Lock()
		delete(e.pending, k)
		delete(e.statuses, k)
		e.mu.Unlock()
	}
	if ctx.Err() != nil {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for k, p := range plans {
		if _, ok := e.workers[k]; ok {
			continue
		}
		wctx, cancel := context.WithCancel(ctx)
		r := &running{cancel: cancel, done: make(chan struct{}), fingerprint: p.fp}
		e.workers[k] = r
		go func(k string, p plan, r *running) { defer close(r.done); e.run(wctx, k, p.a.ID, p.v.ID, p.fp) }(k, p, r)
	}
}
func (e *Engine) Statuses(account string) []model.WorkerStatus {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := []model.WorkerStatus{}
	for _, s := range e.statuses {
		if account == "" || s.AccountID == account {
			out = append(out, s)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].AccountID == out[j].AccountID {
			return out[i].VMID < out[j].VMID
		}
		return out[i].AccountID < out[j].AccountID
	})
	return out
}
func (e *Engine) Pending(account string) []model.Pending {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := []model.Pending{}
	for _, items := range e.pending {
		for _, p := range items {
			if account == "" || p.AccountID == account {
				out = append(out, p)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].AccountID+out[i].VMID+out[i].Approval.ID < out[j].AccountID+out[j].VMID+out[j].Approval.ID
	})
	return out
}
func (e *Engine) status(k, id, vm, state string, err error, retry time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	s := e.statuses[k]
	s.AccountID = id
	s.VMID = vm
	s.State = state
	s.RetryAt = retry
	s.LastError = ""
	if err != nil {
		s.LastError = safeError(err)
	}
	if state != "connected" {
		s.SelfConnectionAllowed = false
	}
	e.statuses[k] = s
}
func safeError(err error) string {
	for _, known := range []error{remote.ErrAuth, remote.ErrRateLimited, remote.ErrLiveDisabled, remote.ErrProtocol, remote.ErrNetwork} {
		if errors.Is(err, known) {
			return known.Error()
		}
	}
	return "连接或操作失败，请检查账号、代理与协议配置"
}
func (e *Engine) audit(ctx context.Context, a model.Audit) { _ = e.s.AppendAudit(ctx, a) }
func (e *Engine) notify(ctx context.Context, a model.Account, message string) {
	if e.opts.Notify != nil {
		e.opts.Notify(ctx, a, message)
	}
}
func wait(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
func (e *Engine) rotate(ctx context.Context, id string, c Remote) error {
	session, expires := c.SessionRotation()
	if session == "" {
		return nil
	}
	return e.s.UpdateAccount(ctx, id, func(a *model.Account) error {
		a.Session = session
		if !expires.IsZero() {
			a.SessionExpires = expires
		}
		return nil
	})
}
func (e *Engine) load(ctx context.Context, id, vm string, fp [32]byte) (model.Account, model.VM, model.Settings, error) {
	a, err := e.s.Account(ctx, id)
	if err != nil {
		return a, model.VM{}, model.Settings{}, err
	}
	s, err := e.s.Settings(ctx)
	if err != nil {
		return a, model.VM{}, s, err
	}
	for _, v := range a.VMs {
		if v.ID == vm && v.Enabled && a.Enabled && fingerprint(a, v, s) == fp {
			return a, v, s, nil
		}
	}
	return a, model.VM{}, s, errors.New("配置已更新")
}
func (e *Engine) run(ctx context.Context, k, id, vm string, fp [32]byte) {
	delay := e.opts.RetryBase
	for ctx.Err() == nil {
		a, _, s, err := e.load(ctx, id, vm, fp)
		if err != nil {
			return
		}
		connectedAt := e.lastPoll(k)
		proxy := effective(a, s)
		err = proxy.Validate(s.VMMode)
		var c Remote
		if err == nil {
			c, err = e.opts.Factory(proxy, s.VMMode)
		}
		if err == nil {
			e.status(k, id, vm, "connecting", nil, time.Time{})
			err = e.connected(ctx, k, id, vm, fp, c)
			c.Close()
		}
		if ctx.Err() != nil {
			return
		}
		if e.lastPoll(k).After(connectedAt) {
			delay = e.opts.RetryBase
		}
		state := "backoff"
		if errors.Is(err, remote.ErrAuth) {
			state = "needs_login"
		}
		if errors.Is(err, remote.ErrLiveDisabled) {
			state = "protocol_unverified"
		}
		retry := time.Now().Add(delay)
		e.status(k, id, vm, state, err, retry)
		e.mu.Lock()
		delete(e.pending, k)
		e.mu.Unlock()
		e.audit(ctx, model.Audit{AccountID: id, VMID: vm, Action: "worker", Result: state})
		if delay == e.opts.RetryBase {
			e.notify(ctx, a, safeError(err))
		}
		jitter, _ := rand.Int(rand.Reader, big.NewInt(int64(delay/4)+1))
		d := delay
		if jitter != nil {
			d += time.Duration(jitter.Int64())
		}
		if !wait(ctx, d) {
			return
		}
		if delay < time.Minute {
			delay *= 2
		}
		if delay > time.Minute {
			delay = time.Minute
		}
	}
}
func (e *Engine) connect(ctx context.Context, id, vm string, c Remote) (remote.Connection, error) {
	unlock := e.AccountLock(id)
	defer unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	a, err := e.s.Account(ctx, id)
	if err != nil {
		return nil, err
	}
	if a.Session == "" {
		if err = e.relogin(ctx, &a, c); err != nil {
			return nil, err
		}
	}
	conn, err := c.Connect(ctx, a.Session, vm)
	if err == nil {
		if er := e.rotate(ctx, id, c); er != nil {
			conn.Close()
			return nil, er
		}
		return conn, nil
	}
	if errors.Is(err, remote.ErrAuth) {
		if er := e.relogin(ctx, &a, c); er != nil {
			return nil, er
		}
		conn, err = c.Connect(ctx, a.Session, vm)
		if err == nil {
			if er := e.rotate(ctx, id, c); er != nil {
				conn.Close()
				return nil, er
			}
		}
	}
	return conn, err
}
func (e *Engine) relogin(ctx context.Context, a *model.Account, c Remote) error {
	if !a.RememberPassword || a.Password == "" {
		return remote.ErrAuth
	}
	now := time.Now()
	if now.Before(a.LoginBlockedUntil) {
		return remote.ErrRateLimited
	}
	attempts := []time.Time{}
	for _, t := range a.LoginAttempts {
		if t.After(now.Add(-6 * time.Hour)) {
			attempts = append(attempts, t)
		}
	}
	if len(attempts) >= 2 {
		a.LoginBlockedUntil = now.Add(6 * time.Hour)
		_ = e.s.UpdateAccount(ctx, a.ID, func(v *model.Account) error { v.LoginBlockedUntil = a.LoginBlockedUntil; return nil })
		e.notify(ctx, *a, "自动登录熔断，需在面板处理")
		return remote.ErrRateLimited
	}
	attempts = append(attempts, now)
	if err := e.s.UpdateAccount(ctx, a.ID, func(v *model.Account) error { v.LoginAttempts = attempts; return nil }); err != nil {
		return err
	}
	state, err := c.StartLogin(ctx, a.Contact)
	if err == nil {
		state, err = c.ContinueLogin(ctx, state, "password", a.Password)
	}
	if err != nil {
		if errors.Is(err, remote.ErrRateLimited) {
			_ = e.s.UpdateAccount(ctx, a.ID, func(v *model.Account) error { v.LoginBlockedUntil = now.Add(6 * time.Hour); return nil })
		}
		return err
	}
	if state.Stage != "done" {
		return remote.ErrAuth
	}
	a.Session = state.Session
	a.SessionExpires = state.SessionExpires
	return e.s.UpdateAccount(ctx, a.ID, func(v *model.Account) error { v.Session = a.Session; v.SessionExpires = a.SessionExpires; return nil })
}
func (e *Engine) connected(ctx context.Context, k, id, vm string, fp [32]byte, c Remote) error {
	e.gate.RLock()
	conn, err := e.connect(ctx, id, vm, c)
	e.gate.RUnlock()
	if err != nil {
		return err
	}
	defer conn.Close()
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			conn.Close()
		case <-done:
		}
	}()
	defer close(done)
	touch := time.Now().Add(e.opts.TouchInterval)
	for ctx.Err() == nil {
		a, _, _, err := e.load(ctx, id, vm, fp)
		if err != nil {
			return err
		}
		list, err := conn.List(ctx)
		if err != nil {
			return err
		}
		items := []model.Pending{}
		for _, p := range list {
			if p.Status == "pending" {
				items = append(items, model.Pending{AccountID: id, VMID: vm, Approval: p})
			}
		}
		e.mu.Lock()
		e.pending[k] = items
		status := e.statuses[k]
		status.AccountID = id
		status.VMID = vm
		status.State = "connected"
		status.LastError = ""
		status.RetryAt = time.Time{}
		status.SelfConnectionAllowed = true
		status.Pending = len(items)
		status.LastPoll = time.Now().UTC()
		e.statuses[k] = status
		e.mu.Unlock()
		for _, item := range items {
			if err = e.auto(ctx, conn, id, vm, fp, item.Approval); err != nil {
				return err
			}
		}
		if time.Now().After(touch) {
			e.gate.RLock()
			if err := ctx.Err(); err != nil {
				e.gate.RUnlock()
				return err
			}
			unlock := e.AccountLock(id)
			latest, er := e.s.Account(ctx, id)
			if er == nil {
				_, er = c.Touch(ctx, latest.Session, vm)
			}
			if er == nil {
				er = e.rotate(ctx, id, c)
			}
			unlock()
			e.gate.RUnlock()
			if er != nil {
				return er
			}
			touch = time.Now().Add(e.opts.TouchInterval)
		}
		if !wait(ctx, time.Duration(a.Policy.PollSeconds)*time.Second) {
			return ctx.Err()
		}
	}
	return ctx.Err()
}
func (e *Engine) auto(ctx context.Context, c remote.Connection, id, vm string, fp [32]byte, a model.Approval) error {
	e.gate.RLock()
	defer e.gate.RUnlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	account, v, s, err := e.load(ctx, id, vm, fp)
	if err != nil {
		return err
	}
	if !s.GlobalAutoApprove || !account.AutoApprove || !v.AutoApprove {
		return nil
	}
	o, ok := Select(account.Policy, a)
	if !ok {
		return nil
	}
	unlockDecision := e.decisionLock(id, vm)
	defer unlockDecision()
	fresh, err := c.Get(ctx, a.ID)
	if err != nil {
		return err
	}
	o, ok = Select(account.Policy, fresh)
	if !ok {
		return nil
	}
	return e.decide(ctx, c, id, vm, fresh, o, "auto")
}
func (e *Engine) decide(ctx context.Context, c remote.Connection, id, vm string, a model.Approval, o model.Option, source string) error {
	err := c.Decide(ctx, a.ID, o)
	result := "failed"
	if err == nil {
		var reread model.Approval
		reread, err = c.Get(ctx, a.ID)
		if err == nil {
			wanted := "approved"
			if o.Decision == "deny" {
				wanted = "denied"
			}
			if reread.Status == wanted {
				result = wanted
			} else {
				result = "unconfirmed"
				err = errors.New("服务端尚未确认决策结果")
			}
		}
	}
	if auditErr := e.s.AppendAudit(ctx, model.Audit{AccountID: id, VMID: vm, ApprovalID: a.ID, Type: a.Payload.Type, Target: a.Payload.Destination, Decision: o.Decision, Scope: o.Scope, Action: source, Result: result}); auditErr != nil {
		return errors.New("写入审批审计失败，请先检查存储")
	}
	if result == "approved" {
		e.mu.Lock()
		k := id + "/" + vm
		s := e.statuses[k]
		s.LastApproved = time.Now().UTC()
		e.statuses[k] = s
		e.mu.Unlock()
	}
	if result == "approved" || result == "denied" {
		e.mu.Lock()
		k := id + "/" + vm
		items := e.pending[k]
		out := []model.Pending{}
		for _, p := range items {
			if p.Approval.ID != a.ID {
				out = append(out, p)
			}
		}
		e.pending[k] = out
		status := e.statuses[k]
		status.Pending = len(out)
		e.statuses[k] = status
		e.mu.Unlock()
	}
	return err
}
func (e *Engine) Manual(ctx context.Context, id, vm, approval, decision, optionID string) error {
	e.gate.RLock()
	defer e.gate.RUnlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	a, err := e.s.Account(ctx, id)
	if err != nil {
		return err
	}
	found := false
	for _, v := range a.VMs {
		if v.ID == vm {
			found = true
		}
	}
	if !found {
		return errors.New("VM 不属于该账号")
	}
	s, err := e.s.Settings(ctx)
	if err != nil {
		return err
	}
	c, err := e.opts.Factory(effective(a, s), s.VMMode)
	if err != nil {
		return err
	}
	defer c.Close()
	conn, err := e.connect(ctx, id, vm, c)
	if err != nil {
		return err
	}
	defer conn.Close()
	unlockDecision := e.decisionLock(id, vm)
	defer unlockDecision()
	fresh, err := conn.Get(ctx, approval)
	if err != nil {
		return err
	}
	o, ok := ManualOption(fresh, decision, optionID)
	if !ok {
		return errors.New("此操作不在服务端提供的选项中")
	}
	return e.decide(ctx, conn, id, vm, fresh, o, "manual")
}

// Invalidate closes connections after credential/proxy changes or migration.
// Reconciliation joins each old worker before starting its replacement.
func (e *Engine) Invalidate(accountID string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for k, r := range e.workers {
		if accountID == "" || e.statuses[k].AccountID == accountID || strings.HasPrefix(k, accountID+"/") {
			r.fingerprint = [32]byte{}
			r.cancel()
			delete(e.pending, k)
		}
	}
}

func (e *Engine) lastPoll(k string) time.Time {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.statuses[k].LastPoll
}
