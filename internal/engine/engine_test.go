package engine

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"muse-helper/internal/model"
	"muse-helper/internal/remote"
	"muse-helper/internal/store"
)

func openTestStore(t *testing.T) *store.Store {
	t.Helper()
	root := os.Getenv("TMPDIR")
	dir, err := os.MkdirTemp(root, "engine-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	s, err := store.Open(filepath.Join(dir, "state"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}
func account(id string) model.Account {
	p := model.DefaultPolicy()
	p.Mode = "network"
	p.PollSeconds = 1
	return model.Account{ID: id, Alias: "fixture", Enabled: true, AutoApprove: true, Proxy: model.Proxy{Mode: "direct"}, Policy: p, VMs: []model.VM{{ID: "vm", Enabled: true, AutoApprove: true}}, Session: "fixture-session"}
}
func approval() model.Approval {
	return model.Approval{ID: "approval", Status: "pending", Payload: model.Payload{Type: "network", Destination: "api.example.com", Port: 443}, Options: []model.Option{{ID: "once", Decision: "allow_once", Scope: json.RawMessage(`{"kind":"domain","value":"api.example.com"}`)}, {ID: "deny", Decision: "deny", Scope: json.RawMessage(`{"kind":"request"}`)}}}
}

type fakeConn struct {
	mu          sync.Mutex
	item        model.Approval
	decisions   int
	unconfirmed bool
	failList    bool
}

func (f *fakeConn) List(context.Context) ([]model.Approval, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failList {
		return nil, remote.ErrNetwork
	}
	return []model.Approval{f.item}, nil
}
func (f *fakeConn) Get(context.Context, string) (model.Approval, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.item, nil
}
func (f *fakeConn) Decide(_ context.Context, _ string, o model.Option) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.decisions++
	if !f.unconfirmed {
		f.item.Status = "approved"
		if o.Decision == "deny" {
			f.item.Status = "denied"
		}
	}
	return nil
}
func (f *fakeConn) Close() error { return nil }

type fakeRemote struct {
	conn     *fakeConn
	starts   atomic.Int64
	touches  atomic.Int64
	loginErr error
	rotation string
}

func (f *fakeRemote) StartLogin(context.Context, string) (remote.LoginState, error) {
	f.starts.Add(1)
	return remote.LoginState{Stage: "otp"}, f.loginErr
}
func (f *fakeRemote) ContinueLogin(context.Context, remote.LoginState, string, string) (remote.LoginState, error) {
	return remote.LoginState{Stage: "done", Session: "fixture-relogin"}, nil
}
func (f *fakeRemote) Connect(context.Context, string, string) (remote.Connection, error) {
	return f.conn, nil
}
func (f *fakeRemote) Touch(context.Context, string, string) (remote.Token, error) {
	f.touches.Add(1)
	return remote.Token{}, nil
}
func (f *fakeRemote) SessionRotation() (string, time.Time) {
	return f.rotation, time.Now().Add(time.Hour)
}
func (f *fakeRemote) Close() {}
func save(t *testing.T, s *store.Store, a model.Account) {
	t.Helper()
	if err := s.SaveAccount(context.Background(), a); err != nil {
		t.Fatal(err)
	}
}
func TestPolicyOnlyOfferedNetworkOption(t *testing.T) {
	p := model.DefaultPolicy()
	p.Mode = "whitelist"
	p.AllowDomains = []string{"*.example.com"}
	item := approval()
	option, ok := Select(p, item)
	if !ok || string(option.Scope) != string(item.Options[0].Scope) {
		t.Fatal("scope not preserved")
	}
	cases := []struct {
		name string
		edit func(*model.Policy, *model.Approval)
	}{
		{"observe", func(p *model.Policy, _ *model.Approval) { p.Mode = "observe" }},
		{"privileged", func(_ *model.Policy, a *model.Approval) { a.Payload.Type = "privileged" }},
		{"unknown", func(_ *model.Policy, a *model.Approval) { a.Payload.Type = "new_type" }},
		{"host suffix", func(_ *model.Policy, a *model.Approval) { a.Payload.Destination = "api.example.com.attacker.invalid" }},
		{"wildcard root", func(_ *model.Policy, a *model.Approval) { a.Payload.Destination = "example.com" }},
		{"blacklist", func(p *model.Policy, _ *model.Approval) { p.DenyDomains = []string{"api.example.com"} }},
		{"missing offered option", func(p *model.Policy, _ *model.Approval) { p.Decision = "allow_always" }},
		{"null scope", func(_ *model.Policy, a *model.Approval) {
			a.Options = []model.Option{{Decision: "allow_once", Scope: json.RawMessage(`null`)}}
		}},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			p2 := p
			item2 := item
			tt.edit(&p2, &item2)
			if _, ok := Select(p2, item2); ok {
				t.Fatal("unsafe selection")
			}
		})
	}
	if _, ok := ManualOption(item, "allow_always", ""); ok {
		t.Fatal("manual always accepted")
	}
}
func TestThreeSwitchesPauseAndReadback(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	a := account("a")
	save(t, s, a)
	e := New(s, Options{})
	conn := &fakeConn{item: approval()}
	settings, _ := s.Settings(ctx)
	fp := fingerprint(a, a.VMs[0], settings)
	if err := e.auto(ctx, conn, a.ID, "vm", fp, approval()); err != nil {
		t.Fatal(err)
	}
	if conn.decisions != 0 {
		t.Fatal("global default enabled")
	}
	settings.GlobalAutoApprove = true
	if err := s.SaveSettings(ctx, settings); err != nil {
		t.Fatal(err)
	}
	for _, level := range []string{"account", "vm"} {
		off := a
		if level == "account" {
			off.AutoApprove = false
		} else {
			off.VMs = append([]model.VM(nil), a.VMs...)
			off.VMs[0].AutoApprove = false
		}
		save(t, s, off)
		if err := e.auto(ctx, conn, a.ID, "vm", fingerprint(off, off.VMs[0], settings), approval()); err != nil {
			t.Fatal(err)
		}
	}
	if conn.decisions != 0 {
		t.Fatal("disabled switch approved")
	}
	save(t, s, a)
	fp = fingerprint(a, a.VMs[0], settings)
	conn.unconfirmed = true
	if err := e.auto(ctx, conn, a.ID, "vm", fp, approval()); err == nil {
		t.Fatal("missing readback accepted")
	}
	audit, err := s.Audits(ctx, "a", 10)
	if err != nil || len(audit) != 1 || audit[0].Result != "unconfirmed" {
		t.Fatal("unconfirmed audit missing", err)
	}
	conn.unconfirmed = false
	if err = e.auto(ctx, conn, a.ID, "vm", fp, approval()); err != nil {
		t.Fatal(err)
	}
	audit, _ = s.Audits(ctx, "a", 10)
	if audit[0].Result != "approved" {
		t.Fatal("approval not confirmed")
	}
	if err = e.Edit(func() error { settings.GlobalAutoApprove = false; return s.SaveSettings(ctx, settings) }); err != nil {
		t.Fatal(err)
	}
	conn.item = approval()
	before := conn.decisions
	_ = e.auto(ctx, conn, a.ID, "vm", fp, approval())
	if conn.decisions != before {
		t.Fatal("paused engine sent decision")
	}
}
func TestConcurrentAutoAndManualDoNotDuplicate(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	a := account("a")
	save(t, s, a)
	settings, _ := s.Settings(ctx)
	settings.GlobalAutoApprove = true
	s.SaveSettings(ctx, settings)
	conn := &fakeConn{item: approval()}
	e := New(s, Options{Factory: func(model.Proxy, bool) (Remote, error) { return &fakeRemote{conn: conn}, nil }})
	fp := fingerprint(a, a.VMs[0], settings)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if i%2 == 0 {
				_ = e.auto(ctx, conn, a.ID, "vm", fp, approval())
			} else {
				_ = e.Manual(ctx, a.ID, "vm", "approval", "allow_once", "once")
			}
		}(i)
	}
	wg.Wait()
	if conn.decisions != 1 {
		t.Fatalf("got %d decisions", conn.decisions)
	}
}
func TestLoginCircuitIsPerAccountAndRotationPreservesConfig(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	a := account("a")
	a.RememberPassword = true
	a.Password = "fixture-only"
	a.Session = ""
	save(t, s, a)
	b := a
	b.ID = "b"
	save(t, s, b)
	e := New(s, Options{})
	r := &fakeRemote{loginErr: remote.ErrNetwork, rotation: "fixture-rotated"}
	for i := 0; i < 3; i++ {
		latest, _ := s.Account(ctx, "a")
		_ = e.relogin(ctx, &latest, r)
	}
	if r.starts.Load() != 2 {
		t.Fatal("login fuse did not stop")
	}
	latest, _ := s.Account(ctx, "b")
	r.loginErr = nil
	if err := e.relogin(ctx, &latest, r); err != nil {
		t.Fatal("other account blocked", err)
	}
	if err := e.rotate(ctx, "b", r); err != nil {
		t.Fatal(err)
	}
	got, _ := s.Account(ctx, "b")
	if got.Session != "fixture-rotated" || got.Policy.Mode != "network" || !got.AutoApprove {
		t.Fatal("rotation lost configuration")
	}
}
func TestWorkersTouchReconnectAndRecoverFromPersistence(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := openTestStore(t)
	a := account("a")
	a.AutoApprove = false
	save(t, s, a)
	var created atomic.Int64
	remoteOne := &fakeRemote{conn: &fakeConn{item: approval()}, rotation: "fixture-rotated"}
	e := New(s, Options{TouchInterval: 5 * time.Millisecond, RetryBase: time.Millisecond, Factory: func(model.Proxy, bool) (Remote, error) { created.Add(1); return remoteOne, nil }})
	e.Start(ctx)
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if remoteOne.touches.Load() > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if remoteOne.touches.Load() == 0 {
		e.Close()
		t.Fatal("worker did not touch")
	}
	if len(e.Pending("a")) != 1 {
		e.Close()
		t.Fatal("worker did not poll")
	}
	e.Invalidate("a")
	deadline = time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) && created.Load() < 2 {
		time.Sleep(10 * time.Millisecond)
	}
	e.Close()
	if created.Load() < 2 {
		t.Fatal("worker did not reconnect")
	}
	restored := New(s, Options{Factory: func(model.Proxy, bool) (Remote, error) { return nil, remote.ErrNetwork }, RetryBase: time.Millisecond})
	restored.Start(ctx)
	defer restored.Close()
	deadline = time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		statuses := restored.Statuses("a")
		if len(statuses) == 1 && statuses[0].State == "backoff" {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("persistent worker not restored")
}
func TestUnknownRemoteErrorsAreRedacted(t *testing.T) {
	if safeError(errors.New("fixture-secret https://token.invalid")) == "fixture-secret https://token.invalid" {
		t.Fatal("raw error escaped")
	}
}
