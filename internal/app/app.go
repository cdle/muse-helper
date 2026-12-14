// Package app connects the management interface to encrypted storage and workers.
package app

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"muse-helper/internal/bundle"
	"muse-helper/internal/engine"
	"muse-helper/internal/gadget"
	"muse-helper/internal/model"
	"muse-helper/internal/panel"
	"muse-helper/internal/remote"
	"muse-helper/internal/store"
)

type Options struct {
	Remote    remote.Config
	PublicURL string
	Gadget    gadget.Options
}
type login struct {
	client     *remote.Client
	state      remote.LoginState
	expires    time.Time
	remembered string
}
type App struct {
	Store   *store.Store
	Engine  *engine.Engine
	Gadgets *gadget.Manager
	opts    Options
	mu      sync.Mutex
	sshMu   sync.Mutex
	logins  map[string]*login
}

func New(s *store.Store, opts Options) *App {
	if opts.PublicURL == "" {
		opts.PublicURL = "http://127.0.0.1:8787"
	}
	a := &App{Store: s, opts: opts, logins: map[string]*login{}}
	a.Engine = engine.New(s, engine.Options{Factory: func(p model.Proxy, vm bool) (engine.Remote, error) { return a.client(p, vm) }, Notify: a.notify})
	opts.Gadget.Mock, opts.Gadget.EnableLive = opts.Remote.Mock, opts.Remote.EnableLive
	a.Gadgets = gadget.New(s, opts.Gadget)
	return a
}
func (a *App) Start(ctx context.Context) { a.Engine.Start(ctx); a.Gadgets.Boot(ctx) }
func (a *App) Close()                    { a.Gadgets.Stop(""); a.Engine.Close(); a.clearLogins() }
func (a *App) clearLogins() {
	a.mu.Lock()
	defer a.mu.Unlock()
	for id, l := range a.logins {
		l.client.Close()
		delete(a.logins, id)
	}
}
func (a *App) client(p model.Proxy, vm bool) (*remote.Client, error) {
	cfg := a.opts.Remote
	cfg.VMMode = vm
	return remote.New(cfg, p)
}
func (a *App) HasAdmin(ctx context.Context) (bool, error)        { return a.Store.HasAdmin(ctx) }
func (a *App) SetupAdmin(ctx context.Context, pass string) error { return a.Store.SetAdmin(ctx, pass) }
func (a *App) CheckAdmin(ctx context.Context, pass string) bool  { return a.Store.CheckAdmin(ctx, pass) }
func randomText() (string, error) {
	b := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
func tokenHash(s string) string { d := sha256.Sum256([]byte(s)); return hex.EncodeToString(d[:]) }
func (a *App) credential(ctx context.Context, kind, account string, ttl time.Duration) (string, error) {
	if account != "" {
		if _, err := a.Store.Account(ctx, account); err != nil {
			return "", err
		}
	}
	value, err := randomText()
	if err != nil {
		return "", err
	}
	h := tokenHash(value)
	err = a.Store.PutCredential(ctx, h, model.Credential{Kind: kind, AccountID: account, Hash: h, Expires: time.Now().Add(ttl)})
	return value, err
}
func (a *App) CreateToken(ctx context.Context, account string) (string, error) {
	return a.credential(ctx, "mcp", account, 365*24*time.Hour)
}
func (a *App) RevokeToken(ctx context.Context, token string) error {
	return a.Store.DeleteCredential(ctx, tokenHash(token))
}
func (a *App) Authenticate(ctx context.Context, token string) (panel.Principal, error) {
	if len(token) < 32 || len(token) > 512 {
		return panel.Principal{}, errors.New("无效令牌")
	}
	h := tokenHash(token)
	c, err := a.Store.Credential(ctx, h)
	if err != nil || c.Kind != "mcp" || time.Now().After(c.Expires) || subtle.ConstantTimeCompare([]byte(c.Hash), []byte(h)) != 1 {
		return panel.Principal{}, errors.New("无效令牌")
	}
	if c.AccountID != "" {
		if _, err = a.Store.Account(ctx, c.AccountID); err != nil {
			return panel.Principal{}, errors.New("账号已删除")
		}
	}
	return panel.Principal{Admin: c.AccountID == "", AccountID: c.AccountID}, nil
}
func (a *App) ConsumeLoginLink(ctx context.Context, token string) (string, error) {
	h := tokenHash(token)
	c, err := a.Store.ConsumeCredentialIf(ctx, h, func(c model.Credential) error {
		if c.Kind != "login" || c.AccountID == "" || time.Now().After(c.Expires) || subtle.ConstantTimeCompare([]byte(c.Hash), []byte(h)) != 1 {
			return errors.New("链接失效")
		}
		return nil
	})
	if err != nil || c.Kind != "login" || c.AccountID == "" || time.Now().After(c.Expires) || subtle.ConstantTimeCompare([]byte(c.Hash), []byte(h)) != 1 {
		return "", errors.New("链接失效")
	}
	if _, err = a.Store.Account(ctx, c.AccountID); err != nil {
		return "", err
	}
	return c.AccountID, nil
}

const LoginLinkTTL = 10 * time.Minute

func (a *App) LoginURL(ctx context.Context, id string) (string, error) {
	if id == "" {
		return "", errors.New("需指定账号")
	}
	v, err := a.credential(ctx, "login", id, LoginLinkTTL)
	if err != nil {
		return "", err
	}
	return strings.TrimSuffix(a.opts.PublicURL, "/") + "/#login=" + url.PathEscape(v), nil
}
func (a *App) loginLink(ctx context.Context, id string) (any, error) {
	link, err := a.LoginURL(ctx, id)
	if err != nil {
		return nil, err
	}
	return map[string]any{"url": link, "expires_in": int(LoginLinkTTL / time.Second)}, nil
}
func decode(raw json.RawMessage, v any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(v) != nil || d.Decode(new(any)) != io.EOF {
		return panel.NewError("input", "请求字段无效")
	}
	return nil
}
func allowed(p panel.Principal, id string) error {
	if !p.Admin && (id == "" || id != p.AccountID) {
		return panel.NewError("scope", "此令牌仅可操作指定账号")
	}
	return nil
}
func requireAdmin(p panel.Principal) error {
	if !p.Admin {
		return panel.NewError("scope", "此操作需要管理员权限")
	}
	return nil
}
func safe(err error) error {
	if err == nil {
		return nil
	}
	for _, v := range []error{remote.ErrAuth, remote.ErrRateLimited, remote.ErrNetwork, remote.ErrProtocol, remote.ErrLiveDisabled} {
		if errors.Is(err, v) {
			return panel.NewError("upstream", v.Error())
		}
	}
	return err
}
func publicSettings(s model.Settings) model.Settings {
	s.DefaultProxy.Password = ""
	s.BarkURL = ""
	return s
}
func (a *App) record(ctx context.Context, id, action, result string) {
	_ = a.Store.AppendAudit(ctx, model.Audit{AccountID: id, Action: action, Result: result})
}
func proxyFor(account model.Account, s model.Settings) model.Proxy {
	if account.UseDefaultProxy {
		return s.DefaultProxy
	}
	return account.Proxy
}

// connectionStatus keeps the requested mode, local checks and scoped worker
// observations separate. There is no independent protocol attestation here.
func (a *App) connectionStatus(accountID string) map[string]any {
	cfg := a.opts.Remote
	return map[string]any{
		"workers":           a.Engine.Statuses(accountID),
		"mock":              cfg.Mock,
		"live_enabled":      cfg.EnableLive,
		"protocol_status":   cfg.ProtocolStatus(),
		"protocol_verified": false, // Legacy field. A local check cannot verify the remote protocol.
	}
}

func (a *App) Handle(ctx context.Context, p panel.Principal, op string, raw json.RawMessage) (any, error) {
	if !p.Admin && p.AccountID == "" {
		return nil, panel.NewError("scope", "请先登录")
	}
	if strings.HasPrefix(op, "gadget_") {
		return a.gadgetOperation(ctx, p, op, raw)
	}
	if strings.HasPrefix(op, "ssh_") {
		return a.sshOperation(ctx, p, op, raw)
	}
	switch op {
	case "overview":
		if err := requireAdmin(p); err != nil {
			return nil, err
		}
		accounts, err := a.Store.Accounts(ctx)
		if err != nil {
			return nil, err
		}
		for i := range accounts {
			accounts[i] = accounts[i].Public()
		}
		s, err := a.Store.Settings(ctx)
		if err != nil {
			return nil, err
		}
		out := a.connectionStatus("")
		out["accounts"] = accounts
		out["settings"] = publicSettings(s)
		out["pending"] = a.Engine.Pending("")
		return out, nil
	case "account_get":
		var in struct {
			AccountID string `json:"account_id"`
		}
		if err := decode(raw, &in); err != nil {
			return nil, err
		}
		if err := allowed(p, in.AccountID); err != nil {
			return nil, err
		}
		v, err := a.Store.Account(ctx, in.AccountID)
		return v.Public(), err
	case "account_save":
		if err := requireAdmin(p); err != nil {
			return nil, err
		}
		var in struct {
			Account model.Account `json:"account"`
		}
		if err := decode(raw, &in); err != nil {
			return nil, err
		}
		v := in.Account
		// Extension credentials and policies are changed only by dedicated APIs.
		v.Gadget, v.SSHHosts = model.GadgetConfig{}, nil
		if v.ID == "" {
			id, err := randomText()
			if err != nil {
				return nil, err
			}
			v.ID = id[:22]
			v.AutoApprove = false
			v.Policy = model.DefaultPolicy()
			v.VMs = []model.VM{}
			v.Session = ""
			v.Password = ""
			v.RememberPassword = false
			v.Contact = strings.TrimSpace(in.Account.Contact)
		}
		err := a.Gadgets.Edit(ctx, v.ID, func() error {
			return a.Engine.Edit(func() error {
				old, err := a.Store.Account(ctx, v.ID)
				if errors.Is(err, store.ErrNotFound) {
					v.Session = ""
					v.Password = ""
					v.RememberPassword = false
					v.LoginAttempts = nil
					v.LoginBlockedUntil = time.Time{}
					return a.Store.SaveAccount(ctx, v)
				}
				if err != nil {
					return err
				}
				return a.Store.UpdateAccount(ctx, v.ID, func(dst *model.Account) error {
					dst.Alias = v.Alias
					dst.Enabled = v.Enabled
					dst.AutoApprove = v.AutoApprove
					dst.UseDefaultProxy = v.UseDefaultProxy
					dst.Policy = v.Policy
					proxy := v.Proxy
					if proxy.Password == "" {
						proxy.Password = old.Proxy.Password
					}
					dst.Proxy = proxy
					if v.Contact != "" && !strings.Contains(v.Contact, "*") {
						dst.Contact = v.Contact
					}
					supplied := map[string]model.VM{}
					for _, vm := range v.VMs {
						supplied[vm.ID] = vm
					}
					for i := range dst.VMs {
						if vm, ok := supplied[dst.VMs[i].ID]; ok {
							dst.VMs[i].Enabled = vm.Enabled
							dst.VMs[i].AutoApprove = vm.AutoApprove
						}
					}
					return nil
				})
			})
		})
		if err == nil {
			a.Engine.Invalidate(v.ID)
			a.record(ctx, v.ID, "account_save", "saved")
		}
		return map[string]any{"id": v.ID}, err
	case "account_delete":
		if err := requireAdmin(p); err != nil {
			return nil, err
		}
		var in struct {
			AccountID string `json:"account_id"`
		}
		if err := decode(raw, &in); err != nil {
			return nil, err
		}
		a.sshMu.Lock()
		err := a.Gadgets.Edit(ctx, in.AccountID, func() error {
			return a.Engine.Edit(func() error { a.Engine.Invalidate(in.AccountID); return a.Store.DeleteAccount(ctx, in.AccountID) })
		})
		a.sshMu.Unlock()
		a.mu.Lock()
		if l := a.logins[in.AccountID]; l != nil {
			l.client.Close()
			delete(a.logins, in.AccountID)
		}
		a.mu.Unlock()
		a.record(ctx, in.AccountID, "account_delete", "deleted")
		return map[string]bool{"deleted": err == nil}, err
	case "settings_save":
		if err := requireAdmin(p); err != nil {
			return nil, err
		}
		var in struct {
			Settings model.Settings `json:"settings"`
		}
		if err := decode(raw, &in); err != nil {
			return nil, err
		}
		err := a.Gadgets.Edit(ctx, "", func() error {
			return a.Engine.Edit(func() error {
				old, err := a.Store.Settings(ctx)
				if err != nil {
					return err
				}
				if in.Settings.DefaultProxy.Password == "" {
					in.Settings.DefaultProxy.Password = old.DefaultProxy.Password
				}
				if in.Settings.BarkURL == "" {
					in.Settings.BarkURL = old.BarkURL
				}
				return a.Store.SaveSettings(ctx, in.Settings)
			})
		})
		if err == nil {
			a.Engine.Invalidate("")
			a.record(ctx, "", "settings_save", "saved")
		}
		return publicSettings(in.Settings), err
	case "pause_all":
		if err := requireAdmin(p); err != nil {
			return nil, err
		}
		err := a.Engine.Edit(func() error {
			s, err := a.Store.Settings(ctx)
			if err != nil {
				return err
			}
			s.GlobalAutoApprove = false
			return a.Store.SaveSettings(ctx, s)
		})
		a.record(ctx, "", "pause_all", "paused")
		return map[string]bool{"paused": err == nil}, err
	case "proxy_set":
		var in struct {
			AccountID       string      `json:"account_id"`
			Proxy           model.Proxy `json:"proxy"`
			UseDefaultProxy bool        `json:"use_default_proxy"`
		}
		if err := decode(raw, &in); err != nil {
			return nil, err
		}
		if err := allowed(p, in.AccountID); err != nil {
			return nil, err
		}
		err := a.Gadgets.Edit(ctx, in.AccountID, func() error {
			return a.Engine.Edit(func() error {
				return a.Store.UpdateAccount(ctx, in.AccountID, func(v *model.Account) error {
					if in.Proxy.Password == "" {
						in.Proxy.Password = v.Proxy.Password
					}
					v.Proxy = in.Proxy
					v.UseDefaultProxy = in.UseDefaultProxy
					return nil
				})
			})
		})
		if err == nil {
			a.Engine.Invalidate(in.AccountID)
			a.record(ctx, in.AccountID, "proxy_set", "saved")
		}
		return map[string]bool{"saved": err == nil}, err
	case "proxy_test":
		var in struct {
			AccountID string `json:"account_id"`
		}
		if err := decode(raw, &in); err != nil {
			return nil, err
		}
		if err := allowed(p, in.AccountID); err != nil {
			return nil, err
		}
		account, err := a.Store.Account(ctx, in.AccountID)
		if err != nil {
			return nil, err
		}
		s, err := a.Store.Settings(ctx)
		if err != nil {
			return nil, err
		}
		c, err := a.client(proxyFor(account, s), s.VMMode)
		if err != nil {
			return nil, safe(err)
		}
		defer c.Close()
		out, err := c.TestProxy(ctx)
		return out, safe(err)
	case "login_start", "login_continue", "login_status":
		return a.loginOperation(ctx, p, op, raw)
	case "decide":
		if err := requireAdmin(p); err != nil {
			return nil, err
		}
		var in struct {
			AccountID  string       `json:"account_id"`
			VMID       string       `json:"vm_id"`
			ApprovalID string       `json:"approval_id"`
			Option     model.Option `json:"option"`
		}
		if err := decode(raw, &in); err != nil {
			return nil, err
		}
		if in.Option.Decision != "allow_once" && in.Option.Decision != "deny" {
			return nil, panel.NewError("decision", "手动操作仅支持 allow_once 或 deny")
		}
		err := a.Engine.Manual(ctx, in.AccountID, in.VMID, in.ApprovalID, in.Option.Decision, in.Option.ID)
		return map[string]bool{"confirmed": err == nil}, safe(err)
	case "audit":
		if err := requireAdmin(p); err != nil {
			return nil, err
		}
		var in struct {
			Limit int `json:"limit"`
		}
		if err := decode(raw, &in); err != nil {
			return nil, err
		}
		return a.Store.Audits(ctx, "", in.Limit)
	case "token_create":
		if err := requireAdmin(p); err != nil {
			return nil, err
		}
		var in struct {
			AccountID string `json:"account_id"`
		}
		if err := decode(raw, &in); err != nil {
			return nil, err
		}
		v, err := a.CreateToken(ctx, in.AccountID)
		return map[string]string{"token": v}, err
	case "bundle_export":
		if err := requireAdmin(p); err != nil {
			return nil, err
		}
		var in struct {
			Mode string `json:"mode"`
		}
		if err := decode(raw, &in); err != nil {
			return nil, err
		}
		if in.Mode == "" {
			in.Mode = "full"
		}
		pass, err := randomText()
		if err != nil {
			return nil, err
		}
		data, err := bundle.Export(ctx, a.Store, in.Mode, pass)
		if err != nil {
			return nil, err
		}
		filename := "muse-helper-" + time.Now().UTC().Format("20060102T150405") + ".bundle"
		return map[string]any{"filename": filename, "data": base64.StdEncoding.EncodeToString(data), "passphrase": pass, "instructions": DeploymentInstructions(filename)}, nil
	case "bundle_import":
		if err := requireAdmin(p); err != nil {
			return nil, err
		}
		var in struct {
			Data       []byte `json:"data"`
			Passphrase string `json:"passphrase"`
			VMMode     bool   `json:"vm_mode"`
		}
		if err := decode(raw, &in); err != nil {
			return nil, err
		}
		var out bundle.ImportResult
		a.sshMu.Lock()
		err := a.Gadgets.Replace(func() error {
			return a.Engine.Edit(func() error {
				a.clearLogins()
				var err error
				out, err = bundle.Import(ctx, a.Store, in.Data, in.Passphrase, in.VMMode)
				if err == nil {
					a.Engine.Invalidate("")
				}
				return err
			})
		})
		a.sshMu.Unlock()
		return out, err
	default:
		return nil, panel.NewError("operation", "不支持此操作")
	}
}
func (a *App) loginOperation(ctx context.Context, p panel.Principal, op string, raw json.RawMessage) (any, error) {
	var in struct {
		AccountID string `json:"account_id"`
		Contact   string `json:"contact"`
		Remember  bool   `json:"remember_password"`
		Kind      string `json:"kind"`
		Value     string `json:"value"`
	}
	if err := decode(raw, &in); err != nil {
		return nil, err
	}
	if err := allowed(p, in.AccountID); err != nil {
		return nil, err
	}
	var out remote.LoginState
	err := a.Engine.Edit(func() error {
		unlock := a.Engine.AccountLock(in.AccountID)
		defer unlock()
		a.mu.Lock()
		defer a.mu.Unlock()
		now := time.Now()
		for id, l := range a.logins {
			if now.After(l.expires) {
				l.client.Close()
				delete(a.logins, id)
			}
		}
		v, err := a.Store.Account(ctx, in.AccountID)
		if err != nil {
			return err
		}
		l := a.logins[v.ID]
		if op == "login_status" {
			if l == nil {
				out.Stage = "idle"
			} else {
				out = l.state
			}
			return nil
		}
		if op == "login_start" {
			if now.Before(v.LoginBlockedUntil) {
				return remote.ErrRateLimited
			}
			s, err := a.Store.Settings(ctx)
			if err != nil {
				return err
			}
			c, err := a.client(proxyFor(v, s), s.VMMode)
			if err != nil {
				return err
			}
			if l != nil {
				l.client.Close()
				delete(a.logins, v.ID)
			}
			state, err := c.StartLogin(ctx, in.Contact)
			if err != nil {
				c.Close()
				if errors.Is(err, remote.ErrRateLimited) {
					_ = a.Store.UpdateAccount(ctx, v.ID, func(v *model.Account) error { v.LoginBlockedUntil = now.Add(6 * time.Hour); return nil })
				}
				return err
			}
			if err = a.Store.UpdateAccount(ctx, v.ID, func(v *model.Account) error {
				v.Contact = in.Contact
				v.RememberPassword = in.Remember
				v.Password = ""
				return nil
			}); err != nil {
				c.Close()
				return err
			}
			l = &login{client: c, state: state, expires: now.Add(15 * time.Minute)}
			a.logins[v.ID] = l
		} else {
			if l == nil {
				return panel.NewError("login", "登录步骤已过期，请重新开始")
			}
			state, err := l.client.ContinueLogin(ctx, l.state, in.Kind, in.Value)
			if err != nil {
				return err
			}
			l.state = state
			if in.Kind == "password" && v.RememberPassword {
				l.remembered = in.Value
			}
		}
		out = l.state
		if l.state.Stage == "done" {
			err = a.Store.UpdateAccount(ctx, v.ID, func(v *model.Account) error {
				v.Session = l.state.Session
				v.SessionExpires = l.state.SessionExpires
				v.Password = l.remembered
				v.LoginAttempts = nil
				v.LoginBlockedUntil = time.Time{}
				existing := map[string]model.VM{}
				for _, vm := range v.VMs {
					existing[vm.ID] = vm
				}
				v.VMs = l.state.VMs
				for i := range v.VMs {
					if old, ok := existing[v.VMs[i].ID]; ok {
						v.VMs[i].Enabled = old.Enabled
						v.VMs[i].AutoApprove = old.AutoApprove
					} else {
						v.VMs[i].Enabled = true
						v.VMs[i].AutoApprove = false
					}
				}
				return nil
			})
			l.client.Close()
			delete(a.logins, v.ID)
			if err == nil {
				a.Engine.Invalidate(v.ID)
				a.record(ctx, v.ID, "login", "complete")
			}
			return err
		}
		return nil
	})
	return out, safe(err)
}
func (a *App) notify(ctx context.Context, account model.Account, message string) {
	settings, err := a.Store.Settings(ctx)
	if err != nil || settings.BarkURL == "" {
		return
	}
	c, err := remote.NotificationClient(proxyFor(account, settings), settings.VMMode, a.opts.Remote.ParentProxy)
	if err != nil {
		return
	}
	defer c.CloseIdleConnections()
	data, _ := json.Marshal(map[string]string{"title": "muse-helper", "body": account.Alias + "：" + message})
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "POST", settings.BarkURL, bytes.NewReader(data))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Do(req)
	if err == nil {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
	}
}
func DeploymentInstructions(filename string) string {
	return fmt.Sprintf(`请在持久目录部署 muse-helper。配置包：%s；口令另行提供，勿放进聊天记录或命令参数。
1. 从 https://github.com/cdle/muse-helper/releases/latest 选择目标平台包，并使用同版本 SHA256SUMS 验证 SHA256；解压。
2. Muse VM 需使用外部可达 http/https/socks5 代理。先手动放行代理服务器；回环代理导入后会暂停。
3. 将口令写入权限 0600 的临时文件，再执行：./muse-helper import --data-dir ./state --in %s --passphrase-file ./import-passphrase --vm-mode
4. 执行 ./muse-helper doctor --data-dir ./state；在面板检查代理。真实协议需经 Muse 验收的 profile.json，启动参数：serve --data-dir ./state --listen 127.0.0.1:8787 --no-open --enable-live --profile ./profile.json 。Muse VM 加 --vm-mode；通过 SSH 转发或 mesh 访问面板。
5. 面板生成新的 MCP 令牌，放目标机权限 0600 的文件，再用 mcp-stdio --url http://127.0.0.1:8787/mcp --token-file ./mcp-token 接入；或使用同端口 /mcp Bearer 认证。
6. doctor 只检查本地数据。在管理员面板或 MCP get_status 中查看协议配置检查结果和各台 VM 的连接状态。先只观察，核对待批类型和服务端选项，再明确开启全局/账号/VM 自动审批。
7. 导入成功并确认备份后删除 bundle 和口令文件；按 docs/DEPLOYMENT.md 安装持久服务，重启后验证账号与策略恢复。`, filename, filename)
}
