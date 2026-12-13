// Package panel serves the embedded management interface. Session cookies are
// intentionally memory-only: restarting the service invalidates panel sessions.
package panel

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"muse-helper/internal/model"
)

//go:embed web/*
var assets embed.FS

type Principal struct {
	Admin     bool   `json:"admin"`
	AccountID string `json:"account_id,omitempty"`
}

type Backend interface {
	HasAdmin(context.Context) (bool, error)
	SetupAdmin(context.Context, string) error
	CheckAdmin(context.Context, string) bool
	ConsumeLoginLink(context.Context, string) (string, error)
	Handle(context.Context, Principal, string, json.RawMessage) (any, error)
}

// ClientError deliberately separates messages safe for the panel from internal
// errors, which may contain upstream URLs or secret input.
type ClientError struct {
	Code    string
	Message string
}

func (e *ClientError) Error() string      { return e.Message }
func NewError(code, message string) error { return &ClientError{Code: code, Message: message} }

type Options struct {
	AllowedHosts []string
	SecureCookie bool
	SessionTTL   time.Duration
}
type session struct {
	Principal Principal
	CSRF      string
	Expires   time.Time
}
type attempts struct {
	Count int
	Until time.Time
}
type Server struct {
	backend  Backend
	opts     Options
	mu       sync.Mutex
	sessions map[string]session
	attempts map[string]attempts
	hosts    map[string]bool
}

func New(backend Backend, opts Options) (*Server, error) {
	if backend == nil {
		return nil, errors.New("面板缺少后端")
	}
	if opts.SessionTTL == 0 {
		opts.SessionTTL = 8 * time.Hour
	}
	if opts.SessionTTL < time.Minute || opts.SessionTTL > 24*time.Hour {
		return nil, errors.New("面板会话期限无效")
	}
	if len(opts.AllowedHosts) == 0 {
		opts.AllowedHosts = []string{"127.0.0.1", "localhost", "::1"}
	}
	s := &Server{backend: backend, opts: opts, sessions: map[string]session{}, attempts: map[string]attempts{}, hosts: map[string]bool{}}
	for _, h := range opts.AllowedHosts {
		h = normalizeHost(h)
		if h == "" || strings.ContainsAny(h, "/\\?#@ \r\n") {
			return nil, errors.New("面板允许主机无效")
		}
		s.hosts[h] = true
	}
	return s, nil
}

// ValidateListenAddress permits an explicit localhost, LAN or mesh address.
// Wildcard addresses and public interfaces are rejected.
func ValidateListenAddress(address string) error {
	host, port, e := net.SplitHostPort(address)
	if e != nil || port == "" {
		return errors.New("监听地址必须含明确主机和端口")
	}
	if host == "localhost" {
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.IsUnspecified() || (!ip.IsLoopback() && !ip.IsPrivate()) || ip.IsMulticast() {
		return errors.New("面板只允许绑定 localhost、局域网或 mesh 的明确地址")
	}
	return nil
}
func normalizeHost(h string) string {
	if host, _, e := net.SplitHostPort(h); e == nil {
		h = host
	}
	return strings.ToLower(strings.TrimSuffix(strings.Trim(h, "[]"), "."))
}
func randomToken() (string, error) {
	var b [32]byte
	if _, e := rand.Read(b[:]); e != nil {
		return "", e
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
	if !s.hosts[normalizeHost(r.Host)] {
		s.fail(w, http.StatusForbidden, "host", "请求主机不被允许")
		return
	}
	if len(r.URL.RawQuery) > 0 {
		s.fail(w, http.StatusBadRequest, "query", "面板请求不能在地址中传递参数")
		return
	}
	if r.URL.Path == "/" || r.URL.Path == "/app.js" || r.URL.Path == "/extensions.js" || r.URL.Path == "/style.css" {
		s.static(w, r)
		return
	}
	if !strings.HasPrefix(r.URL.Path, "/api/") {
		http.NotFound(w, r)
		return
	}
	if r.URL.Path == "/api/session" && r.Method == http.MethodGet {
		s.getSession(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		s.fail(w, http.StatusMethodNotAllowed, "method", "此接口要求 POST")
		return
	}
	if !s.sameOrigin(r) {
		s.fail(w, http.StatusForbidden, "origin", "请求来源不被允许")
		return
	}
	kind, _, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if e != nil || kind != "application/json" {
		s.fail(w, http.StatusUnsupportedMediaType, "content_type", "请使用 application/json")
		return
	}
	key, ss, ok := s.findSession(r)
	if !ok {
		s.fail(w, http.StatusUnauthorized, "session", "请重新打开面板并登录")
		return
	}
	csrf := r.Header.Get("X-CSRF-Token")
	if len(csrf) != len(ss.CSRF) || subtle.ConstantTimeCompare([]byte(csrf), []byte(ss.CSRF)) != 1 {
		s.fail(w, http.StatusForbidden, "csrf", "页面凭证失效，请刷新面板")
		return
	}
	switch r.URL.Path {
	case "/api/setup":
		s.setup(w, r, key, ss)
	case "/api/login":
		s.login(w, r, key, ss)
	case "/api/logout":
		s.mu.Lock()
		delete(s.sessions, key)
		s.mu.Unlock()
		s.clearCookie(w)
		s.reply(w, http.StatusOK, map[string]any{"ok": true})
	case "/api/login-link":
		s.loginLink(w, r, key, ss)
	case "/api/call":
		s.call(w, r, ss)
	default:
		http.NotFound(w, r)
	}
}
func (s *Server) static(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		s.fail(w, http.StatusMethodNotAllowed, "method", "此资源要求 GET")
		return
	}
	path := "web/index.html"
	contentType := "text/html; charset=utf-8"
	switch r.URL.Path {
	case "/app.js":
		path = "web/app.js"
		contentType = "application/javascript; charset=utf-8"
	case "/extensions.js":
		path = "web/extensions.js"
		contentType = "application/javascript; charset=utf-8"
	case "/style.css":
		path = "web/style.css"
		contentType = "text/css; charset=utf-8"
	}
	b, e := assets.ReadFile(path)
	if e != nil {
		s.fail(w, http.StatusInternalServerError, "asset", "面板资源不可用")
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Length", fmt.Sprint(len(b)))
	if r.Method != http.MethodHead {
		_, _ = w.Write(b)
	}
}
func (s *Server) sameOrigin(r *http.Request) bool {
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
		return false
	}
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	u, e := url.Parse(origin)
	if e != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" {
		return false
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return u.Scheme == scheme && strings.EqualFold(u.Host, r.Host)
}
func (s *Server) findSession(r *http.Request) (string, session, bool) {
	c, e := r.Cookie("muse_helper_panel")
	if e != nil {
		return "", session{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ss, ok := s.sessions[c.Value]
	if !ok || time.Now().After(ss.Expires) {
		delete(s.sessions, c.Value)
		return "", session{}, false
	}
	return c.Value, ss, true
}
func (s *Server) newSession(w http.ResponseWriter, old string, p Principal) (session, error) {
	key, e := randomToken()
	if e != nil {
		return session{}, e
	}
	csrf, e := randomToken()
	if e != nil {
		return session{}, e
	}
	ss := session{Principal: p, CSRF: csrf, Expires: time.Now().Add(s.opts.SessionTTL)}
	s.mu.Lock()
	for k, v := range s.sessions {
		if time.Now().After(v.Expires) {
			delete(s.sessions, k)
		}
	}
	if len(s.sessions) >= 4096 {
		s.mu.Unlock()
		return session{}, errors.New("面板会话已满")
	}
	delete(s.sessions, old)
	s.sessions[key] = ss
	s.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: "muse_helper_panel", Value: key, Path: "/", HttpOnly: true, Secure: s.opts.SecureCookie, SameSite: http.SameSiteStrictMode, MaxAge: int(s.opts.SessionTTL.Seconds())})
	return ss, nil
}
func (s *Server) clearCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: "muse_helper_panel", Value: "", Path: "/", HttpOnly: true, Secure: s.opts.SecureCookie, SameSite: http.SameSiteStrictMode, MaxAge: -1})
}
func (s *Server) getSession(w http.ResponseWriter, r *http.Request) {
	_, ss, ok := s.findSession(r)
	if !ok {
		var e error
		ss, e = s.newSession(w, "", Principal{})
		if e != nil {
			s.fail(w, 503, "session", "暂时无法创建会话")
			return
		}
	}
	has, e := s.backend.HasAdmin(r.Context())
	if e != nil {
		s.fail(w, 503, "storage", "暂时无法读取面板状态")
		return
	}
	s.reply(w, 200, map[string]any{"setup_required": !has, "authenticated": ss.Principal.Admin || ss.Principal.AccountID != "", "principal": ss.Principal, "csrf": ss.CSRF})
}
func (s *Server) readJSON(w http.ResponseWriter, r *http.Request, v any, limit int64) bool {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	defer r.Body.Close()
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if e := d.Decode(v); e != nil {
		s.fail(w, 400, "input", "请求内容无效或过大")
		return false
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		s.fail(w, 400, "input", "请求内容无效")
		return false
	}
	return true
}
func (s *Server) limited(r *http.Request) bool {
	host, _, e := net.SplitHostPort(r.RemoteAddr)
	if e != nil {
		host = r.RemoteAddr
	}
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, v := range s.attempts {
		if now.After(v.Until) {
			delete(s.attempts, k)
		}
	}
	a := s.attempts[host]
	if now.After(a.Until) {
		a = attempts{Until: now.Add(10 * time.Minute)}
	}
	a.Count++
	s.attempts[host] = a
	return a.Count > 8
}
func (s *Server) setup(w http.ResponseWriter, r *http.Request, key string, ss session) {
	var in struct {
		Password string `json:"password"`
	}
	if !s.readJSON(w, r, &in, 8192) {
		return
	}
	has, e := s.backend.HasAdmin(r.Context())
	if e != nil {
		s.fail(w, 503, "storage", "暂时无法读取面板状态")
		return
	}
	if has {
		s.fail(w, 409, "setup_done", "管理员已设置，请登录")
		return
	}
	if len(in.Password) == 0 || len(in.Password) > 1024 {
		s.fail(w, 400, "password", "管理员密码不能为空且不超过 1024 字节")
		return
	}
	if s.limited(r) {
		s.fail(w, 429, "rate_limit", "尝试过于频繁，请 10 分钟后重试")
		return
	}
	if e = s.backend.SetupAdmin(r.Context(), in.Password); e != nil {
		s.backendError(w, e)
		return
	}
	ss, e = s.newSession(w, key, Principal{Admin: true})
	if e != nil {
		s.fail(w, 503, "session", "暂时无法创建会话")
		return
	}
	s.reply(w, 200, map[string]any{"principal": ss.Principal, "csrf": ss.CSRF})
}
func (s *Server) login(w http.ResponseWriter, r *http.Request, key string, ss session) {
	var in struct {
		Password string `json:"password"`
	}
	if !s.readJSON(w, r, &in, 8192) {
		return
	}
	if len(in.Password) > 1024 || s.limited(r) {
		s.fail(w, 429, "rate_limit", "尝试过于频繁，请 10 分钟后重试")
		return
	}
	if !s.backend.CheckAdmin(r.Context(), in.Password) {
		s.fail(w, 401, "login", "管理员密码不正确")
		return
	}
	ss, e := s.newSession(w, key, Principal{Admin: true})
	if e != nil {
		s.fail(w, 503, "session", "暂时无法创建会话")
		return
	}
	s.reply(w, 200, map[string]any{"principal": ss.Principal, "csrf": ss.CSRF})
}
func (s *Server) loginLink(w http.ResponseWriter, r *http.Request, key string, ss session) {
	var in struct {
		Token string `json:"token"`
	}
	if !s.readJSON(w, r, &in, 4096) {
		return
	}
	if len(in.Token) < 32 || len(in.Token) > 512 || s.limited(r) {
		s.fail(w, 401, "login_link", "登录链接无效或已过期")
		return
	}
	account, e := s.backend.ConsumeLoginLink(r.Context(), in.Token)
	if e != nil || account == "" {
		s.fail(w, 401, "login_link", "登录链接无效或已过期")
		return
	}
	ss, e = s.newSession(w, key, Principal{AccountID: account})
	if e != nil {
		s.fail(w, 503, "session", "暂时无法创建会话")
		return
	}
	s.reply(w, 200, map[string]any{"principal": ss.Principal, "csrf": ss.CSRF})
}

var adminOps = map[string]bool{
	"overview": true, "account_get": true, "account_save": true, "account_delete": true,
	"settings_save": true, "login_start": true, "login_continue": true, "login_status": true,
	"proxy_set": true, "proxy_test": true, "decide": true, "audit": true, "token_create": true,
	"bundle_export": true, "bundle_import": true, "pause_all": true,
	"gadget_get": true, "gadget_save": true, "gadget_import": true, "gadget_export": true,
	"gadget_start": true, "gadget_stop": true,
	"ssh_hosts": true, "ssh_host_save": true, "ssh_host_delete": true, "ssh_key_generate": true,
	"ssh_key_import": true, "ssh_host_confirm": true, "ssh_test": true, "ssh_run": true,
}
var scopedOps = map[string]bool{"account_get": true, "login_start": true, "login_continue": true, "login_status": true, "proxy_set": true, "proxy_test": true}

func (s *Server) call(w http.ResponseWriter, r *http.Request, ss session) {
	if !ss.Principal.Admin && ss.Principal.AccountID == "" {
		s.fail(w, 401, "auth", "请先登录面板")
		return
	}
	var in struct {
		Op    string          `json:"op"`
		Input json.RawMessage `json:"input"`
	}
	if !s.readJSON(w, r, &in, 24<<20) {
		return
	}
	if !adminOps[in.Op] || (!ss.Principal.Admin && !scopedOps[in.Op]) {
		s.fail(w, 403, "scope", "当前会话没有此操作权限")
		return
	}
	if len(in.Input) == 0 {
		in.Input = json.RawMessage(`{}`)
	}
	if !ss.Principal.Admin {
		var obj map[string]json.RawMessage
		if json.Unmarshal(in.Input, &obj) != nil || obj == nil {
			s.fail(w, 400, "input", "请求内容无效")
			return
		}
		var account string
		if value, ok := obj["account_id"]; ok {
			if json.Unmarshal(value, &account) != nil || account != ss.Principal.AccountID {
				s.fail(w, 403, "scope", "登录链接仅可操作指定账号")
				return
			}
		}
		obj["account_id"], _ = json.Marshal(ss.Principal.AccountID)
		in.Input, _ = json.Marshal(obj)
	}
	out, e := s.backend.Handle(r.Context(), ss.Principal, in.Op, in.Input)
	if e != nil {
		s.backendError(w, e)
		return
	}
	if in.Op == "bundle_import" {
		// Credentials are replaced during restore. Existing browser sessions must
		// also stop authorizing actions against the imported accounts.
		s.mu.Lock()
		clear(s.sessions)
		s.mu.Unlock()
		s.clearCookie(w)
	}
	if in.Op == "overview" || in.Op == "account_get" ||
		(strings.HasPrefix(in.Op, "gadget_") && in.Op != "gadget_export") ||
		(strings.HasPrefix(in.Op, "ssh_") && in.Op != "ssh_run") {
		out = sanitize(out)
	}
	s.reply(w, 200, map[string]any{"ok": true, "data": out})
}
func sanitize(v any) any {
	b, e := json.Marshal(v)
	if e != nil {
		return nil
	}
	var obj any
	if json.Unmarshal(b, &obj) != nil {
		return nil
	}
	var walk func(any)
	walk = func(value any) {
		switch m := value.(type) {
		case map[string]any:
			for k, item := range m {
				switch strings.ToLower(k) {
				case "session", "password", "token", "auth_token", "private_key", "login_attempts", "bark_url", "sdk_token", "pairing", "identity":
					delete(m, k)
				case "contact":
					if str, ok := item.(string); ok {
						m[k] = model.MaskContact(str)
					}
				default:
					walk(item)
				}
			}
		case []any:
			for _, item := range m {
				walk(item)
			}
		}
	}
	walk(obj)
	return obj
}
func (s *Server) backendError(w http.ResponseWriter, e error) {
	var safe *ClientError
	if errors.As(e, &safe) {
		s.fail(w, 400, safe.Code, safe.Message)
		return
	}
	s.fail(w, 400, "operation", "操作失败，请检查配置或查看审计状态")
}
func (s *Server) fail(w http.ResponseWriter, status int, code, msg string) {
	s.reply(w, status, map[string]any{"ok": false, "error": map[string]string{"code": code, "message": msg}})
}
func (s *Server) reply(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
