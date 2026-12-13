package remote

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"time"

	"muse-helper/internal/fsutil"
	"muse-helper/internal/model"
	"muse-helper/internal/protocol"
)

const maxJSON = 2 << 20

type protocolConfig struct {
	profile           Profile
	base, gateway, ip *url.URL
}

type Client struct {
	protocolConfig
	http        *http.Client
	jar         http.CookieJar
	mu          sync.Mutex
	lastSession string
	lastExpires time.Time
}

func New(cfg Config, p model.Proxy) (*Client, error) {
	parsed, e := cfg.parseProtocol()
	if e != nil {
		return nil, e
	}
	tr, e := proxyTransport(cfg, p)
	if e != nil {
		return nil, e
	}
	jar, _ := cookiejar.New(nil)
	c := &Client{protocolConfig: *parsed, jar: jar}
	c.http = &http.Client{Transport: tr, Timeout: 25 * time.Second, CheckRedirect: func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse }}
	return c, nil
}

// ProtocolStatus reports only the local checks for a new client. It never
// creates a transport or exposes profile contents, paths or endpoint URLs.
func (cfg Config) ProtocolStatus() string {
	if !cfg.Mock {
		if !cfg.EnableLive {
			return "disabled"
		}
		if cfg.ProfileFile == "" {
			return "profile_missing"
		}
	}
	_, err := cfg.parseProtocol()
	switch {
	case errors.Is(err, ErrLiveDisabled):
		return "profile_unverified"
	case err != nil:
		return "invalid_config"
	case cfg.Mock:
		return "mock"
	default:
		return "local_checks_passed"
	}
}

func (cfg Config) parseProtocol() (*protocolConfig, error) {
	profile := MockProfile()
	if cfg.ProfileFile != "" {
		profile = Profile{}
		f, e := fsutil.OpenRegular(cfg.ProfileFile)
		if e != nil {
			return nil, errors.New("无法读取协议配置")
		}
		defer f.Close()
		// Read one extra byte so the limit cannot hide trailing input.
		input := &io.LimitedReader{R: f, N: (128 << 10) + 1}
		d := json.NewDecoder(input)
		d.DisallowUnknownFields()
		if e = d.Decode(&profile); e != nil {
			return nil, errors.New("协议配置 JSON 无效")
		}
		if d.Decode(new(any)) != io.EOF || input.N == 0 {
			return nil, errors.New("协议配置过大或包含额外内容")
		}
	}
	if e := profile.Validate(); e != nil {
		return nil, e
	}
	if cfg.BaseURL == "" {
		cfg.BaseURL = "https://muse.ai"
	}
	if cfg.GatewayURL == "" {
		cfg.GatewayURL = "wss://hatch.metaaivm.com/v1/noise"
	}
	if cfg.IPURL == "" {
		cfg.IPURL = "https://api.ipify.org?format=json"
	}
	b, e := endpoint(cfg.BaseURL, false)
	if e != nil {
		return nil, e
	}
	g, e := endpoint(cfg.GatewayURL, true)
	if e != nil {
		return nil, e
	}
	ip, e := endpoint(cfg.IPURL, false)
	if e != nil {
		return nil, e
	}
	if cfg.Mock {
		for _, u := range []*url.URL{b, g, ip} {
			if !loopbackEndpoint(u.Hostname()) {
				return nil, errors.New("mock 模式所有端点必须是回环地址")
			}
		}
	} else if !cfg.EnableLive || cfg.ProfileFile == "" || !profile.Audited || strings.TrimSpace(profile.AuditReference) == "" || strings.TrimSpace(profile.Name) == "mock-v1" {
		return nil, ErrLiveDisabled
	}
	if !cfg.Mock && (b.Scheme != "https" || g.Scheme != "wss" || ip.Scheme != "https") {
		return nil, errors.New("真实端点必须使用 TLS")
	}
	if !validPortForURL(b) || !validPortForURL(g) || !validPortForURL(ip) {
		return nil, errors.New("端点端口无效")
	}
	return &protocolConfig{profile: profile, base: b, gateway: g, ip: ip}, nil
}

func endpoint(raw string, ws bool) (*url.URL, error) {
	u, e := url.Parse(raw)
	if e != nil || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return nil, errors.New("协议端点 URL 无效")
	}
	if ws {
		if u.Scheme != "ws" && u.Scheme != "wss" {
			return nil, errors.New("网关必须为 WebSocket URL")
		}
	} else if u.Scheme != "http" && u.Scheme != "https" {
		return nil, errors.New("HTTP 端点无效")
	}
	return u, nil
}
func validPortForURL(u *url.URL) bool {
	if u.Port() == "" {
		return true
	}
	v, e := strconv.Atoi(u.Port())
	return e == nil && v > 0 && v < 65536
}
func (p Profile) Validate() error {
	if p.Version != 1 || strings.TrimSpace(p.Name) == "" {
		return errors.New("不支持的协议配置版本")
	}
	if e := p.Wire.Validate(); e != nil {
		return e
	}
	paths := reflect.ValueOf(p.Paths)
	for i := 0; i < paths.NumField(); i++ {
		s := paths.Field(i).String()
		if s == "" || !strings.HasPrefix(s, "/") || strings.HasPrefix(s, "//") || strings.ContainsAny(s, "?#\r\n") {
			return errors.New("协议路径无效")
		}
	}
	if !strings.Contains(p.Paths.Approval, "{id}") || !strings.Contains(p.Paths.Decide, "{id}") {
		return errors.New("审批路径必须包含 {id}")
	}
	fields := reflect.ValueOf(p.Fields)
	for i := 0; i < fields.NumField(); i++ {
		s := fields.Field(i).String()
		if s == "" || len(s) > 100 || strings.ContainsAny(s, "\r\n") {
			return errors.New("协议字段无效")
		}
	}
	for _, s := range []string{p.Fields.Contact, p.Fields.Password, p.Fields.OTP, p.Fields.TwoFactor, p.Fields.AccountSelection, p.Fields.CSRF, p.Fields.VMID, p.Fields.Decision, p.Fields.Scope, p.Fields.OptionID} {
		if strings.Contains(s, ".") {
			return errors.New("请求字段必须为顶层字段")
		}
	}
	return nil
}
func field(m any, path string) any {
	for _, p := range strings.Split(path, ".") {
		o, ok := m.(map[string]any)
		if !ok {
			return nil
		}
		m = o[p]
	}
	return m
}
func text(m any, path string) string { v, _ := field(m, path).(string); return v }
func integer(m any, path string) int {
	switch v := field(m, path).(type) {
	case json.Number:
		n, _ := strconv.Atoi(string(v))
		return n
	case float64:
		return int(v)
	}
	return 0
}
func expiry(m any, path string) time.Time {
	if s := text(m, path); s != "" {
		v, _ := time.Parse(time.RFC3339, s)
		return v
	}
	if n := integer(m, path); n > 0 {
		return time.Unix(int64(n), 0)
	}
	return time.Time{}
}
func (c *Client) path(s string) *url.URL {
	u := *c.base
	u.Path = strings.TrimSuffix(c.base.Path, "/") + s
	u.RawPath = ""
	u.RawQuery = ""
	return &u
}
func (c *Client) request(ctx context.Context, method, path, session, csrf string, body any) (map[string]any, string, time.Time, error) {
	var data []byte
	var e error
	if body != nil {
		data, e = json.Marshal(body)
		if e != nil {
			return nil, "", time.Time{}, ErrProtocol
		}
	}
	u := c.path(path)
	req, e := http.NewRequestWithContext(ctx, method, u.String(), bytes.NewReader(data))
	if e != nil {
		return nil, "", time.Time{}, ErrProtocol
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", c.base.Scheme+"://"+c.base.Host)
	req.Header.Set("Referer", c.base.String()+"/")
	req.Header.Set("Sec-Fetch-Dest", "empty")
	req.Header.Set("Sec-Fetch-Mode", "cors")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	if csrf != "" {
		req.Header.Set(c.profile.Fields.CSRFHeader, csrf)
	}
	for _, cookie := range c.jar.Cookies(u) {
		if cookie.Name != "hatch_sess" {
			req.AddCookie(cookie)
		}
	}
	if session != "" {
		req.AddCookie(&http.Cookie{Name: "hatch_sess", Value: session})
	}
	resp, e := c.http.Do(req)
	if e != nil {
		return nil, "", time.Time{}, ErrNetwork
	}
	defer resp.Body.Close()
	if resp.StatusCode == 401 || resp.StatusCode == 403 {
		return nil, "", time.Time{}, ErrAuth
	}
	if resp.StatusCode == 429 {
		return nil, "", time.Time{}, ErrRateLimited
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, "", time.Time{}, ErrProtocol
	}
	c.jar.SetCookies(u, resp.Cookies())
	rotated := ""
	var expires time.Time
	for _, cookie := range resp.Cookies() {
		if cookie.Name == "hatch_sess" {
			if cookie.MaxAge < 0 {
				return nil, "", time.Time{}, ErrAuth
			}
			rotated = cookie.Value
			expires = cookie.Expires
			if cookie.MaxAge > 0 {
				expires = time.Now().Add(time.Duration(cookie.MaxAge) * time.Second)
			}
		}
	}
	b, e := io.ReadAll(io.LimitReader(resp.Body, maxJSON+1))
	if e != nil {
		return nil, "", time.Time{}, ErrNetwork
	}
	if len(b) > maxJSON {
		return nil, "", time.Time{}, ErrProtocol
	}
	var m map[string]any
	if len(bytes.TrimSpace(b)) == 0 {
		m = map[string]any{}
	} else {
		d := json.NewDecoder(bytes.NewReader(b))
		d.UseNumber()
		if d.Decode(&m) != nil || d.Decode(new(any)) != io.EOF {
			return nil, "", time.Time{}, ErrProtocol
		}
	}
	if rotated != "" {
		c.mu.Lock()
		c.lastSession = rotated
		c.lastExpires = expires
		c.mu.Unlock()
	}
	return m, rotated, expires, nil
}

// SessionRotation consumes the pending cookie rotation. An idle VM client must
// never replay a previous cookie over a newer rotation from another VM worker.
// The returned values are only for encrypted persistence, never public DTOs.
func (c *Client) SessionRotation() (string, time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	session, expires := c.lastSession, c.lastExpires
	c.lastSession = ""
	c.lastExpires = time.Time{}
	return session, expires
}
func (c *Client) Close() { c.http.CloseIdleConnections() }
func (c *Client) StartLogin(ctx context.Context, contact string) (LoginState, error) {
	s := LoginState{Contact: contact}
	if len(contact) == 0 || len(contact) > 320 || strings.ContainsAny(contact, "\r\n") {
		return s, errors.New("邮箱或手机号格式无效")
	}
	f := c.profile.Fields
	m, _, _, e := c.request(ctx, "POST", c.profile.Paths.Restart, "", "", map[string]any{f.Contact: contact})
	if e != nil {
		return s, e
	}
	if v := text(m, f.Stage); v != "" && v != "otp" && v != "password" {
		return s, ErrProtocol
	}
	s.CSRF = text(m, f.CSRF)
	pub := text(m, f.PublicKey)
	s.PublicKey, e = hex.DecodeString(pub)
	if e != nil || len(s.PublicKey) != 32 {
		s.PublicKey, e = base64.StdEncoding.DecodeString(pub)
	}
	if e != nil || len(s.PublicKey) != 32 || s.CSRF == "" {
		return s, ErrProtocol
	}
	id := integer(m, f.KeyID)
	if field(m, f.KeyID) == nil || id < 0 || id > 255 {
		return s, ErrProtocol
	}
	s.KeyID = byte(id)
	// send-otp is a required audited predecessor even when the user chooses a password.
	m, session, exp, e := c.request(ctx, "POST", c.profile.Paths.SendOTP, "", s.CSRF, map[string]any{f.Contact: contact, f.CSRF: s.CSRF})
	if e != nil {
		return s, e
	}
	return c.advance(ctx, s, m, session, exp)
}
func (c *Client) ContinueLogin(ctx context.Context, s LoginState, kind, value string) (LoginState, error) {
	f := c.profile.Fields
	p := c.profile.Paths
	body := map[string]any{f.Contact: s.Contact, f.CSRF: s.CSRF}
	var path string
	if len(value) == 0 || len(value) > 16384 {
		return s, errors.New("登录输入为空或过长")
	}
	switch kind {
	case "password":
		if s.Stage != "password" && s.Stage != "otp" {
			return s, errors.New("当前登录步骤不接受密码")
		}
		envelope, e := protocol.PasswordEnvelope(value, s.PublicKey, s.KeyID, time.Now().Unix(), nil)
		if e != nil {
			return s, ErrProtocol
		}
		body[f.Password] = envelope
		path = p.ConfirmPassword
	case "otp":
		if s.Stage != "otp" {
			return s, errors.New("当前登录步骤不接受验证码")
		}
		body[f.OTP] = value
		path = p.ConfirmOTP
	case "two_factor":
		if s.Stage != "two_factor" {
			return s, errors.New("当前登录步骤不接受二步验证码")
		}
		body[f.TwoFactor] = value
		path = p.TwoFactor
	case "account_selection":
		if s.Stage != "account_selection" {
			return s, errors.New("当前登录步骤不接受账号选择")
		}
		ok := false
		for _, choice := range s.Choices {
			if choice.ID == value {
				ok = true
			}
		}
		if !ok {
			return s, errors.New("只能选择服务端提供的账号")
		}
		body[f.AccountSelection] = value
		path = p.SelectAccount
	default:
		return s, errors.New("登录步骤类型无效")
	}
	m, session, exp, e := c.request(ctx, "POST", path, s.Session, s.CSRF, body)
	if e != nil {
		return s, e
	}
	return c.advance(ctx, s, m, session, exp)
}
func (c *Client) advance(ctx context.Context, s LoginState, m map[string]any, session string, exp time.Time) (LoginState, error) {
	if v := text(m, c.profile.Fields.CSRF); v != "" {
		s.CSRF = v
	}
	if session != "" {
		s.Session = session
		s.SessionExpires = exp
	}
	stage := text(m, c.profile.Fields.Stage)
	switch stage {
	case "otp", "password", "two_factor":
		s.Stage = stage
		s.Choices = nil
	case "account_selection":
		values, ok := field(m, c.profile.Fields.Choices).([]any)
		if !ok || len(values) == 0 || len(values) > 100 {
			return s, ErrProtocol
		}
		s.Stage = stage
		s.Choices = nil
		for _, v := range values {
			id, name := text(v, c.profile.Fields.ChoiceID), text(v, c.profile.Fields.ChoiceName)
			if id == "" {
				return s, ErrProtocol
			}
			s.Choices = append(s.Choices, Choice{ID: id, Name: name})
		}
	case "done":
		if s.Session == "" {
			return s, ErrProtocol
		}
		v, e := c.Discover(ctx, s.Session)
		if e != nil {
			return s, e
		}
		s.VMs = v
		s.Stage = "done"
		s.Choices = nil
		if rotated, expiry := c.SessionRotation(); rotated != "" {
			s.Session = rotated
			if !expiry.IsZero() {
				s.SessionExpires = expiry
			}
		}
	default:
		return s, ErrProtocol
	}
	return s, nil
}
func (c *Client) Discover(ctx context.Context, session string) ([]model.VM, error) {
	if session == "" {
		return nil, ErrAuth
	}
	m, _, _, e := c.request(ctx, "GET", c.profile.Paths.Session, session, "", nil)
	if e != nil {
		return nil, e
	}
	f := c.profile.Fields
	values, ok := field(m, f.VMs).([]any)
	if !ok || len(values) > 1000 {
		return nil, ErrProtocol
	}
	out := make([]model.VM, 0, len(values))
	seen := map[string]bool{}
	for _, v := range values {
		id := text(v, f.VMID)
		if id == "" || seen[id] {
			return nil, ErrProtocol
		}
		seen[id] = true
		preferred, _ := field(v, f.VMPreferred).(bool)
		out = append(out, model.VM{ID: id, Name: text(v, f.VMName), Preferred: preferred})
	}
	return out, nil
}
func (c *Client) Touch(ctx context.Context, session, vmID string) (Token, error) {
	var token Token
	if session == "" {
		return token, ErrAuth
	}
	m, rotated, _, e := c.request(ctx, "POST", c.profile.Paths.Token, session, "", map[string]any{c.profile.Fields.VMID: vmID})
	if e != nil {
		return token, e
	}
	token.Value = text(m, c.profile.Fields.Token)
	token.Expires = expiry(m, c.profile.Fields.Expires)
	token.Session = rotated
	if token.Session == "" {
		token.Session = session
	}
	if token.Value == "" {
		return Token{}, ErrProtocol
	}
	return token, nil
}
func (c *Client) TestProxy(ctx context.Context) (ProxyResult, error) {
	var result ProxyResult
	// Reachability check never starts an account login.
	u := *c.base
	u.Path = "/"
	u.RawQuery = ""
	req, _ := http.NewRequestWithContext(ctx, "GET", u.String(), nil)
	resp, e := c.http.Do(req)
	if e != nil {
		return result, ErrNetwork
	}
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		return result, ErrNetwork
	}
	result.Reachable = true
	req, _ = http.NewRequestWithContext(ctx, "GET", c.ip.String(), nil)
	resp, e = c.http.Do(req)
	if e != nil {
		return result, ErrNetwork
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return result, ErrNetwork
	}
	b, e := io.ReadAll(io.LimitReader(resp.Body, 1025))
	if e != nil || len(b) > 1024 {
		return result, ErrProtocol
	}
	var v struct {
		IP string `json:"ip"`
	}
	if json.Unmarshal(b, &v) != nil {
		v.IP = strings.TrimSpace(string(b))
	}
	if netIP(v.IP) == "" {
		return result, ErrProtocol
	}
	result.ExitIP = netIP(v.IP)
	return result, nil
}

func loopbackEndpoint(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
