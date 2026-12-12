// Package model defines the data shared by the panel, workers and migration.
package model

import (
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"strings"
	"time"
)

const SchemaVersion = 1

type Proxy struct {
	Mode     string `json:"mode"`
	Address  string `json:"address"`
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
}

func (p Proxy) Validate(vm bool) error {
	if p.Mode == "" || p.Mode == "direct" {
		if vm {
			return errors.New("VM 模式必须配置外部 http/https/socks5 代理；请先手动放行代理服务器")
		}
		return nil
	}
	if p.Mode != "http" && p.Mode != "https" && p.Mode != "socks5" {
		return errors.New("代理类型无效")
	}
	host, port, err := net.SplitHostPort(p.Address)
	if err != nil || port == "" || host == "" {
		return errors.New("代理地址必须为 host:port")
	}
	if strings.ContainsAny(host, "/@?#\r\n") {
		return errors.New("代理主机无效")
	}
	if vm && IsLoopbackHost(host) {
		return errors.New("VM 模式不能沿用回环代理；请在面板中改为外部可达代理并手动放行")
	}
	return nil
}
func IsLoopbackHost(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && (ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast())
}

type Policy struct {
	Mode         string   `json:"mode"`
	Decision     string   `json:"decision"`
	Types        []string `json:"types"`
	AllowDomains []string `json:"allow_domains"`
	DenyDomains  []string `json:"deny_domains"`
	PollSeconds  int      `json:"poll_seconds"`
}

func DefaultPolicy() Policy {
	return Policy{Mode: "observe", Decision: "allow_once", Types: []string{"network"}, AllowDomains: []string{}, DenyDomains: []string{}, PollSeconds: 10}
}
func (p Policy) Validate() error {
	if p.Mode != "off" && p.Mode != "observe" && p.Mode != "whitelist" && p.Mode != "network" {
		return errors.New("策略模式无效")
	}
	if p.Decision != "allow_once" && p.Decision != "allow_always" {
		return errors.New("决策无效")
	}
	if p.PollSeconds < 1 || p.PollSeconds > 3600 {
		return errors.New("轮询间隔应为 1–3600 秒")
	}
	for _, t := range p.Types {
		if t != "network" {
			return errors.New("当前仅允许自动批准 network；其他类型和 checkout 不可启用")
		}
	}
	for _, d := range append(append([]string{}, p.AllowDomains...), p.DenyDomains...) {
		if _, err := NormalizeDomainPattern(d); err != nil {
			return err
		}
	}
	return nil
}
func NormalizeDomainPattern(s string) (string, error) {
	s = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
	v := strings.TrimPrefix(s, "*.")
	if v == "" || strings.ContainsAny(v, " /:@?#[\t\r\n") || strings.Contains(v, "*") {
		return "", errors.New("域名名单格式无效")
	}
	return s, nil
}

type VM struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Preferred   bool   `json:"is_preferred"`
	Enabled     bool   `json:"enabled"`
	AutoApprove bool   `json:"auto_approve"`
}
type Account struct {
	ID                string       `json:"id"`
	Alias             string       `json:"alias"`
	Contact           string       `json:"contact"`
	Enabled           bool         `json:"enabled"`
	AutoApprove       bool         `json:"auto_approve"`
	UseDefaultProxy   bool         `json:"use_default_proxy"`
	Proxy             Proxy        `json:"proxy"`
	Policy            Policy       `json:"policy"`
	VMs               []VM         `json:"vms"`
	RememberPassword  bool         `json:"remember_password"`
	Session           string       `json:"session,omitempty"`
	SessionExpires    time.Time    `json:"session_expires,omitempty"`
	Password          string       `json:"password,omitempty"`
	LoginAttempts     []time.Time  `json:"login_attempts,omitempty"`
	LoginBlockedUntil time.Time    `json:"login_blocked_until,omitempty"`
	UpdatedAt         time.Time    `json:"updated_at"`
	Gadget            GadgetConfig `json:"gadget"`
	SSHHosts          []SSHHost    `json:"ssh_hosts,omitempty"`
}

func (a Account) Validate() error {
	if a.ID == "" || strings.TrimSpace(a.Alias) == "" || len(a.Alias) > 100 || len(a.Contact) > 320 {
		return errors.New("账号名称或标识无效")
	}
	if err := a.Proxy.Validate(false); err != nil && !a.UseDefaultProxy {
		return err
	}
	if err := a.Policy.Validate(); err != nil {
		return err
	}
	if err := a.Gadget.Validate(); err != nil {
		return err
	}
	if len(a.SSHHosts) > 100 {
		return errors.New("每账号最多配置 100 个 SSH 主机")
	}
	seen := map[string]bool{}
	for _, h := range a.SSHHosts {
		if err := h.Validate(); err != nil {
			return err
		}
		if seen[h.ID] || len(h.PrivateKey) > 64<<10 || len(h.PublicKey) > 16<<10 || len(h.HostFingerprint) > 256 || len(h.PendingFingerprint) > 256 {
			return errors.New("SSH 主机配置长度超限或标识重复")
		}
		seen[h.ID] = true
	}
	return nil
}
func (a Account) Public() Account {
	a.Contact = MaskContact(a.Contact)
	a.Password = ""
	a.Session = ""
	a.Proxy.Password = ""
	a.LoginAttempts = nil
	a.Gadget = a.Gadget.Public()
	hosts := make([]SSHHost, len(a.SSHHosts))
	for i, host := range a.SSHHosts {
		hosts[i] = host.Public()
	}
	a.SSHHosts = hosts
	return a
}
func MaskContact(s string) string {
	if i := strings.Index(s, "@"); i >= 0 {
		if i == 0 {
			return "***" + s[i:]
		}
		return s[:1] + "***" + s[i:]
	}
	if len(s) > 4 {
		return "***" + s[len(s)-4:]
	}
	if s != "" {
		return "***"
	}
	return ""
}

type Settings struct {
	GlobalAutoApprove bool   `json:"global_auto_approve"`
	VMMode            bool   `json:"vm_mode"`
	DefaultProxy      Proxy  `json:"default_proxy"`
	BarkURL           string `json:"bark_url,omitempty"`
}

func (s Settings) Validate() error {
	if s.BarkURL != "" {
		u, e := url.Parse(s.BarkURL)
		if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
			return errors.New("Bark 地址必须为 HTTPS URL")
		}
	}
	return s.DefaultProxy.Validate(false)
}

type Option struct {
	ID       string          `json:"id,omitempty"`
	Decision string          `json:"decision"`
	Scope    json.RawMessage `json:"scope"`
}
type Payload struct {
	Type        string `json:"type"`
	Destination string `json:"destination"`
	Port        int    `json:"port,omitempty"`
}
type Approval struct {
	ID      string   `json:"id"`
	Status  string   `json:"status"`
	Payload Payload  `json:"payload"`
	Options []Option `json:"decision_options"`
}
type Pending struct {
	AccountID string   `json:"account_id"`
	VMID      string   `json:"vm_id"`
	Approval  Approval `json:"approval"`
}
type WorkerStatus struct {
	AccountID             string    `json:"account_id"`
	VMID                  string    `json:"vm_id"`
	State                 string    `json:"state"`
	Pending               int       `json:"pending"`
	LastPoll              time.Time `json:"last_poll"`
	LastApproved          time.Time `json:"last_approved"`
	LastError             string    `json:"last_error,omitempty"`
	RetryAt               time.Time `json:"retry_at,omitempty"`
	SelfConnectionAllowed bool      `json:"self_connection_allowed"`
}
type Audit struct {
	ID         int64           `json:"id"`
	Time       time.Time       `json:"time"`
	AccountID  string          `json:"account_id,omitempty"`
	VMID       string          `json:"vm_id,omitempty"`
	ApprovalID string          `json:"approval_id,omitempty"`
	Type       string          `json:"type,omitempty"`
	Target     string          `json:"target,omitempty"`
	Decision   string          `json:"decision,omitempty"`
	Scope      json.RawMessage `json:"scope,omitempty"`
	Action     string          `json:"action"`
	Result     string          `json:"result"`
}
type Credential struct {
	Kind      string    `json:"kind"`
	AccountID string    `json:"account_id,omitempty"`
	Hash      string    `json:"hash"`
	Expires   time.Time `json:"expires"`
}
type Snapshot struct {
	Schema    int       `json:"schema"`
	Mode      string    `json:"mode"`
	CreatedAt time.Time `json:"created_at"`
	Settings  Settings  `json:"settings"`
	Accounts  []Account `json:"accounts"`
}
