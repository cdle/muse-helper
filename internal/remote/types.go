// Package remote contains an original protocol adapter. mock-v1 is a local
// fixture, not a claim that unaudited private field shapes match the live API.
package remote

import (
	"context"
	"errors"
	"time"

	"muse-helper/internal/model"
	"muse-helper/internal/protocol"
)

var (
	ErrProtocol     = errors.New("协议响应不符合已配置的结构")
	ErrAuth         = errors.New("会话失效，需要在面板重新登录")
	ErrRateLimited  = errors.New("登录受限，已停止本次尝试")
	ErrNetwork      = errors.New("网络或代理连接失败；未回落直连")
	ErrLiveDisabled = errors.New("真实协议尚未验收：需显式启用并提供已审计协议配置")
)

type Config struct {
	BaseURL     string
	GatewayURL  string
	IPURL       string
	Mock        bool
	ProfileFile string
	EnableLive  bool
	VMMode      bool
	// ParentProxy is an optional VM egress proxy URL. VM mode otherwise uses
	// HTTPS_PROXY/https_proxy solely to reach the explicit per-account proxy.
	ParentProxy string
}

type Choice struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}
type LoginState struct {
	Stage          string     `json:"stage"`
	Choices        []Choice   `json:"choices,omitempty"`
	VMs            []model.VM `json:"vms,omitempty"`
	Contact        string     `json:"-"`
	CSRF           string     `json:"-"`
	PublicKey      []byte     `json:"-"`
	KeyID          byte       `json:"-"`
	Session        string     `json:"-"`
	SessionExpires time.Time  `json:"-"`
}
type Token struct {
	Value   string
	Session string
	Expires time.Time
}
type ProxyResult struct {
	Reachable bool   `json:"reachable"`
	ExitIP    string `json:"exit_ip"`
}
type Connection interface {
	List(context.Context) ([]model.Approval, error)
	Get(context.Context, string) (model.Approval, error)
	Decide(context.Context, string, model.Option) error
	Close() error
}

// Profile makes every unaudited field and endpoint explicit. A live profile
// must carry an independent audit reference and a non-mock name.
type Profile struct {
	Version        int                  `json:"version"`
	Name           string               `json:"name"`
	Audited        bool                 `json:"audited"`
	AuditReference string               `json:"audit_reference"`
	Wire           protocol.WireProfile `json:"wire"`
	Paths          Paths                `json:"paths"`
	Fields         Fields               `json:"fields"`
}
type Paths struct {
	Restart         string `json:"restart"`
	SendOTP         string `json:"send_otp"`
	ConfirmPassword string `json:"confirm_password"`
	ConfirmOTP      string `json:"confirm_otp"`
	TwoFactor       string `json:"two_factor"`
	SelectAccount   string `json:"select_account"`
	Session         string `json:"session"`
	Token           string `json:"token"`
	Approvals       string `json:"approvals"`
	Approval        string `json:"approval"`
	Decide          string `json:"decide"`
}
type Fields struct {
	Contact          string `json:"contact"`
	CSRF             string `json:"csrf"`
	CSRFHeader       string `json:"csrf_header"`
	PublicKey        string `json:"public_key"`
	KeyID            string `json:"key_id"`
	Stage            string `json:"stage"`
	Password         string `json:"password"`
	OTP              string `json:"otp"`
	TwoFactor        string `json:"two_factor"`
	AccountSelection string `json:"account_selection"`
	Choices          string `json:"choices"`
	ChoiceID         string `json:"choice_id"`
	ChoiceName       string `json:"choice_name"`
	VMs              string `json:"vms"`
	VMID             string `json:"vm_id"`
	VMName           string `json:"vm_name"`
	VMPreferred      string `json:"vm_preferred"`
	Token            string `json:"token"`
	Expires          string `json:"expires"`
	ApprovalList     string `json:"approval_list"`
	ApprovalID       string `json:"approval_id"`
	ApprovalStatus   string `json:"approval_status"`
	PayloadType      string `json:"payload_type"`
	Destination      string `json:"destination"`
	Port             string `json:"port"`
	Options          string `json:"options"`
	OptionID         string `json:"option_id"`
	Decision         string `json:"decision"`
	Scope            string `json:"scope"`
}

func MockProfile() Profile {
	return Profile{Version: 1, Name: "mock-v1", Wire: protocol.MockProfile(), Paths: Paths{
		Restart: "/api/auth/native/restart", SendOTP: "/api/auth/native/send-otp", ConfirmPassword: "/api/auth/native/confirm-password", ConfirmOTP: "/mock/confirm-otp", TwoFactor: "/mock/two-factor", SelectAccount: "/mock/select-account", Session: "/api/session", Token: "/api/hatch/token", Approvals: "/approvals", Approval: "/approvals/{id}", Decide: "/approvals/{id}/decide",
	}, Fields: Fields{Contact: "contact", CSRF: "csrf", CSRFHeader: "X-CSRF-Token", PublicKey: "public_key", KeyID: "key_id", Stage: "stage", Password: "password", OTP: "otp", TwoFactor: "two_factor", AccountSelection: "account_selection", Choices: "choices", ChoiceID: "id", ChoiceName: "name", VMs: "vms", VMID: "id", VMName: "name", VMPreferred: "is_preferred", Token: "token", Expires: "expires_at", ApprovalList: "approvals", ApprovalID: "id", ApprovalStatus: "status", PayloadType: "payload.type", Destination: "payload.destination", Port: "payload.port", Options: "decision_options", OptionID: "id", Decision: "decision", Scope: "scope"}}
}
