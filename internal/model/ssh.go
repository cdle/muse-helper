package model

import (
	"errors"
	"net"
	"slices"
	"strings"
	"unicode"
)

// SSHHost belongs to one account. PrivateKey is stored only inside the account's
// authenticated ciphertext; callers must use Public before returning a host.
type SSHHost struct {
	ID                 string   `json:"id"`
	Name               string   `json:"name"`
	Address            string   `json:"address"`
	Port               int      `json:"port"`
	User               string   `json:"user"`
	PrivateKey         string   `json:"private_key,omitempty"`
	PublicKey          string   `json:"public_key"`
	HasPrivateKey      bool     `json:"has_private_key"`
	HostFingerprint    string   `json:"host_fingerprint"`
	PendingFingerprint string   `json:"pending_fingerprint"`
	HostKeyChanged     bool     `json:"host_key_changed"`
	AllowAnyCommand    bool     `json:"allow_any_command"`
	AllowedCommands    []string `json:"allowed_commands"`
	TimeoutSeconds     int      `json:"timeout_seconds"`
}

// ReadOnlySSHCommands contains exact commands whose argument list cannot
// execute a nested command or name an arbitrary file. It is deliberately small.
func ReadOnlySSHCommands() []string {
	return []string{"uname -a", "whoami", "id", "pwd", "uptime", "date", "df -h", "hostname"}
}

func DefaultSSHCommands() []string {
	return []string{"uname -a", "whoami", "id", "pwd", "uptime", "date", "df -h"}
}

func (h SSHHost) Validate() error {
	if h.ID == "" || len(h.ID) > 100 || strings.TrimSpace(h.Name) == "" || len(h.Name) > 100 {
		return errors.New("SSH 主机名称或标识无效")
	}
	if h.Address == "" || len(h.Address) > 253 || strings.ContainsAny(h.Address, " /\\@?#\r\n\t\x00") {
		return errors.New("SSH 地址只能填写主机名或 IP，不包含端口")
	}
	if strings.ContainsAny(h.Address, ":[]") && net.ParseIP(h.Address) == nil {
		return errors.New("SSH IPv6 地址不包含方括号或端口")
	}
	if h.Port < 1 || h.Port > 65535 || h.User == "" || len(h.User) > 128 || strings.IndexFunc(h.User, unicode.IsSpace) >= 0 || strings.ContainsAny(h.User, "\x00\r\n") {
		return errors.New("SSH 端口或登录用户无效")
	}
	if h.TimeoutSeconds < 1 || h.TimeoutSeconds > 120 {
		return errors.New("SSH 超时应为 1–120 秒")
	}
	if len(h.AllowedCommands) > len(ReadOnlySSHCommands()) {
		return errors.New("只读 SSH 命令白名单数量无效")
	}
	for _, command := range h.AllowedCommands {
		if !slices.Contains(ReadOnlySSHCommands(), command) {
			return errors.New("只读白名单只能选择预置只读命令；其他命令需显式开启任意命令")
		}
	}
	return nil
}

func (h SSHHost) Public() SSHHost {
	h.HasPrivateKey = h.PrivateKey != ""
	h.PrivateKey = ""
	h.AllowedCommands = slices.Clone(h.AllowedCommands)
	return h
}

func (h SSHHost) Allows(command string) bool {
	if len(command) == 0 || len(command) > 8192 || strings.ContainsRune(command, '\x00') {
		return false
	}
	if h.AllowAnyCommand {
		return true
	}
	return slices.Contains(ReadOnlySSHCommands(), command) && slices.Contains(h.AllowedCommands, command)
}
