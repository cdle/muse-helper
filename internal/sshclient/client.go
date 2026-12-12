// Package sshclient runs bounded, noninteractive SSH requests with explicit
// host-key trust. It never consults an SSH agent or the user's local key files.
package sshclient

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"muse-helper/internal/model"
)

const MaxOutputBytes = 256 << 10

var (
	ErrUntrusted      = errors.New("SSH 主机指纹尚未确认")
	ErrHostChanged    = errors.New("SSH 主机指纹变化，已拒绝连接；请核查主机身份")
	ErrAuthentication = errors.New("SSH 认证失败；请检查登录用户、公钥和私钥")
	ErrNetwork        = errors.New("SSH 连接失败；请检查地址、端口和目标 SSH 服务")
	ErrTimeout        = errors.New("SSH 操作超时或已取消")
	ErrKey            = errors.New("SSH 私钥无效或口令错误")
	ErrPolicy         = errors.New("SSH 命令不在此主机允许的策略中")
	ErrSession        = errors.New("SSH 命令会话失败")
)

type Result struct {
	Stdout    string `json:"stdout"`
	Stderr    string `json:"stderr"`
	ExitCode  int    `json:"exit_code"`
	Truncated bool   `json:"truncated"`
}

// GenerateKey returns an unencrypted OpenSSH key for immediate encrypted
// persistence. The private result must never be sent to a client or log.
func GenerateKey() (private, public string, err error) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", ErrKey
	}
	defer clear(key)
	block, err := ssh.MarshalPrivateKey(key, "")
	if err != nil {
		return "", "", ErrKey
	}
	sshPublic, err := ssh.NewPublicKey(pub)
	if err != nil {
		return "", "", ErrKey
	}
	return string(pem.EncodeToMemory(block)), strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPublic))), nil
}

// ImportKey removes any passphrase before database encryption, so there is no
// second reusable secret to retain. Parsing errors are intentionally opaque.
func ImportKey(private, passphrase string) (normalized, public string, err error) {
	if len(private) == 0 || len(private) > 64<<10 || len(passphrase) > 4096 {
		return "", "", ErrKey
	}
	var key any
	if passphrase == "" {
		key, err = ssh.ParseRawPrivateKey([]byte(private))
	} else {
		key, err = ssh.ParseRawPrivateKeyWithPassphrase([]byte(private), []byte(passphrase))
	}
	if err != nil {
		return "", "", ErrKey
	}
	block, err := ssh.MarshalPrivateKey(key, "")
	if err != nil {
		return "", "", ErrKey
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		return "", "", ErrKey
	}
	return string(pem.EncodeToMemory(block)), strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))), nil
}

func timeoutContext(ctx context.Context, host model.SSHHost) (context.Context, context.CancelFunc) {
	seconds := host.TimeoutSeconds
	if seconds < 1 || seconds > 120 {
		seconds = 15
	}
	return context.WithTimeout(ctx, time.Duration(seconds)*time.Second)
}

// The socket deadline and the context timer share a deadline. Socket I/O can
// return first, before the timer goroutine has published ctx.Err().
func expired(ctx context.Context) bool {
	if ctx.Err() != nil {
		return true
	}
	deadline, ok := ctx.Deadline()
	return ok && !time.Now().Before(deadline)
}

type connection struct {
	client *ssh.Client
	net    net.Conn
	stop   func() bool
}

func (c *connection) close() {
	c.stop()
	_ = c.client.Close()
	_ = c.net.Close()
}

// connect stops at host-key verification on the first connection, before any
// authentication material is sent. No peer-provided error reaches the caller.
func connect(ctx context.Context, host model.SSHHost) (*connection, string, error) {
	if host.HostKeyChanged {
		return nil, host.PendingFingerprint, ErrHostChanged
	}
	var auth []ssh.AuthMethod
	if host.HostFingerprint != "" {
		if host.PrivateKey == "" {
			return nil, "", ErrKey
		}
		signer, err := ssh.ParsePrivateKey([]byte(host.PrivateKey))
		if err != nil {
			return nil, "", ErrKey
		}
		auth = []ssh.AuthMethod{ssh.PublicKeys(signer)}
	}
	var fingerprint string
	var keyError error
	cfg := &ssh.ClientConfig{User: host.User, Auth: auth, HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
		fingerprint = ssh.FingerprintSHA256(key)
		if host.HostFingerprint == "" {
			keyError = ErrUntrusted
			return keyError
		}
		if fingerprint != host.HostFingerprint {
			keyError = ErrHostChanged
			return keyError
		}
		return nil
	}}
	address := net.JoinHostPort(host.Address, strconv.Itoa(host.Port))
	nc, err := (&net.Dialer{}).DialContext(ctx, "tcp", address)
	if err != nil {
		if expired(ctx) {
			return nil, "", ErrTimeout
		}
		return nil, "", ErrNetwork
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = nc.SetDeadline(deadline)
	}
	stop := context.AfterFunc(ctx, func() { _ = nc.Close() })
	cc, channels, requests, err := ssh.NewClientConn(nc, address, cfg)
	if err != nil {
		stop()
		_ = nc.Close()
		if keyError != nil {
			return nil, fingerprint, keyError
		}
		if expired(ctx) {
			return nil, fingerprint, ErrTimeout
		}
		if fingerprint != "" {
			return nil, fingerprint, ErrAuthentication
		}
		return nil, fingerprint, ErrNetwork
	}
	return &connection{client: ssh.NewClient(cc, channels, requests), net: nc, stop: stop}, fingerprint, nil
}

func Test(ctx context.Context, host model.SSHHost) (string, error) {
	ctx, cancel := timeoutContext(ctx, host)
	defer cancel()
	conn, fingerprint, err := connect(ctx, host)
	if err == nil {
		conn.close()
	}
	return fingerprint, err
}

type outputBudget struct {
	mu        sync.Mutex
	remaining int
	truncated bool
}

type boundedOutput struct {
	budget *outputBudget
	data   []byte
}

func (w *boundedOutput) Write(p []byte) (int, error) {
	w.budget.mu.Lock()
	defer w.budget.mu.Unlock()
	n := len(p)
	keep := min(n, w.budget.remaining)
	w.data = append(w.data, p[:keep]...)
	w.budget.remaining -= keep
	if keep < n {
		w.budget.truncated = true
	}
	return n, nil
}

func Run(ctx context.Context, host model.SSHHost, command string) (Result, string, error) {
	if !host.Allows(command) {
		return Result{}, "", ErrPolicy
	}
	ctx, cancel := timeoutContext(ctx, host)
	defer cancel()
	conn, fingerprint, err := connect(ctx, host)
	if err != nil {
		return Result{}, fingerprint, err
	}
	defer conn.close()
	session, err := conn.client.NewSession()
	if err != nil {
		if expired(ctx) {
			return Result{}, fingerprint, ErrTimeout
		}
		return Result{}, fingerprint, ErrSession
	}
	defer session.Close()
	budget := &outputBudget{remaining: MaxOutputBytes}
	stdout, stderr := &boundedOutput{budget: budget}, &boundedOutput{budget: budget}
	session.Stdin = strings.NewReader("")
	session.Stdout = stdout
	session.Stderr = stderr
	err = session.Run(command)
	result := Result{Stdout: string(stdout.data), Stderr: string(stderr.data), Truncated: budget.truncated}
	if expired(ctx) {
		return result, fingerprint, ErrTimeout
	}
	if err != nil {
		var exit *ssh.ExitError
		if errors.As(err, &exit) {
			result.ExitCode = exit.ExitStatus()
			return result, fingerprint, nil
		}
		result.ExitCode = -1
		return result, fingerprint, ErrSession
	}
	return result, fingerprint, nil
}

var _ io.Writer = (*boundedOutput)(nil)
