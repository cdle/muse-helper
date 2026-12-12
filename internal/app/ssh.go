package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"muse-helper/internal/model"
	"muse-helper/internal/panel"
	"muse-helper/internal/sshclient"
	"muse-helper/internal/store"
)

type sshInput struct {
	AccountID   string        `json:"account_id"`
	HostID      string        `json:"host_id"`
	Host        model.SSHHost `json:"host"`
	PrivateKey  string        `json:"private_key"`
	Passphrase  string        `json:"passphrase"`
	Fingerprint string        `json:"fingerprint"`
	Command     string        `json:"command"`
}

func sshHost(account model.Account, id string) (model.SSHHost, error) {
	for _, h := range account.SSHHosts {
		if h.ID == id {
			return h, nil
		}
	}
	return model.SSHHost{}, store.ErrNotFound
}

func replaceSSHHost(account *model.Account, host model.SSHHost) {
	for i := range account.SSHHosts {
		if account.SSHHosts[i].ID == host.ID {
			account.SSHHosts[i] = host
			return
		}
	}
	account.SSHHosts = append(account.SSHHosts, host)
}

func (a *App) sshAudit(ctx context.Context, account, host, operation, result string) {
	if ctx.Err() != nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer cancel()
	}
	_ = a.Store.AppendAudit(ctx, model.Audit{AccountID: account, Target: host, Type: "ssh", Action: operation, Result: result})
}

func (a *App) sshOperation(ctx context.Context, p panel.Principal, op string, raw json.RawMessage) (any, error) {
	var in sshInput
	if err := decode(raw, &in); err != nil {
		return nil, err
	}
	if err := allowed(p, in.AccountID); err != nil {
		return nil, err
	}
	switch op {
	case "ssh_hosts", "ssh_test", "ssh_run":
	case "ssh_host_save", "ssh_host_delete", "ssh_key_generate", "ssh_key_import", "ssh_host_confirm":
		if err := requireAdmin(p); err != nil {
			return nil, err
		}
	default:
		return nil, panel.NewError("operation", "不支持此 SSH 操作")
	}
	a.sshMu.Lock()
	defer a.sshMu.Unlock()
	account, err := a.Store.Account(ctx, in.AccountID)
	if err != nil {
		return nil, err
	}
	var host model.SSHHost
	if op != "ssh_hosts" && op != "ssh_host_save" {
		host, err = sshHost(account, in.HostID)
		if err != nil {
			return nil, err
		}
	}
	var scope json.RawMessage
	if op == "ssh_run" {
		// A command may contain a password or token. Retain its identity and
		// authorization mode without retaining the command text or output.
		digest := sha256.Sum256([]byte(in.Command))
		policy := "read_only"
		if host.AllowAnyCommand {
			policy = "any_command"
		}
		scope, _ = json.Marshal(map[string]string{"command_sha256": hex.EncodeToString(digest[:]), "command_policy": policy})
	}
	// Record admission before a connection or mutation. If audit persistence is
	// unavailable, no remote operation or sensitive key mutation is performed.
	if err = a.Store.AppendAudit(ctx, model.Audit{AccountID: in.AccountID, Target: host.ID, Type: "ssh", Scope: scope, Action: op, Result: "requested"}); err != nil {
		return nil, err
	}
	if op == "ssh_hosts" {
		hosts := make([]model.SSHHost, len(account.SSHHosts))
		for i, h := range account.SSHHosts {
			hosts[i] = h.Public()
		}
		a.sshAudit(ctx, in.AccountID, "", op, "listed")
		return map[string]any{"hosts": hosts, "read_only_commands": model.ReadOnlySSHCommands()}, nil
	}
	if op == "ssh_host_save" {
		input := in.Host
		if input.ID != "" {
			host, err = sshHost(account, input.ID)
			if err != nil {
				return nil, err
			}
		} else {
			if len(account.SSHHosts) >= 100 {
				return nil, panel.NewError("input", "每账号最多配置 100 个 SSH 主机")
			}
			id, err := randomText()
			if err != nil {
				return nil, err
			}
			host.ID = id[:22]
			if input.AllowedCommands == nil {
				input.AllowedCommands = model.DefaultSSHCommands()
			}
		}
		if host.Address != input.Address || host.Port != defaultSSHPort(input.Port) {
			// A changed endpoint always requires another explicit trust decision.
			host.HostFingerprint, host.PendingFingerprint = "", ""
			host.HostKeyChanged = false
		}
		host.Name, host.Address, host.Port, host.User = input.Name, input.Address, defaultSSHPort(input.Port), input.User
		host.AllowAnyCommand, host.AllowedCommands = input.AllowAnyCommand, input.AllowedCommands
		host.TimeoutSeconds = input.TimeoutSeconds
		if host.TimeoutSeconds == 0 {
			host.TimeoutSeconds = 15
		}
		if err = host.Validate(); err != nil {
			return nil, panel.NewError("ssh_input", err.Error())
		}
		err = a.Store.UpdateAccount(ctx, in.AccountID, func(account *model.Account) error { replaceSSHHost(account, host); return nil })
		if err == nil {
			a.sshAudit(ctx, in.AccountID, host.ID, op, "saved")
		}
		return map[string]any{"host": host.Public()}, err
	}
	switch op {
	case "ssh_host_delete":
		err = a.Store.UpdateAccount(ctx, in.AccountID, func(account *model.Account) error {
			for i, h := range account.SSHHosts {
				if h.ID == host.ID {
					account.SSHHosts = append(account.SSHHosts[:i], account.SSHHosts[i+1:]...)
					return nil
				}
			}
			return store.ErrNotFound
		})
		if err == nil {
			a.sshAudit(ctx, in.AccountID, host.ID, op, "deleted")
		}
		return map[string]bool{"deleted": err == nil}, err
	case "ssh_key_generate", "ssh_key_import":
		if op == "ssh_key_generate" {
			host.PrivateKey, host.PublicKey, err = sshclient.GenerateKey()
		} else {
			host.PrivateKey, host.PublicKey, err = sshclient.ImportKey(in.PrivateKey, in.Passphrase)
		}
		if err != nil {
			a.sshAudit(ctx, in.AccountID, host.ID, op, "invalid_key")
			return nil, panel.NewError("ssh_key", err.Error())
		}
		err = a.Store.UpdateAccount(ctx, in.AccountID, func(account *model.Account) error { replaceSSHHost(account, host); return nil })
		if err == nil {
			a.sshAudit(ctx, in.AccountID, host.ID, op, "saved")
		}
		return map[string]any{"host": host.Public()}, err
	case "ssh_host_confirm":
		if host.HostKeyChanged || host.HostFingerprint != "" || host.PendingFingerprint == "" || in.Fingerprint != host.PendingFingerprint {
			return nil, panel.NewError("ssh_trust", "只能确认首次连接显示的当前指纹；指纹变化需先核查并重新添加主机")
		}
		host.HostFingerprint, host.PendingFingerprint = host.PendingFingerprint, ""
		err = a.Store.UpdateAccount(ctx, in.AccountID, func(account *model.Account) error { replaceSSHHost(account, host); return nil })
		if err == nil {
			a.sshAudit(ctx, in.AccountID, host.ID, op, "trusted")
		}
		return map[string]any{"host": host.Public()}, err
	case "ssh_test", "ssh_run":
		var fingerprint string
		var result sshclient.Result
		if op == "ssh_test" {
			fingerprint, err = sshclient.Test(ctx, host)
		} else {
			result, fingerprint, err = sshclient.Run(ctx, host, in.Command)
		}
		if errors.Is(err, sshclient.ErrUntrusted) || errors.Is(err, sshclient.ErrHostChanged) {
			changed := errors.Is(err, sshclient.ErrHostChanged)
			if fingerprint != "" {
				host.PendingFingerprint = fingerprint
				host.HostKeyChanged = changed
				if saveErr := a.Store.UpdateAccount(ctx, in.AccountID, func(account *model.Account) error { replaceSSHHost(account, host); return nil }); saveErr != nil {
					return nil, saveErr
				}
			}
			status := "untrusted"
			if changed {
				status = "changed"
			}
			a.sshAudit(ctx, in.AccountID, host.ID, op, status)
			if op == "ssh_test" {
				return map[string]any{"status": status, "fingerprint": fingerprint, "host": host.Public()}, nil
			}
			return nil, panel.NewError("ssh_trust", err.Error())
		}
		if err != nil {
			a.sshAudit(ctx, in.AccountID, host.ID, op, "failed")
			return nil, panel.NewError("ssh_request", err.Error())
		}
		if op == "ssh_test" {
			a.sshAudit(ctx, in.AccountID, host.ID, op, "connected")
			return map[string]any{"status": "connected", "fingerprint": fingerprint, "host": host.Public()}, nil
		}
		a.sshAudit(ctx, in.AccountID, host.ID, op, "exit_"+strconv.Itoa(result.ExitCode))
		return result, nil
	}
	return nil, panel.NewError("operation", "不支持此 SSH 操作")
}

func defaultSSHPort(port int) int {
	if port == 0 {
		return 22
	}
	return port
}
