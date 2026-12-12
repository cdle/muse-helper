package app

import (
	"context"
	"encoding/json"
	"errors"

	"muse-helper/internal/model"
	"muse-helper/internal/panel"
)

// CallTool exposes only documented non-secret arguments; unknown fields fail.
func (a *App) CallTool(ctx context.Context, p panel.Principal, name string, raw json.RawMessage) (any, error) {
	var in struct {
		AccountID       string   `json:"account_id"`
		VMID            string   `json:"vm_id"`
		ApprovalID      string   `json:"approval_id"`
		OptionID        string   `json:"option_id"`
		Enabled         *bool    `json:"enabled"`
		Mode            string   `json:"mode"`
		Decision        string   `json:"decision"`
		Types           []string `json:"types"`
		AllowDomains    []string `json:"allow_domains"`
		DenyDomains     []string `json:"deny_domains"`
		PollSeconds     *int     `json:"poll_seconds"`
		ProxyMode       string   `json:"proxy_mode"`
		Address         string   `json:"address"`
		Username        string   `json:"username"`
		UseDefaultProxy bool     `json:"use_default_proxy"`
		Limit           int      `json:"limit"`
		HostID          string   `json:"host_id"`
		Command         string   `json:"command"`
	}
	if err := decode(raw, &in); err != nil {
		return nil, err
	}
	if !p.Admin {
		if in.AccountID == "" {
			in.AccountID = p.AccountID
		}
		if err := allowed(p, in.AccountID); err != nil {
			return nil, err
		}
	}
	switch name {
	case "gadget_status", "gadget_start", "gadget_stop", "ssh_hosts", "ssh_test", "ssh_run":
		if in.AccountID == "" {
			return nil, errors.New("需指定账号")
		}
		args := map[string]string{"account_id": in.AccountID}
		if name == "ssh_test" || name == "ssh_run" {
			args["host_id"] = in.HostID
		}
		if name == "ssh_run" {
			args["command"] = in.Command
		}
		encoded, _ := json.Marshal(args)
		return a.Handle(ctx, p, name, encoded)
	case "list_accounts":
		accounts, err := a.Store.Accounts(ctx)
		if err != nil {
			return nil, err
		}
		out := []model.Account{}
		for _, v := range accounts {
			if p.Admin || v.ID == p.AccountID {
				out = append(out, v.Public())
			}
		}
		return out, nil
	case "get_status":
		s, err := a.Store.Settings(ctx)
		if err != nil {
			return nil, err
		}
		return map[string]any{"global_auto_approve": s.GlobalAutoApprove, "vm_mode": s.VMMode, "workers": a.Engine.Statuses(in.AccountID), "mock": a.opts.Remote.Mock, "live_enabled": a.opts.Remote.EnableLive}, nil
	case "list_pending":
		return a.Engine.Pending(in.AccountID), nil
	case "list_audit":
		return a.Store.Audits(ctx, in.AccountID, in.Limit)
	case "pause_all":
		return a.Handle(ctx, p, "pause_all", json.RawMessage(`{}`))
	case "create_login_link":
		if in.AccountID == "" {
			return nil, errors.New("需指定账号")
		}
		return a.loginLink(ctx, in.AccountID)
	case "test_proxy":
		b, _ := json.Marshal(map[string]string{"account_id": in.AccountID})
		return a.Handle(ctx, p, "proxy_test", b)
	case "approve_once", "deny":
		if in.AccountID == "" || in.VMID == "" || in.ApprovalID == "" {
			return nil, errors.New("需指定账号、VM 和审批标识")
		}
		decision := "allow_once"
		if name == "deny" {
			decision = "deny"
		}
		err := a.Engine.Manual(ctx, in.AccountID, in.VMID, in.ApprovalID, decision, in.OptionID)
		return map[string]bool{"confirmed": err == nil}, safe(err)
	case "set_auto_approve", "set_policy":
		if in.AccountID == "" {
			return nil, errors.New("需指定账号")
		}
		err := a.Engine.Edit(func() error {
			return a.Store.UpdateAccount(ctx, in.AccountID, func(v *model.Account) error {
				if name == "set_auto_approve" {
					if in.Enabled == nil {
						return errors.New("需明确指定 enabled")
					}
					if in.VMID == "" {
						v.AutoApprove = *in.Enabled
					} else {
						found := false
						for i := range v.VMs {
							if v.VMs[i].ID == in.VMID {
								v.VMs[i].AutoApprove = *in.Enabled
								found = true
							}
						}
						if !found {
							return errors.New("VM 不属于指定账号")
						}
					}
				}
				if in.Mode != "" {
					v.Policy.Mode = in.Mode
				}
				if in.Decision != "" {
					v.Policy.Decision = in.Decision
				}
				if in.Types != nil {
					v.Policy.Types = in.Types
				}
				if in.AllowDomains != nil {
					v.Policy.AllowDomains = in.AllowDomains
				}
				if in.DenyDomains != nil {
					v.Policy.DenyDomains = in.DenyDomains
				}
				if in.PollSeconds != nil {
					v.Policy.PollSeconds = *in.PollSeconds
				}
				return v.Policy.Validate()
			})
		})
		if err == nil {
			a.Engine.Invalidate(in.AccountID)
			a.record(ctx, in.AccountID, name, "saved")
		}
		return map[string]bool{"saved": err == nil}, err
	case "set_proxy":
		if in.AccountID == "" {
			return nil, errors.New("需指定账号")
		}
		err := a.Gadgets.Edit(ctx, in.AccountID, func() error {
			return a.Engine.Edit(func() error {
				return a.Store.UpdateAccount(ctx, in.AccountID, func(v *model.Account) error {
					v.UseDefaultProxy = in.UseDefaultProxy
					v.Proxy.Mode = in.ProxyMode
					v.Proxy.Address = in.Address
					v.Proxy.Username = in.Username
					return v.Proxy.Validate(false)
				})
			})
		})
		if err != nil {
			return nil, err
		}
		a.Engine.Invalidate(in.AccountID)
		a.record(ctx, in.AccountID, "set_proxy", "saved")
		return a.loginLink(ctx, in.AccountID)
	default:
		return nil, errors.New("未知 MCP 工具")
	}
}
