package app

import (
	"context"
	"encoding/json"
	"errors"

	"muse-helper/internal/gadget"
	"muse-helper/internal/model"
	"muse-helper/internal/panel"
)

type gadgetInput struct {
	AccountID string             `json:"account_id"`
	Config    model.GadgetConfig `json:"config"`
	Pairing   json.RawMessage    `json:"pairing"`
	Identity  json.RawMessage    `json:"identity"`
	SDKToken  string             `json:"sdk_token"`
}

func publicGadget(g model.GadgetConfig) map[string]any {
	return map[string]any{"name": g.Name, "root": g.Root, "run_as": g.RunAs, "autostart": g.Autostart, "allow_file_read": g.AllowFileRead, "allow_file_write": g.AllowFileWrite, "allow_system_run": g.AllowSystemRun, "allowed_commands": g.AllowedCommands, "has_pairing": len(g.Pairing) > 0, "has_identity": len(g.Identity) > 0, "has_sdk_token": g.SDKToken != "", "run_as_supported": gadget.RunAsSupported()}
}

func (a *App) gadgetOperation(ctx context.Context, p panel.Principal, op string, raw json.RawMessage) (any, error) {
	var in gadgetInput
	if err := decode(raw, &in); err != nil {
		return nil, err
	}
	if err := allowed(p, in.AccountID); err != nil {
		return nil, err
	}
	if op != "gadget_status" && op != "gadget_start" && op != "gadget_stop" {
		if err := requireAdmin(p); err != nil {
			return nil, err
		}
	}
	account, err := a.Store.Account(ctx, in.AccountID)
	if err != nil {
		return nil, err
	}
	switch op {
	case "gadget_get":
		return map[string]any{"config": publicGadget(account.Gadget), "status": a.Gadgets.Status(in.AccountID)}, nil
	case "gadget_status":
		return a.Gadgets.Status(in.AccountID), nil
	case "gadget_start":
		err = a.Gadgets.Start(ctx, in.AccountID)
		return a.Gadgets.Status(in.AccountID), safe(err)
	case "gadget_stop":
		a.Gadgets.Stop(in.AccountID)
		a.record(ctx, in.AccountID, "gadget_stop", "requested")
		return a.Gadgets.Status(in.AccountID), nil
	case "gadget_export":
		if len(account.Gadget.Pairing) == 0 {
			return nil, errors.New("尚未导入 Gadget 配对材料")
		}
		if err = a.Store.AppendAudit(ctx, model.Audit{AccountID: in.AccountID, Type: "gadget", Action: "gadget_export", Result: "exported"}); err != nil {
			return nil, err
		}
		return map[string]any{"pairing": account.Gadget.Pairing}, nil
	case "gadget_save", "gadget_import":
		if err := a.Store.AppendAudit(ctx, model.Audit{AccountID: in.AccountID, Type: "gadget", Action: op, Result: "requested"}); err != nil {
			return nil, err
		}
		err = a.Gadgets.Edit(ctx, in.AccountID, func() error {
			return a.Store.UpdateAccount(ctx, in.AccountID, func(v *model.Account) error {
				cfg := v.Gadget
				if op == "gadget_save" {
					if len(in.Config.Pairing) > 0 || len(in.Config.Identity) > 0 || in.Config.SDKToken != "" {
						return errors.New("配对材料请使用单独的导入操作")
					}
					in.Config.Pairing, in.Config.Identity, in.Config.SDKToken = cfg.Pairing, cfg.Identity, cfg.SDKToken
					cfg = in.Config
					if err := cfg.Validate(); err != nil {
						return err
					}
					if _, err := gadget.NewExecutor(cfg); err != nil {
						return err
					}
				} else {
					if len(in.Pairing) == 0 && len(in.Identity) == 0 && in.SDKToken == "" {
						return errors.New("请提供配对材料或 SDK token")
					}
					if len(in.Pairing) > 0 {
						cfg.Pairing = in.Pairing
					}
					if len(in.Identity) > 0 {
						cfg.Identity = in.Identity
					}
					if in.SDKToken != "" {
						cfg.SDKToken = in.SDKToken
					}
					if err := gadget.ValidateMaterials(cfg); err != nil {
						return err
					}
				}
				v.Gadget = cfg
				return nil
			})
		})
		if err != nil {
			return nil, err
		}
		a.record(ctx, in.AccountID, op, "saved")
		account, err = a.Store.Account(ctx, in.AccountID)
		return map[string]any{"config": publicGadget(account.Gadget), "status": a.Gadgets.Status(in.AccountID)}, err
	}
	return nil, panel.NewError("operation", "不支持此 Gadget 操作")
}
