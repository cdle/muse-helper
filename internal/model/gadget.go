package model

import (
	"bytes"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
)

// GadgetConfig is stored only inside the account's authenticated ciphertext.
// Pairing keeps the SDK's complete JSON so an export preserves unknown fields.
type GadgetConfig struct {
	Name            string          `json:"name"`
	Root            string          `json:"root"`
	RunAs           string          `json:"run_as"`
	Autostart       bool            `json:"autostart"`
	AllowFileRead   bool            `json:"allow_file_read"`
	AllowFileWrite  bool            `json:"allow_file_write"`
	AllowSystemRun  bool            `json:"allow_system_run"`
	AllowedCommands []string        `json:"allowed_commands"`
	Pairing         json.RawMessage `json:"pairing,omitempty"`
	Identity        json.RawMessage `json:"identity,omitempty"`
	SDKToken        string          `json:"sdk_token,omitempty"`
}

func (g GadgetConfig) Validate() error {
	if len(g.Name) > 100 || len(g.Root) > 4096 || len(g.RunAs) > 128 || len(g.SDKToken) > 4096 || len(g.AllowedCommands) > 100 {
		return errors.New("Gadget 配置长度超限")
	}
	if g.Root != "" && (!filepath.IsAbs(g.Root) || strings.ContainsRune(g.Root, 0)) {
		return errors.New("Gadget 工作目录必须为绝对路径")
	}
	for _, command := range g.AllowedCommands {
		if strings.TrimSpace(command) == "" || len(command) > 4096 || strings.ContainsRune(command, 0) {
			return errors.New("Gadget 命令白名单无效")
		}
	}
	for _, raw := range []json.RawMessage{g.Pairing, g.Identity} {
		trimmed := bytes.TrimSpace(raw)
		if len(raw) > 64<<10 || len(raw) > 0 && (!json.Valid(raw) || len(trimmed) == 0 || trimmed[0] != '{') {
			return errors.New("Gadget 配对材料必须为 JSON 对象且不超过 64 KiB")
		}
	}
	return nil
}

func (g GadgetConfig) Public() GadgetConfig {
	g.Pairing = nil
	g.Identity = nil
	g.SDKToken = ""
	return g
}

func (g GadgetConfig) ConfigOnly() GadgetConfig {
	g = g.Public()
	g.Autostart = false
	return g
}
