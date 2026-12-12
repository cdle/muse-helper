package gadget

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"muse-helper/internal/model"
	"muse-helper/internal/remote"
)

var errCredentials = errors.New("Gadget 凭据已失效")
var errUnpaired = errors.New("Gadget 已解除配对")
var errConnection = errors.New("Gadget 服务连接失败")

const refreshAge = 3 * time.Hour

type leasedVM struct {
	ID      string `json:"vm_id"`
	URL     string `json:"vm_url"`
	WSURL   string `json:"vm_ws_url"`
	Token   string `json:"vm_auth_token"`
	Default bool   `json:"default"`
}

func apiJSON(ctx context.Context, client *http.Client, method, endpoint, auth string, body any, out any) (int, error) {
	var data []byte
	var err error
	if body != nil {
		data, err = json.Marshal(body)
		if err != nil {
			return 0, errConnection
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(data))
	if err != nil {
		return 0, errConnection
	}
	req.Header.Set("Authorization", "Bearer "+auth)
	req.Header.Set("User-Agent", "muse-helper-gadget-go/phase3")
	req.Header.Set("X-API-Version", "1.0.0")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, errConnection
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode, errConnection
	}
	data, err = io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
	if err != nil || len(data) > 1<<20 || json.Unmarshal(data, out) != nil {
		return resp.StatusCode, errWire
	}
	return resp.StatusCode, nil
}

func (m *Manager) rotate(ctx context.Context, id, deviceID, api string, client *http.Client, cfg *model.GadgetConfig, item *running) error {
	var previous pairing
	if json.Unmarshal(cfg.Pairing, &previous) != nil {
		return errPairing
	}
	refresh := previous.RefreshToken[strings.LastIndex(previous.RefreshToken, ":")+1:]
	var out map[string]json.RawMessage
	status, err := apiJSON(ctx, client, "POST", api+"/device_token/refresh", "hatch_refresh:"+refresh, map[string]string{"device_id": deviceID, "sdk_token": cfg.SDKToken}, &out)
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		return errCredentials
	}
	if err != nil {
		return err
	}
	if payload, ok := out["payload"]; ok {
		if json.Unmarshal(payload, &out) != nil {
			return errWire
		}
	}
	var access, nextRefresh string
	if json.Unmarshal(out["access_token"], &access) != nil || json.Unmarshal(out["refresh_token"], &nextRefresh) != nil || access == "" || nextRefresh == "" {
		return errWire
	}
	var full map[string]json.RawMessage
	if json.Unmarshal(cfg.Pairing, &full) != nil {
		return errPairing
	}
	full["access_token"], _ = json.Marshal(access)
	full["refresh_token"], _ = json.Marshal(nextRefresh)
	full["access_token_saved_at"], _ = json.Marshal(time.Now().Unix())
	next, _ := json.Marshal(full)
	nextCfg := *cfg
	nextCfg.Pairing = next
	if err := ValidateMaterials(nextCfg); err != nil {
		return err
	}
	// Persist replacements before ever using them. An old owner cannot overwrite
	// newly imported credentials, even if its refresh HTTP call finishes late.
	if err = m.updatePairing(ctx, id, cfg.Pairing, next); err != nil {
		return err
	}
	*cfg = nextCfg
	m.event(item, "", "设备令牌已轮换并加密保存")
	return m.audit(ctx, id, "gadget_token_rotate", "saved")
}

func selectVM(vms []leasedVM, preferred string) (leasedVM, error) {
	valid := []leasedVM{}
	for _, vm := range vms {
		if vm.ID == "" {
			raw := vm.WSURL
			if raw == "" {
				raw = vm.URL
			}
			if u, err := url.Parse(raw); err == nil {
				label, _, found := strings.Cut(u.Hostname(), ".")
				if found && validVMID(label) {
					vm.ID = label
				}
			}
		}
		if validVMID(vm.ID) && vm.Token != "" && len(vm.Token) <= 16384 && !strings.ContainsAny(vm.Token, "\r\n\x00") {
			valid = append(valid, vm)
		}
	}
	for _, vm := range valid {
		if preferred != "" && vm.ID == preferred {
			return vm, nil
		}
	}
	for _, vm := range valid {
		if vm.Default {
			return vm, nil
		}
	}
	if len(valid) != 0 {
		return valid[0], nil
	}
	return leasedVM{}, errConnection
}

func validVMID(s string) bool {
	if len(s) == 0 || len(s) > 200 {
		return false
	}
	for _, b := range []byte(s) {
		if !(b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '-') {
			return false
		}
	}
	return true
}

func (m *Manager) attempt(ctx context.Context, id string, item *running) error {
	account, err := m.store.Account(ctx, id)
	if err != nil {
		return errCredentials
	}
	cfg := account.Gadget
	p, deviceID, err := materials(cfg)
	if err != nil {
		return err
	}
	api, noise := p.APIURL, "wss://hatch.metaaivm.com"
	if api == "" {
		api = "https://api.muse.ai"
	}
	if p.NoiseHost != "" {
		noise = "wss://" + p.NoiseHost
	}
	if m.opts.Mock {
		api, noise = m.opts.APIURL, m.opts.NoiseURL
	} else if !m.opts.EnableLive || m.opts.APIURL != "" || m.opts.NoiseURL != "" {
		return remote.ErrLiveDisabled
	}
	apiURL, err := allowedEndpoint(api, m.opts.Mock, false)
	if err != nil {
		return err
	}
	noiseURL, err := allowedEndpoint(noise, m.opts.Mock, true)
	if err != nil {
		return err
	}
	api = strings.TrimSuffix(apiURL.String(), "/")
	settings, err := m.store.Settings(ctx)
	if err != nil {
		return err
	}
	proxy := account.Proxy
	if account.UseDefaultProxy {
		proxy = settings.DefaultProxy
	}
	transport, err := remote.NewProxyTransport(proxy, settings.VMMode)
	if err != nil {
		return err
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if p.SavedAt <= float64(time.Now().Add(-refreshAge).Unix()) {
		if err = m.rotate(ctx, id, deviceID, api, client, &cfg, item); err != nil {
			return err
		}
		p, _, _ = materials(cfg)
	}
	var out struct {
		VMs []leasedVM `json:"vm_list"`
	}
	status, err := apiJSON(ctx, client, "GET", api+"/fetch_vms", p.AccessToken, nil, &out)
	if status == http.StatusUnauthorized {
		if err = m.rotate(ctx, id, deviceID, api, client, &cfg, item); err != nil {
			return err
		}
		p, _, _ = materials(cfg)
		status, err = apiJSON(ctx, client, "GET", api+"/fetch_vms", p.AccessToken, nil, &out)
	}
	if err != nil {
		return err
	}
	vm, err := selectVM(out.VMs, p.PreferredVM)
	if err != nil {
		return err
	}
	executor, err := NewExecutor(cfg)
	if err != nil {
		return err
	}
	defer executor.Close()
	noiseURL.Path = "/v1/noise"
	noiseURL.RawQuery = "vm_id=" + url.QueryEscape(vm.ID)
	err = m.session(ctx, client, noiseURL.String(), vm.Token, id, cfg, p, executor, item)
	if errors.Is(err, errUnpaired) {
		_ = m.store.UpdateAccount(context.WithoutCancel(ctx), id, func(a *model.Account) error {
			if !samePairing(a.Gadget.Pairing, cfg.Pairing) {
				return errCredentials
			}
			a.Gadget.Pairing, a.Gadget.Autostart = nil, false
			return nil
		})
		_ = m.audit(ctx, id, "gadget_unpaired", "cleared")
	}
	return err
}
