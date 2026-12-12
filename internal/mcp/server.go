// Package mcp implements stateless Streamable HTTP JSON responses and a stdio
// forwarding client. Credentials are validated for each request, including after import.
package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"muse-helper/internal/panel"
)

type Backend interface {
	Authenticate(context.Context, string) (panel.Principal, error)
	CallTool(context.Context, panel.Principal, string, json.RawMessage) (any, error)
}
type Server struct {
	backend Backend
	hosts   map[string]bool
	version string
}

func New(b Backend, allowedHosts []string, version string) *Server {
	s := &Server{backend: b, hosts: map[string]bool{}, version: version}
	for _, h := range allowedHosts {
		s.hosts[host(h)] = true
	}
	return s
}
func host(s string) string {
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	return strings.ToLower(strings.TrimSuffix(strings.Trim(s, "[]"), "."))
}

type request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}
type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}
type response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

func respond(w http.ResponseWriter, id json.RawMessage, result any, code int, message string) {
	if len(id) == 0 {
		id = json.RawMessage(`null`)
	}
	out := response{JSONRPC: "2.0", ID: id, Result: result}
	if code != 0 {
		out.Result = nil
		out.Error = &rpcError{code, message}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if !s.hosts[host(r.Host)] {
		http.Error(w, "host rejected", 403)
		return
	}
	if raw := r.Header.Get("Origin"); raw != "" {
		u, err := url.Parse(raw)
		if err != nil || u.User != nil || u.Host != r.Host || u.Path != "" || (u.Scheme != "http" && u.Scheme != "https") {
			http.Error(w, "origin rejected", 403)
			return
		}
	}
	if r.URL.RawQuery != "" {
		http.Error(w, "query rejected", 400)
		return
	}
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "Bearer ") {
		w.Header().Set("WWW-Authenticate", "Bearer")
		http.Error(w, "unauthorized", 401)
		return
	}
	p, err := s.backend.Authenticate(r.Context(), strings.TrimPrefix(auth, "Bearer "))
	if err != nil {
		http.Error(w, "unauthorized", 401)
		return
	}
	if r.Method != "POST" {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", 405)
		return
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" {
		http.Error(w, "application/json required", 415)
		return
	}
	accept := r.Header.Get("Accept")
	if !strings.Contains(accept, "application/json") || !strings.Contains(accept, "text/event-stream") {
		http.Error(w, "Accept must include application/json and text/event-stream", 406)
		return
	}
	if v := r.Header.Get("MCP-Protocol-Version"); v != "" && !supported(v) {
		http.Error(w, "unsupported MCP version", 400)
		return
	}
	var req request
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&req) != nil || decoder.Decode(new(any)) != io.EOF || req.JSONRPC != "2.0" || req.Method == "" {
		respond(w, nil, nil, -32700, "Invalid JSON-RPC request")
		return
	}
	if len(req.ID) == 0 {
		if req.Method == "notifications/initialized" || req.Method == "notifications/cancelled" {
			w.WriteHeader(202)
			return
		}
		w.WriteHeader(202)
		return
	}
	if string(req.ID) == "null" {
		respond(w, nil, nil, -32600, "Request id must be a string or number")
		return
	}
	var id any
	if json.Unmarshal(req.ID, &id) != nil {
		respond(w, nil, nil, -32600, "Invalid request id")
		return
	}
	switch id.(type) {
	case string, float64:
	default:
		respond(w, nil, nil, -32600, "Invalid request id")
		return
	}
	switch req.Method {
	case "initialize":
		var in struct {
			ProtocolVersion string          `json:"protocolVersion"`
			Capabilities    json.RawMessage `json:"capabilities"`
			ClientInfo      json.RawMessage `json:"clientInfo"`
		}
		if json.Unmarshal(req.Params, &in) != nil || in.ProtocolVersion == "" {
			respond(w, req.ID, nil, -32602, "protocolVersion required")
			return
		}
		v := in.ProtocolVersion
		if !supported(v) {
			v = "2025-11-25"
		}
		respond(w, req.ID, map[string]any{"protocolVersion": v, "capabilities": map[string]any{"tools": map[string]bool{"listChanged": false}}, "serverInfo": map[string]string{"name": "muse-helper", "version": s.version}}, 0, "")
	case "ping":
		respond(w, req.ID, map[string]any{}, 0, "")
	case "tools/list":
		respond(w, req.ID, map[string]any{"tools": Tools(p.Admin)}, 0, "")
	case "tools/call":
		var in struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
			Meta      json.RawMessage `json:"_meta,omitempty"`
		}
		d := json.NewDecoder(bytes.NewReader(req.Params))
		d.DisallowUnknownFields()
		if d.Decode(&in) != nil || !knownTool(in.Name, p.Admin) {
			respond(w, req.ID, nil, -32602, "Unknown tool or invalid parameters")
			return
		}
		if len(in.Arguments) == 0 {
			in.Arguments = json.RawMessage(`{}`)
		}
		out, err := s.backend.CallTool(r.Context(), p, in.Name, in.Arguments)
		if err != nil {
			message := "操作失败，请检查参数、账号、代理和权限"
			var client *panel.ClientError
			if errors.As(err, &client) {
				message = client.Message
			}
			respond(w, req.ID, map[string]any{"isError": true, "content": []any{map[string]string{"type": "text", "text": message}}}, 0, "")
			return
		}
		b, err := json.Marshal(out)
		if err != nil {
			respond(w, req.ID, nil, -32603, "Result encoding failed")
			return
		}
		respond(w, req.ID, map[string]any{"content": []any{map[string]string{"type": "text", "text": string(b)}}, "isError": false}, 0, "")
	default:
		respond(w, req.ID, nil, -32601, "Method not found")
	}
}
func supported(v string) bool { return v == "2025-11-25" || v == "2025-06-18" || v == "2025-03-26" }

type Tool struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema map[string]any  `json:"inputSchema"`
	Annotations map[string]bool `json:"annotations"`
}

func Tools(admin bool) []Tool {
	str := func() map[string]string { return map[string]string{"type": "string"} }
	out := []Tool{}
	add := func(name, description string, properties map[string]any, required []string, read bool) {
		schema := map[string]any{"type": "object", "properties": properties, "additionalProperties": false}
		if len(required) > 0 {
			schema["required"] = required
		}
		out = append(out, Tool{name, description, schema, map[string]bool{"readOnlyHint": read, "destructiveHint": !read, "openWorldHint": !read}})
	}
	add("list_accounts", "列出授权账号（联系信息打码）", map[string]any{}, nil, true)
	for _, name := range []string{"gadget_status", "gadget_start", "gadget_stop"} {
		add(name, "查询或启停授权账号的 Home Link Gadget；不能经 MCP 更改凭据或执行权限", map[string]any{"account_id": str()}, []string{"account_id"}, name == "gadget_status")
	}
	add("ssh_hosts", "列出授权账号的 SSH 主机、公钥和指纹状态，不返回私钥", map[string]any{"account_id": str()}, []string{"account_id"}, true)
	add("ssh_test", "测试授权账号的 SSH 连接；首次指纹只能在管理员面板确认", map[string]any{"account_id": str(), "host_id": str()}, []string{"account_id", "host_id"}, false)
	add("ssh_run", "按主机已保存的命令策略运行一条有超时和输出上限的命令", map[string]any{"account_id": str(), "host_id": str(), "command": str()}, []string{"account_id", "host_id", "command"}, false)
	for _, n := range []string{"get_status", "list_pending", "list_audit"} {
		properties := map[string]any{"account_id": str()}
		if n == "list_audit" {
			properties["limit"] = map[string]any{"type": "integer", "minimum": 1, "maximum": 1000}
		}
		add(n, "查询授权账号状态、待批或审计", properties, nil, true)
	}
	add("set_auto_approve", "调整账号或 VM 开关；全局总开关仅可在管理员面板开启", map[string]any{"account_id": str(), "vm_id": str(), "enabled": map[string]string{"type": "boolean"}, "mode": map[string]any{"type": "string", "enum": []string{"off", "observe", "whitelist", "network"}}, "decision": map[string]any{"type": "string", "enum": []string{"allow_once", "allow_always"}}}, []string{"account_id", "enabled"}, false)
	array := map[string]any{"type": "array", "items": str()}
	add("set_policy", "设置 network 策略；未知类型及 checkout 不可自动批准", map[string]any{"account_id": str(), "mode": map[string]any{"type": "string", "enum": []string{"off", "observe", "whitelist", "network"}}, "decision": map[string]any{"type": "string", "enum": []string{"allow_once", "allow_always"}}, "types": map[string]any{"type": "array", "items": map[string]any{"type": "string", "enum": []string{"network"}}}, "allow_domains": array, "deny_domains": array, "poll_seconds": map[string]any{"type": "integer", "minimum": 1, "maximum": 3600}}, []string{"account_id"}, false)
	add("set_proxy", "设置非敏感代理配置，返回面板链接补录密码", map[string]any{"account_id": str(), "proxy_mode": map[string]any{"type": "string", "enum": []string{"direct", "http", "https", "socks5"}}, "address": str(), "username": str(), "use_default_proxy": map[string]string{"type": "boolean"}}, []string{"account_id", "proxy_mode"}, false)
	add("test_proxy", "检查代理可达性与出口 IP", map[string]any{"account_id": str()}, []string{"account_id"}, true)
	for _, n := range []string{"approve_once", "deny"} {
		add(n, "选择服务端实际提供的选项，回读确认结果", map[string]any{"account_id": str(), "vm_id": str(), "approval_id": str(), "option_id": str()}, []string{"account_id", "vm_id", "approval_id"}, false)
	}
	add("create_login_link", "生成十分钟有效的一次性账号面板链接，用户在面板输入密钥", map[string]any{"account_id": str()}, []string{"account_id"}, false)
	if admin {
		add("pause_all", "关闭全局自动审批", map[string]any{}, nil, false)
	}
	return out
}
func knownTool(name string, admin bool) bool {
	for _, t := range Tools(admin) {
		if t.Name == name {
			return true
		}
	}
	return false
}

// ForwardStdio keeps a single authoritative service/worker process. Each input
// line is forwarded with the same scoped token; stdout contains only JSON-RPC.
func ForwardStdio(ctx context.Context, in io.Reader, out io.Writer, endpoint, token string) error {
	u, err := url.Parse(endpoint)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Scheme != "http" && u.Scheme != "https") {
		return errors.New("MCP URL 无效")
	}
	ip := net.ParseIP(u.Hostname())
	if u.Hostname() != "localhost" && (ip == nil || !ip.IsLoopback() && !ip.IsPrivate()) {
		return errors.New("MCP URL 必须使用 localhost、局域网或 mesh 的明确地址")
	}
	client := &http.Client{Timeout: 90 * time.Second, Transport: &http.Transport{Proxy: nil}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	reader := newLineReader(in)
	for {
		line, err := reader()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var m request
		if json.Unmarshal(line, &m) != nil {
			return errors.New("stdio JSON 无效")
		}
		req, err := http.NewRequestWithContext(ctx, "POST", endpoint, bytes.NewReader(line))
		if err != nil {
			return errors.New("MCP 请求无效")
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		if m.Method != "initialize" {
			req.Header.Set("MCP-Protocol-Version", "2025-11-25")
		}
		resp, err := client.Do(req)
		if err != nil {
			return errors.New("无法连接 muse-helper MCP 服务")
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		resp.Body.Close()
		if err != nil {
			return errors.New("MCP 响应读取失败")
		}
		if resp.StatusCode == 202 {
			continue
		}
		if resp.StatusCode != 200 {
			return fmt.Errorf("MCP HTTP 状态 %d", resp.StatusCode)
		}
		if !json.Valid(b) {
			return errors.New("MCP 响应不是 JSON")
		}
		if _, err = out.Write(append(bytes.TrimSpace(b), '\n')); err != nil {
			return err
		}
	}
}
