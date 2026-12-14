// Package cli provides the single-binary management commands.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"muse-helper/internal/app"
	"muse-helper/internal/bundle"
	"muse-helper/internal/fsutil"
	"muse-helper/internal/gadget"
	"muse-helper/internal/mcp"
	"muse-helper/internal/model"
	"muse-helper/internal/panel"
	"muse-helper/internal/remote"
	"muse-helper/internal/store"
)

func Run(args []string, version string, out, stderr io.Writer) error {
	if len(args) == 1 && args[0] == "gadget-exec" {
		return gadget.RunChild(os.Stdin, out)
	}
	command := "serve"
	if len(args) > 0 {
		command = args[0]
		args = args[1:]
	}
	if command == "version" {
		fmt.Fprintln(out, "muse-helper", version)
		return nil
	}
	if command == "help" || command == "--help" || command == "-h" {
		fmt.Fprintln(out, "muse-helper: serve / bootstrap / import / export / doctor / mcp-stdio / version\n各命令可加 --help 查看参数。")
		return nil
	}
	f := flag.NewFlagSet(command, flag.ContinueOnError)
	f.SetOutput(stderr)
	dataDir := f.String("data-dir", "./state", "持久数据目录")
	switch command {
	case "serve":
		listen := f.String("listen", "127.0.0.1:8787", "明确的 localhost/LAN/mesh 监听地址")
		publicURL := f.String("public-url", "", "用户访问面板的 URL（用于生成登录链接）")
		noOpen := f.Bool("no-open", false, "不自动打开浏览器")
		vmMode := f.Bool("vm-mode", false, "要求账号使用外部可达代理")
		live := f.Bool("enable-live", false, "显式启用已验收真实协议")
		profile := f.String("profile", "", "Muse 验收的协议配置文件")
		mock := f.Bool("mock", false, "仅连接 127.0.0.1 本地 mock 端点")
		base := f.String("base-url", "", "登录和会话 API 端点")
		gateway := f.String("gateway-url", "", "Noise WebSocket 端点")
		ipURL := f.String("ip-url", "", "代理出口 IP 测试端点")
		gadgetAPI := f.String("gadget-api-url", "", "仅 mock：本地 Gadget API 根地址")
		gadgetNoise := f.String("gadget-noise-url", "", "仅 mock：本地 Gadget Noise 根地址")
		if err := parse(f, args); err != nil {
			return err
		}
		if err := panel.ValidateListenAddress(*listen); err != nil {
			return err
		}
		public := *publicURL
		if public == "" {
			public = "http://" + *listen
		}
		u, err := url.Parse(public)
		if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") || (u.Scheme != "http" && u.Scheme != "https") {
			return errors.New("public-url 必须为明确的面板 http/https 地址")
		}
		if err = panel.ValidateListenAddress(net.JoinHostPort(u.Hostname(), "8787")); err != nil {
			return err
		}
		s, err := store.Open(*dataDir)
		if err != nil {
			return err
		}
		defer s.Close()
		if *vmMode {
			settings, err := s.Settings(context.Background())
			if err != nil {
				return err
			}
			settings.VMMode = true
			if err = s.SaveSettings(context.Background(), settings); err != nil {
				return err
			}
		}
		if !*mock && (*gadgetAPI != "" || *gadgetNoise != "") {
			return errors.New("自定义 Gadget 地址仅可用于回环 mock 模式")
		}
		a := app.New(s, app.Options{PublicURL: strings.TrimSuffix(public, "/"), Gadget: gadget.Options{APIURL: *gadgetAPI, NoiseURL: *gadgetNoise}, Remote: remote.Config{Mock: *mock, EnableLive: *live, ProfileFile: *profile, BaseURL: *base, GatewayURL: *gateway, IPURL: *ipURL}})
		host, _, _ := net.SplitHostPort(*listen)
		allowed := []string{host, u.Hostname()}
		if host == "localhost" || net.ParseIP(host).IsLoopback() {
			allowed = append(allowed, "localhost", "127.0.0.1", "::1")
		}
		p, err := panel.New(a, panel.Options{AllowedHosts: allowed, SecureCookie: u.Scheme == "https"})
		if err != nil {
			return err
		}
		mux := http.NewServeMux()
		mux.Handle("/mcp", mcp.New(a, allowed, version))
		mux.Handle("/", p)
		listener, err := net.Listen("tcp", *listen)
		if err != nil {
			return errors.New("无法监听面板地址，请检查地址或端口占用")
		}
		server := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 45 * time.Second, WriteTimeout: 150 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16384}
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer cancel()
		a.Start(ctx)
		defer a.Close()
		fmt.Fprintln(out, "muse-helper", version, "面板：", public)
		if !*live && !*mock {
			fmt.Fprintln(out, "真实连接尚未启用；请先在面板配置，待协议验收后启用。")
		}
		if !*noOpen {
			openBrowser(public)
		}
		done := make(chan error, 1)
		go func() { done <- server.Serve(listener) }()
		select {
		case err = <-done:
			if errors.Is(err, http.ErrServerClosed) {
				return nil
			}
			return err
		case <-ctx.Done():
			shutdown, c := context.WithTimeout(context.Background(), 10*time.Second)
			defer c()
			return server.Shutdown(shutdown)
		}
	case "import", "export":
		file := f.String("in", "", "导入 bundle 文件")
		output := f.String("out", "", "导出 bundle 文件")
		passFile := f.String("passphrase-file", "", "权限 0600 的口令文件")
		mode := f.String("mode", "full", "full 完整迁移 / config 仅配置")
		vm := f.Bool("vm-mode", false, "导入到 Muse VM（校验外部代理）")
		if err := parse(f, args); err != nil {
			return err
		}
		pass, err := readSecret(*passFile)
		if err != nil {
			return err
		}
		s, err := store.Open(*dataDir)
		if err != nil {
			return err
		}
		defer s.Close()
		if command == "export" {
			if *output == "" {
				return errors.New("export 需指定 --out")
			}
			data, err := bundle.Export(context.Background(), s, *mode, pass)
			if err != nil {
				return err
			}
			if err = writeNew(*output, data); err != nil {
				return err
			}
			fmt.Fprintln(out, app.DeploymentInstructions(filepath.Base(*output)))
			return nil
		}
		if *file == "" {
			return errors.New("import 需指定 --in")
		}
		data, err := readLimited(*file, 16<<20)
		if err != nil {
			return err
		}
		result, err := bundle.Import(context.Background(), s, data, pass, *vm)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(result)
	case "doctor":
		vm := f.Bool("vm-mode", false, "按 Muse VM 规则检查代理")
		if err := parse(f, args); err != nil {
			return err
		}
		s, err := store.Open(*dataDir)
		if err != nil {
			return err
		}
		defer s.Close()
		return doctor(context.Background(), s, *vm, out)
	case "mcp-stdio":
		endpoint := f.String("url", "http://127.0.0.1:8787/mcp", "已运行的 muse-helper MCP URL")
		tokenFile := f.String("token-file", "", "权限 0600 的 MCP 令牌文件")
		if err := parse(f, args); err != nil {
			return err
		}
		token, err := readSecret(*tokenFile)
		if err != nil {
			return err
		}
		return mcp.ForwardStdio(context.Background(), os.Stdin, out, *endpoint, token)
	case "bootstrap":
		return runBootstrap(args, out, stderr)
	default:
		return errors.New("未知命令；运行 muse-helper help")
	}
}
func parse(f *flag.FlagSet, args []string) error {
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 {
		return errors.New("不接受位置参数")
	}
	return nil
}
func readLimited(path string, max int64) ([]byte, error) {
	f, err := fsutil.OpenRegular(path)
	if err != nil {
		return nil, errors.New("无法读取文件")
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil || int64(len(b)) > max {
		return nil, errors.New("文件过大或无法读取")
	}
	return b, nil
}
func readSecret(path string) (string, error) {
	if path == "" {
		return "", errors.New("需提供权限 0600 的密钥文件")
	}
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() {
		return "", errors.New("密钥文件无效")
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm()&0077 != 0 {
		return "", errors.New("密钥文件权限必须为 0600")
	}
	b, err := readLimited(path, 16384)
	if err != nil {
		return "", err
	}
	v := strings.TrimRight(string(b), "\r\n")
	clear(b)
	if len(v) == 0 {
		return "", errors.New("密钥文件内容不能为空")
	}
	return v, nil
}
func writeNew(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return errors.New("无法创建输出文件（不会覆盖现有文件）")
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	return err
}
func openBrowser(address string) {
	var command string
	var args []string
	switch runtime.GOOS {
	case "darwin":
		command = "open"
		args = []string{address}
	case "windows":
		command = "rundll32"
		args = []string{"url.dll,FileProtocolHandler", address}
	default:
		command = "xdg-open"
		args = []string{address}
	}
	cmd := exec.Command(command, args...)
	if cmd.Start() == nil {
		go cmd.Wait()
	}
}
func doctor(ctx context.Context, s *store.Store, vm bool, out io.Writer) error {
	accounts, err := s.Accounts(ctx)
	if err != nil {
		return err
	}
	settings, err := s.Settings(ctx)
	if err != nil {
		return err
	}
	admin, err := s.HasAdmin(ctx)
	if err != nil {
		return err
	}
	type item struct {
		ID             string    `json:"id"`
		Contact        string    `json:"contact"`
		SessionPresent bool      `json:"session_present"`
		SessionExpires time.Time `json:"session_expires"`
		VMs            int       `json:"vms"`
		ProxyValid     bool      `json:"proxy_valid"`
	}
	result := struct {
		Schema          int      `json:"schema"`
		DataDir         string   `json:"data_dir"`
		AdminConfigured bool     `json:"admin_configured"`
		GlobalAuto      bool     `json:"global_auto_approve"`
		VMMode          bool     `json:"vm_mode"`
		Accounts        []item   `json:"accounts"`
		Warnings        []string `json:"warnings"`
	}{Schema: model.SchemaVersion, DataDir: s.Dir(), AdminConfigured: admin, GlobalAuto: settings.GlobalAutoApprove, VMMode: vm || settings.VMMode, Accounts: []item{}, Warnings: []string{"doctor 为离线持久化自检；连接、代理出口和自连接放行状态请在面板或 MCP get_status 检查"}}
	for _, a := range accounts {
		p := a.Proxy
		if a.UseDefaultProxy {
			p = settings.DefaultProxy
		}
		valid := p.Validate(result.VMMode) == nil
		result.Accounts = append(result.Accounts, item{a.ID, model.MaskContact(a.Contact), a.Session != "", a.SessionExpires, len(a.VMs), valid})
		if !valid {
			result.Warnings = append(result.Warnings, "账号 "+a.ID+" 需更改代理")
		}
	}
	e := json.NewEncoder(out)
	e.SetIndent("", "  ")
	return e.Encode(result)
}
