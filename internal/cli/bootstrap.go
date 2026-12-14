package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"muse-helper/internal/app"
	"muse-helper/internal/model"
	"muse-helper/internal/store"
)

type bootstrapResult struct {
	AccountID string `json:"account_id"`
	LoginURL  string `json:"login_url"`
	ExpiresIn int    `json:"expires_in"`
}

func runBootstrap(args []string, out, stderr io.Writer) error {
	f := flag.NewFlagSet("bootstrap", flag.ContinueOnError)
	f.SetOutput(stderr)
	dataDir := f.String("data-dir", "./state", "已初始化管理员的面板数据目录，离线使用")
	name := f.String("name", "", "新账号显示名称，已有账号保留原名称")
	contact := f.String("contact", "", "登录邮箱或手机号")
	proxyURL := f.String("proxy-url", "", "direct 或非回环 http/https/socks5 URL，省略则沿用已有代理或面板默认代理")
	publicURL := f.String("public-url", "", "用于生成一次性登录链接的面板 http/https 地址")
	tokenFile := f.String("token-file", "", "管理员 MCP 令牌输出文件（0600）")
	rotate := f.Bool("rotate", false, "轮换已有管理员 MCP 令牌")
	if err := parse(f, args); err != nil {
		return err
	}
	if strings.TrimSpace(*dataDir) == "" {
		return errors.New("数据目录不能为空")
	}
	if strings.TrimSpace(*name) == "" {
		return errors.New("需提供 --name")
	}
	want := strings.ToLower(strings.TrimSpace(*contact))
	if want == "" {
		return errors.New("需提供 --contact")
	}
	if len(want) > 320 {
		return errors.New("登录标识过长")
	}
	if strings.TrimSpace(*tokenFile) == "" {
		return errors.New("需提供 --token-file")
	}
	base, err := url.Parse(*publicURL)
	if err != nil || base.Hostname() == "" || base.User != nil || strings.ContainsAny(*publicURL, "?#") || (base.EscapedPath() != "" && base.EscapedPath() != "/") || (base.Scheme != "http" && base.Scheme != "https") {
		return errors.New("--public-url 必须为面板的 http/https 根地址")
	}
	if port, err := strconv.ParseUint(base.Port(), 10, 16); strings.HasSuffix(base.Host, ":") || (base.Port() != "" && (err != nil || port == 0)) {
		return errors.New("--public-url 端口无效")
	}
	proxy, useDefault, err := parseBootstrapProxy(*proxyURL)
	if err != nil {
		return err
	}
	s, err := store.Open(*dataDir)
	if err != nil {
		return err
	}
	defer s.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if admin, err := s.HasAdmin(ctx); err != nil {
		return err
	} else if !admin {
		return errors.New("面板管理员尚未设置；请先在面板完成首次设置，本命令不会设置或重置管理员密码")
	}
	a := app.New(s, app.Options{PublicURL: base.String()})
	defer a.Close()
	previous, err := bootstrapToken(ctx, a, *tokenFile)
	if err != nil {
		return err
	}
	settings, err := s.Settings(ctx)
	if err != nil {
		return err
	}
	if settings.GlobalAutoApprove {
		settings.GlobalAutoApprove = false
		if err := s.SaveSettings(ctx, settings); err != nil {
			return err
		}
	}

	accounts, err := s.Accounts(ctx)
	if err != nil {
		return err
	}
	var account model.Account
	found := false
	for _, v := range accounts {
		if strings.EqualFold(strings.TrimSpace(v.Contact), want) {
			if found {
				return errors.New("多个账号使用同一登录标识，请先在面板确认账号")
			}
			account, found = v, true
		}
	}
	if found {
		needsUpdate := account.Policy.Mode != "observe" || account.AutoApprove
		for _, vm := range account.VMs {
			needsUpdate = needsUpdate || vm.AutoApprove
		}
		needsUpdate = needsUpdate || (*proxyURL != "" && (account.UseDefaultProxy != useDefault || account.Proxy != proxy))
		if needsUpdate {
			if err := s.UpdateAccount(ctx, account.ID, func(v *model.Account) error {
				if *proxyURL != "" {
					v.UseDefaultProxy = useDefault
					v.Proxy = proxy
				}
				v.Policy.Mode = "observe"
				v.AutoApprove = false
				for i := range v.VMs {
					v.VMs[i].AutoApprove = false
				}
				return nil
			}); err != nil {
				return err
			}
		}
	} else {
		id, err := store.RandomID()
		if err != nil {
			return err
		}
		account = model.Account{ID: id, Alias: strings.TrimSpace(*name), Contact: want, Enabled: true, AutoApprove: false, UseDefaultProxy: useDefault, Proxy: proxy, Policy: model.DefaultPolicy(), VMs: []model.VM{}}
		if err := s.SaveAccount(ctx, account); err != nil {
			return err
		}
	}

	if previous == "" || *rotate {
		if err := issueBootstrapToken(ctx, a, *tokenFile, previous); err != nil {
			return err
		}
	}
	link, err := a.LoginURL(ctx, account.ID)
	if err != nil {
		return err
	}
	result := bootstrapResult{AccountID: account.ID, LoginURL: link, ExpiresIn: int(app.LoginLinkTTL / time.Second)}
	return json.NewEncoder(out).Encode(result)
}

func parseBootstrapProxy(input string) (model.Proxy, bool, error) {
	if input == "" {
		return model.Proxy{}, true, nil
	}
	if input == "direct" {
		return model.Proxy{Mode: "direct"}, false, nil
	}
	u, err := url.Parse(input)
	if err != nil || strings.ContainsAny(input, "?#") || (u.EscapedPath() != "" && u.EscapedPath() != "/") {
		return model.Proxy{}, false, errors.New("代理 URL 无效")
	}
	mode := strings.ToLower(u.Scheme)
	if mode != "http" && mode != "https" && mode != "socks5" {
		return model.Proxy{}, false, errors.New("代理 URL 只支持 http、https 或 socks5")
	}
	host := u.Hostname()
	port := u.Port()
	portNumber, err := strconv.ParseUint(port, 10, 16)
	if host == "" || err != nil || portNumber == 0 {
		return model.Proxy{}, false, errors.New("代理 URL 必须包含主机和端口")
	}
	proxy := model.Proxy{Mode: mode, Address: net.JoinHostPort(host, port)}
	if u.User != nil {
		proxy.Username = u.User.Username()
		proxy.Password, _ = u.User.Password()
	}
	if err := proxy.Validate(false); err != nil {
		return model.Proxy{}, false, err
	}
	if model.IsLoopbackHost(host) {
		return model.Proxy{}, false, errors.New("bootstrap 代理不能使用回环地址")
	}
	return proxy, false, nil
}

func bootstrapToken(ctx context.Context, a *app.App, path string) (string, error) {
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return "", nil
	} else if err != nil {
		return "", errors.New("无法检查令牌文件")
	}
	token, err := readSecret(path)
	if err != nil {
		return "", err
	}
	principal, err := a.Authenticate(ctx, token)
	if err != nil || !principal.Admin {
		return "", errors.New("令牌文件不是本面板的有效管理员 MCP 令牌，请检查文件或指定新路径")
	}
	return token, nil
}

func issueBootstrapToken(ctx context.Context, a *app.App, path, previous string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return errors.New("无法创建令牌文件目录")
	}
	token, err := a.CreateToken(ctx, "")
	if err != nil {
		return err
	}
	if err := writeTokenFile(path, token, previous); err != nil {
		return errors.Join(err, a.RevokeToken(context.WithoutCancel(ctx), token))
	}
	if previous != "" {
		if err := a.RevokeToken(context.WithoutCancel(ctx), previous); err != nil {
			return errors.New("新令牌已写入，但旧令牌撤销失败")
		}
	}
	return nil
}

func writeTokenFile(path, token, previous string) error {
	var f *os.File
	var err error
	if previous == "" {
		f, err = os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	} else {
		f, err = os.CreateTemp(filepath.Dir(path), ".mcp-token-*")
	}
	if err != nil {
		return errors.New("无法创建令牌文件")
	}
	if err = f.Chmod(0600); err == nil {
		// Some SMB mounts report an extra owner execute bit even after chmod.
		var info os.FileInfo
		info, err = f.Stat()
		if err == nil && (!info.Mode().IsRegular() || (runtime.GOOS != "windows" && info.Mode().Perm()&0677 != 0600)) {
			err = errors.New("令牌文件必须仅限所有者读写")
		}
	}
	if err != nil {
		f.Close()
		os.Remove(f.Name())
		return errors.New("无法设置令牌文件权限")
	}
	_, err = f.WriteString(token + "\n")
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		os.Remove(f.Name())
		return errors.New("无法写入令牌文件")
	}
	if previous != "" {
		defer os.Remove(f.Name())
		current, err := readSecret(path)
		if err != nil || current != previous {
			return errors.New("原令牌文件已变化，取消轮换")
		}
		if err := os.Rename(f.Name(), path); err != nil {
			return errors.New("无法替换令牌文件")
		}
	}
	return nil
}
