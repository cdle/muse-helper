package remote

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	xproxy "golang.org/x/net/proxy"
	"muse-helper/internal/model"
)

type dialFunc func(context.Context, string, string) (net.Conn, error)

func (f dialFunc) DialContext(c context.Context, n, a string) (net.Conn, error) { return f(c, n, a) }
func (f dialFunc) Dial(n, a string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	return f(ctx, n, a)
}

func proxyTransport(cfg Config, p model.Proxy) (*http.Transport, error) {
	if err := p.Validate(cfg.VMMode); err != nil {
		return nil, err
	}
	if p.Mode != "" && p.Mode != "direct" && !validPort(p.Address) {
		return nil, errors.New("代理端口无效")
	}
	base := (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext
	var dial dialFunc = base
	if cfg.VMMode {
		if err := externalProxy(p.Address); err != nil {
			return nil, err
		}
		parent := cfg.ParentProxy
		if parent == "" {
			parent = os.Getenv("HTTPS_PROXY")
			if parent == "" {
				parent = os.Getenv("https_proxy")
			}
		}
		if parent != "" {
			q, err := parseProxyURL(parent)
			if err != nil {
				return nil, err
			}
			dial = proxyDial(q, dial, false)
		}
	}
	if p.Mode != "" && p.Mode != "direct" {
		dial = proxyDial(p, dial, cfg.VMMode)
	}
	tr := &http.Transport{Proxy: nil, DialContext: dial, ForceAttemptHTTP2: false, TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 15 * time.Second, IdleConnTimeout: 60 * time.Second, MaxIdleConns: 8, MaxIdleConnsPerHost: 4}
	return tr, nil
}

// NewProxyTransport shares the account's fail-closed proxy path with Home Link.
func NewProxyTransport(p model.Proxy, vmMode bool) (*http.Transport, error) {
	return proxyTransport(Config{VMMode: vmMode}, p)
}
func parseProxyURL(raw string) (model.Proxy, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Path != "" && u.Path != "/" || u.RawQuery != "" || u.Fragment != "" {
		return model.Proxy{}, errors.New("VM 出口代理 URL 无效")
	}
	p := model.Proxy{Mode: u.Scheme, Address: u.Host}
	if u.Port() == "" {
		port := "80"
		if u.Scheme == "https" {
			port = "443"
		}
		if u.Scheme == "socks5" {
			port = "1080"
		}
		p.Address = net.JoinHostPort(u.Hostname(), port)
	}
	if u.User != nil {
		p.Username = u.User.Username()
		p.Password, _ = u.User.Password()
	}
	if p.Mode == "" || p.Mode == "direct" || p.Validate(false) != nil || !validPort(p.Address) {
		return model.Proxy{}, errors.New("VM 出口代理 URL 无效")
	}
	return p, nil
}
func externalProxy(address string) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return errors.New("外部代理地址无效")
	}
	if model.IsLoopbackHost(host) {
		return errors.New("VM 不可使用回环或本机代理")
	}
	return nil
}
func proxyDial(p model.Proxy, forward dialFunc, external bool) dialFunc {
	return func(ctx context.Context, network, target string) (net.Conn, error) {
		if network != "tcp" && network != "tcp4" && network != "tcp6" {
			return nil, ErrNetwork
		}
		addr := p.Address
		if external {
			// Resolve again at dial time to reject loopback aliases and DNS rebinding.
			host, port, e := net.SplitHostPort(addr)
			if e != nil {
				return nil, ErrNetwork
			}
			ips, e := net.DefaultResolver.LookupIPAddr(ctx, host)
			if e != nil || len(ips) == 0 {
				return nil, ErrNetwork
			}
			for _, ip := range ips {
				if model.IsLoopbackHost(ip.IP.String()) {
					return nil, errors.New("VM 外部代理解析到了本机或回环地址")
				}
			}
			addr = net.JoinHostPort(ips[0].IP.String(), port)
		}
		if p.Mode == "socks5" {
			var auth *xproxy.Auth
			if p.Username != "" || p.Password != "" {
				auth = &xproxy.Auth{User: p.Username, Password: p.Password}
			}
			d, e := xproxy.SOCKS5("tcp", addr, auth, forward)
			if e != nil {
				return nil, ErrNetwork
			}
			cd, ok := d.(xproxy.ContextDialer)
			if !ok {
				return nil, ErrNetwork
			}
			conn, e := cd.DialContext(ctx, "tcp", target)
			if e != nil {
				return nil, ErrNetwork
			}
			return conn, nil
		}
		conn, e := forward(ctx, "tcp", addr)
		if e != nil {
			return nil, ErrNetwork
		}
		ok := false
		defer func() {
			if !ok {
				conn.Close()
			}
		}()
		deadline := time.Now().Add(15 * time.Second)
		if d, yes := ctx.Deadline(); yes && d.Before(deadline) {
			deadline = d
		}
		conn.SetDeadline(deadline)
		if p.Mode == "https" {
			host, _, _ := net.SplitHostPort(p.Address)
			tc := tls.Client(conn, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
			if e = tc.HandshakeContext(ctx); e != nil {
				return nil, ErrNetwork
			}
			conn = tc
		}
		if _, _, e = net.SplitHostPort(target); e != nil || strings.ContainsAny(target, "\r\n") {
			return nil, ErrNetwork
		}
		req := &http.Request{Method: http.MethodConnect, URL: &url.URL{Opaque: target}, Host: target, Header: make(http.Header)}
		if p.Username != "" || p.Password != "" {
			auth := base64.StdEncoding.EncodeToString([]byte(p.Username + ":" + p.Password))
			req.Header.Set("Proxy-Authorization", "Basic "+auth)
		}
		if e = req.Write(conn); e != nil {
			return nil, ErrNetwork
		}
		br := bufio.NewReaderSize(conn, 4096)
		resp, e := http.ReadResponse(br, req)
		if e != nil {
			return nil, ErrNetwork
		}
		// CONNECT success has no response body; closing Body could close the tunnel.
		if resp.StatusCode != http.StatusOK {
			if resp.Body != nil {
				resp.Body.Close()
			}
			return nil, fmt.Errorf("代理 CONNECT 被拒绝（状态 %d）；未回落直连", resp.StatusCode)
		}
		conn.SetDeadline(time.Time{})
		ok = true
		if br.Buffered() > 0 {
			return &bufferedConn{Conn: conn, r: br}, nil
		}
		return conn, nil
	}
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(b []byte) (int, error) { return c.r.Read(b) }
func validPort(addr string) bool {
	_, port, e := net.SplitHostPort(addr)
	if e != nil {
		return false
	}
	v, e := strconv.Atoi(port)
	return e == nil && v > 0 && v < 65536
}

// NotificationClient shares the account's fail-closed transport, without login.
func NotificationClient(p model.Proxy, vmMode bool, parent string) (*http.Client, error) {
	tr, err := proxyTransport(Config{VMMode: vmMode, ParentProxy: parent}, p)
	if err != nil {
		return nil, err
	}
	return &http.Client{Transport: tr, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, nil
}
