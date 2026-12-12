package gadget

import (
	"bytes"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"regexp"
	"strings"

	"muse-helper/internal/model"
)

var errPairing = errors.New("Gadget 配对材料无效；需要独立测试身份的 pairing.json、identity.json 和 SDK token")
var nodeIDPattern = regexp.MustCompile(`^[a-z]+-[0-9a-f]{6}$`)
var macPattern = regexp.MustCompile(`^[0-9a-f]{2}(:[0-9a-f]{2}){5}$`)
var sdkPattern = regexp.MustCompile(`^mgst_[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$`)

type pairing struct {
	NodeID       string  `json:"node_id"`
	AccessToken  string  `json:"access_token"`
	RefreshToken string  `json:"refresh_token"`
	SavedAt      float64 `json:"access_token_saved_at"`
	APIURL       string  `json:"api_url_v2"`
	NoiseHost    string  `json:"noise_host"`
	PreferredVM  string  `json:"preferred_vm_id"`
}

func materials(cfg model.GadgetConfig) (pairing, string, error) {
	var p pairing
	var identity struct {
		MAC string `json:"mac"`
	}
	if cfg.Validate() != nil || json.Unmarshal(cfg.Pairing, &p) != nil || json.Unmarshal(cfg.Identity, &identity) != nil || !macPattern.MatchString(identity.MAC) || !nodeIDPattern.MatchString(p.NodeID) || strings.TrimSpace(p.AccessToken) == "" || strings.TrimSpace(p.RefreshToken) == "" || p.SavedAt < 0 || !sdkPattern.MatchString(cfg.SDKToken) {
		return p, "", errPairing
	}
	for _, token := range []string{p.AccessToken, p.RefreshToken} {
		if len(token) > 16384 || strings.ContainsAny(token, "\r\n\x00") {
			return p, "", errPairing
		}
	}
	// The refresh API names the paired node, as the SDK's service does. The
	// MAC-shaped identity remains intact for future export/provisioning support.
	return p, p.NodeID, nil
}

// ValidateMaterials verifies only shape; it never contacts a server.
func ValidateMaterials(cfg model.GadgetConfig) error {
	_, _, err := materials(cfg)
	return err
}

func samePairing(a, b json.RawMessage) bool {
	var x, y bytes.Buffer
	return json.Compact(&x, a) == nil && json.Compact(&y, b) == nil && bytes.Equal(x.Bytes(), y.Bytes())
}

func allowedEndpoint(raw string, mock, noise bool) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, errors.New("Gadget 服务地址无效")
	}
	secure, local := "https", "http"
	if noise {
		secure, local = "wss", "ws"
	}
	if mock {
		ip := net.ParseIP(u.Hostname())
		if u.Scheme != local || ip == nil || !ip.IsLoopback() {
			return nil, errors.New("Gadget mock 只允许明确的回环 IP 地址")
		}
	} else {
		host := strings.ToLower(u.Hostname())
		allowed := host == "api.muse.ai" || host == "hatch-api.meta.ai"
		if noise {
			allowed = host == "hatch.metaaivm.com"
		}
		if u.Scheme != secure || !allowed || u.Port() != "" && u.Port() != "443" {
			return nil, errors.New("Gadget 仅允许官方 TLS 服务地址")
		}
	}
	return u, nil
}
