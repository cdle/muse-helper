// Package engine runs isolated account/VM workers and applies conservative rules.
package engine

import (
	"encoding/json"
	"net"
	"net/url"
	"strings"

	"golang.org/x/net/idna"
	"muse-helper/internal/model"
)

func destination(raw string) string {
	raw = strings.TrimSpace(raw)
	if strings.Contains(raw, "://") {
		u, e := url.Parse(raw)
		if e != nil || u.User != nil {
			return ""
		}
		raw = u.Hostname()
	} else if h, _, e := net.SplitHostPort(raw); e == nil {
		raw = h
	}
	raw = strings.TrimSuffix(strings.ToLower(strings.Trim(raw, "[]")), ".")
	if ip := net.ParseIP(raw); ip != nil {
		return ip.String()
	}
	ascii, e := idna.Lookup.ToASCII(raw)
	if e != nil || ascii == "" || strings.ContainsAny(ascii, " /:@?#\\\t\r\n") {
		return ""
	}
	for _, label := range strings.Split(ascii, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return ""
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return ""
			}
		}
	}
	return ascii
}
func matches(host, pattern string) bool {
	p, e := model.NormalizeDomainPattern(pattern)
	if e != nil {
		return false
	}
	if strings.HasPrefix(p, "*.") {
		base := destination(p[2:])
		return base != "" && host != base && strings.HasSuffix(host, "."+base)
	}
	return host == destination(p)
}
func validScope(raw json.RawMessage) bool {
	return len(raw) > 0 && string(raw) != "null" && json.Valid(raw)
}

// Select returns the exact offered option; no fallback or synthesized scope.
func Select(p model.Policy, a model.Approval) (model.Option, bool) {
	if p.Validate() != nil || a.Status != "pending" || a.Payload.Type != "network" || (p.Mode != "network" && p.Mode != "whitelist") {
		return model.Option{}, false
	}
	enabled := false
	for _, t := range p.Types {
		if t == "network" {
			enabled = true
		}
	}
	if !enabled {
		return model.Option{}, false
	}
	host := destination(a.Payload.Destination)
	if host == "" || a.Payload.Port < 0 || a.Payload.Port > 65535 {
		return model.Option{}, false
	}
	for _, d := range p.DenyDomains {
		if matches(host, d) {
			return model.Option{}, false
		}
	}
	if p.Mode == "whitelist" {
		found := false
		for _, d := range p.AllowDomains {
			if matches(host, d) {
				found = true
			}
		}
		if !found {
			return model.Option{}, false
		}
	}
	for _, o := range a.Options {
		if o.Decision == p.Decision && validScope(o.Scope) {
			return o, true
		}
	}
	return model.Option{}, false
}
func ManualOption(a model.Approval, decision, optionID string) (model.Option, bool) {
	if a.Status != "pending" || (decision != "allow_once" && decision != "deny") {
		return model.Option{}, false
	}
	for _, o := range a.Options {
		if o.Decision == decision && (optionID == "" || optionID == o.ID) && validScope(o.Scope) {
			return o, true
		}
	}
	return model.Option{}, false
}
