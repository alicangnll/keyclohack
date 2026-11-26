// Package scope enforces an explicit engagement scope before any HTTP request.
package scope

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

// Scope is a fail-closed allow/deny policy for HTTP targets.
type Scope struct {
	allow        []rule
	deny         []rule
	allowPrivate bool
}

type rule struct {
	raw      string
	host     string
	wildcard bool
	ipnet    *net.IPNet
}

type fileConfig struct {
	Allow        []string `yaml:"allow"`
	Deny         []string `yaml:"deny"`
	AllowPrivate bool     `yaml:"allow_private"`
}

// FromTargets creates a scope that allows exactly the supplied target hosts.
// The user explicitly named these targets, so private/loopback addresses are
// allowed for them; redirects to other hosts are still denied.
func FromTargets(targets []string) (*Scope, error) {
	s := &Scope{allowPrivate: true}
	for _, target := range targets {
		target = strings.TrimSpace(target)
		if target == "" {
			continue
		}
		u, err := parseTarget(target)
		if err != nil {
			return nil, err
		}
		r, err := parseRule(u.Hostname())
		if err != nil {
			return nil, fmt.Errorf("target %q: %w", target, err)
		}
		s.allow = append(s.allow, r)
	}
	if len(s.allow) == 0 {
		return nil, fmt.Errorf("scope has no allowed targets")
	}
	return s, nil
}

// LoadFile reads a YAML scope file.
func LoadFile(path string, allowPrivateOverride bool) (*Scope, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read scope: %w", err)
	}
	var cfg fileConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse scope %s: %w", path, err)
	}
	s := &Scope{allowPrivate: cfg.AllowPrivate || allowPrivateOverride}
	for _, item := range cfg.Allow {
		r, err := parseRule(item)
		if err != nil {
			return nil, fmt.Errorf("scope allow %q: %w", item, err)
		}
		s.allow = append(s.allow, r)
	}
	for _, item := range cfg.Deny {
		r, err := parseRule(item)
		if err != nil {
			return nil, fmt.Errorf("scope deny %q: %w", item, err)
		}
		s.deny = append(s.deny, r)
	}
	if len(s.allow) == 0 {
		return nil, fmt.Errorf("scope %s has no allow rules", path)
	}
	return s, nil
}

// Check returns an error when rawURL is outside the scope.
func (s *Scope) Check(rawURL string) error {
	if s == nil {
		return fmt.Errorf("scope is nil")
	}
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Hostname() == "" {
		return fmt.Errorf("scope denied: invalid URL %q", rawURL)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("scope denied: unsupported scheme %q", u.Scheme)
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	for _, r := range s.deny {
		if r.matches(host) {
			return fmt.Errorf("scope denied: %s is explicitly denied", host)
		}
	}
	for _, r := range s.allow {
		if r.matches(host) {
			return nil
		}
	}
	if !s.allowPrivate && isPrivateHost(host) {
		return fmt.Errorf("scope denied: private address %s (use allow_private or an explicit target)", host)
	}
	return fmt.Errorf("scope denied: %s is not in allow list", host)
}

// Allowed reports whether rawURL is inside scope.
func (s *Scope) Allowed(rawURL string) bool { return s.Check(rawURL) == nil }

func (r rule) matches(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if r.ipnet != nil {
		ip := net.ParseIP(host)
		return ip != nil && r.ipnet.Contains(ip)
	}
	if r.wildcard {
		return strings.HasSuffix(host, "."+r.host)
	}
	return host == r.host
}

func parseTarget(raw string) (*url.URL, error) {
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return nil, fmt.Errorf("invalid target %q", raw)
	}
	return u, nil
}

func parseRule(raw string) (rule, error) {
	item := strings.TrimSpace(raw)
	if item == "" {
		return rule{}, fmt.Errorf("empty rule")
	}
	if strings.Contains(item, "://") {
		u, err := parseTarget(item)
		if err != nil {
			return rule{}, err
		}
		item = u.Hostname()
	}
	item = strings.TrimSuffix(strings.ToLower(item), ".")
	if strings.Contains(item, "/") {
		_, network, err := net.ParseCIDR(item)
		if err != nil {
			return rule{}, fmt.Errorf("invalid CIDR %q", item)
		}
		return rule{raw: raw, ipnet: network}, nil
	}
	if strings.HasPrefix(item, "*.") {
		host := strings.TrimPrefix(item, "*.")
		if host == "" || !strings.Contains(host, ".") {
			return rule{}, fmt.Errorf("invalid wildcard %q", item)
		}
		return rule{raw: raw, host: host, wildcard: true}, nil
	}
	if item == "*" {
		return rule{}, fmt.Errorf("global wildcard is not allowed; list explicit hosts/CIDRs")
	}
	if ip := net.ParseIP(item); ip != nil {
		bits := 32
		if ip.To4() == nil {
			bits = 128
		}
		_, network, _ := net.ParseCIDR(fmt.Sprintf("%s/%d", item, bits))
		return rule{raw: raw, ipnet: network}, nil
	}
	if strings.ContainsAny(item, " /\\") {
		return rule{}, fmt.Errorf("invalid host %q", item)
	}
	return rule{raw: raw, host: item}, nil
}

func isPrivateHost(host string) bool {
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
		return true
	}
	return false
}
