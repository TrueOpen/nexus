package config

import (
	"fmt"
	"net"
	"net/url"
	"strings"
)

// V1MaterialConfig is package B's section (v1.material).
type V1MaterialConfig struct {
	DownloadProxy V1DownloadProxyConfig `yaml:"download_proxy"`
}

// V1DownloadProxyConfig configures the audit material download proxy
// (LEAD_DECISIONS 第 1 条): GetAuditDownloadURL hands out one-time addresses
// of this Task Builder, which streams the locked object and records whether
// the Verifier received all of it; only then may a report that the material is
// unavailable be ruled false. Off (both fields empty): the addresses are
// presigned storage addresses, and an intact material is never ruled a false
// report.
type V1DownloadProxyConfig struct {
	// Listen is the proxy's own plain HTTP listener (host:port).
	Listen string `yaml:"listen"`
	// PublicBaseURL is where Verifiers reach that listener: an https URL whose
	// certificate a Verifier trusts (a TLS terminator in front of Listen).
	PublicBaseURL string `yaml:"public_base_url"`
	// AllowInsecureHTTP accepts an http:// PublicBaseURL (tests only).
	AllowInsecureHTTP bool `yaml:"allow_insecure_http"`
	// MaxConcurrent bounds the streams in flight (0: 16).
	MaxConcurrent int `yaml:"max_concurrent"`
}

// Enabled reports whether the proxy is configured.
func (c V1DownloadProxyConfig) Enabled() bool {
	return strings.TrimSpace(c.Listen) != "" || strings.TrimSpace(c.PublicBaseURL) != ""
}

// Validate checks v1.material.
func (c V1MaterialConfig) Validate() error {
	p := c.DownloadProxy
	if !p.Enabled() {
		return nil
	}
	if _, _, err := net.SplitHostPort(strings.TrimSpace(p.Listen)); err != nil {
		return fmt.Errorf("v1.material.download_proxy.listen %q must be host:port", p.Listen)
	}
	u, err := url.Parse(strings.TrimSpace(p.PublicBaseURL))
	if err != nil || u.Host == "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.User != nil {
		return fmt.Errorf("v1.material.download_proxy.public_base_url %q must be scheme://host[:port]", p.PublicBaseURL)
	}
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && p.AllowInsecureHTTP:
	default:
		return fmt.Errorf("v1.material.download_proxy.public_base_url must be https (http only with allow_insecure_http)")
	}
	if p.MaxConcurrent < 0 || p.MaxConcurrent > 1024 {
		return fmt.Errorf("v1.material.download_proxy.max_concurrent must be between 0 and 1024")
	}
	return nil
}
