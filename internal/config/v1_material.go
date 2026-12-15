package config

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"time"
)

// V1MaterialConfig is package B's section (v1.material).
type V1MaterialConfig struct {
	DownloadProxy V1DownloadProxyConfig `yaml:"download_proxy"`
}

// V1DownloadProxyConfig configures the audit material download proxy
// (LEAD_DECISIONS 第 1 条): GetAuditDownloadURL hands out one-time addresses
// of this Task Builder, which streams the locked object and records whether
// the Verifier received all of it; only then may a report that the material is
// unavailable be ruled false. Off (listen and public_base_url empty): the
// addresses are presigned storage addresses, and an intact material is never
// ruled a false report.
//
// nexus terminates the proxy's TLS itself with a publicly trusted certificate
// (tls_cert_file, tls_key_file): a delivery counts only once the receiver's
// TCP stack acknowledged every byte on nexus' own connection, so nothing may
// terminate TCP or TLS in front of it (a load balancer may only pass TCP
// through, L4).
type V1DownloadProxyConfig struct {
	// Listen is the proxy's listener (host:port).
	Listen string `yaml:"listen"`
	// PublicBaseURL is where Verifiers reach that listener (https://host[:port]).
	PublicBaseURL string `yaml:"public_base_url"`
	// TLSCertFile / TLSKeyFile are a publicly trusted certificate (PEM chain)
	// and its key for PublicBaseURL's host. Required unless AllowInsecureHTTP.
	TLSCertFile string `yaml:"tls_cert_file"`
	TLSKeyFile  string `yaml:"tls_key_file"`
	// AllowInsecureHTTP serves plain HTTP and accepts an http:// PublicBaseURL
	// (development stacks only): only on a development chain id
	// (InsecureMaterialProxyChain) or with InsecureMaterialProxyEnv set to
	// InsecureMaterialProxyAck (round-02 N2).
	AllowInsecureHTTP bool `yaml:"allow_insecure_http"`
	// MaxConcurrent bounds the streams in flight (0: 16).
	MaxConcurrent int `yaml:"max_concurrent"`
	// MinBytesPerSecond and WriteBase: each slice of the object must be
	// written to the Verifier within write_base plus the slice size at
	// min_bytes_per_second, or the stream is cut as the receiver's own failure
	// (no delivery, not this Task Builder's fault). 0: 262144 (256 KiB/s) and
	// 10s. Set the rate below the slowest path to the Verifiers this Task
	// Builder serves, with a margin: a Verifier slower than it can never
	// download the material.
	MinBytesPerSecond int           `yaml:"min_bytes_per_second"`
	WriteBase         time.Duration `yaml:"write_base"`
	// SliceBytes is the size of one ranged storage read and of the unit the
	// rate applies to (0: 8 MiB). Smaller slices give a slow receiver a
	// shorter first deadline to meet.
	SliceBytes int `yaml:"slice_bytes"`
	// AckTimeout bounds the wait, after the last byte is written, for the
	// receiver to acknowledge the whole object (0: 30s). A slow path needs
	// the time to drain this side's send buffer (up to the kernel's
	// tcp_wmem maximum) at the path's rate, or no delivery is recorded.
	AckTimeout time.Duration `yaml:"ack_timeout"`
}

// Download proxy bounds (v1.material.download_proxy).
const (
	minProxyRateFloor  = 1 << 10  // 1 KiB/s
	maxProxyRate       = 1 << 30  // 1 GiB/s
	minProxySliceBytes = 64 << 10 // 64 KiB
	maxProxySliceBytes = 64 << 20 // 64 MiB
	maxProxyWriteBase  = 10 * time.Minute
	maxProxyAckTimeout = 30 * time.Minute
)

// Enabled reports whether the proxy is configured.
func (c V1DownloadProxyConfig) Enabled() bool {
	return strings.TrimSpace(c.Listen) != "" || strings.TrimSpace(c.PublicBaseURL) != ""
}

// InsecureMaterialProxyEnv / InsecureMaterialProxyAck: the explicit
// confirmation that lets allow_insecure_http run on a chain id that does not
// look like a development chain.
const (
	InsecureMaterialProxyEnv = "NEXUS_ALLOW_INSECURE_MATERIAL_PROXY"
	InsecureMaterialProxyAck = "i-understand-a-front-proxy-misjudges-deliveries"
)

// InsecureMaterialProxyChain reports whether a chain id is a development
// chain (localnet or devnet).
func InsecureMaterialProxyChain(chainID string) bool {
	id := strings.ToLower(chainID)
	return strings.Contains(id, "localnet") || strings.Contains(id, "devnet")
}

// Validate checks v1.material against the chain id.
func (c V1MaterialConfig) Validate(chainID string) error {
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
	tlsSet := strings.TrimSpace(p.TLSCertFile) != "" || strings.TrimSpace(p.TLSKeyFile) != ""
	switch {
	case p.AllowInsecureHTTP:
		if u.Scheme != "http" || tlsSet {
			return fmt.Errorf("v1.material.download_proxy.allow_insecure_http serves plain http: public_base_url must be http:// and no TLS files set")
		}
		if !InsecureMaterialProxyChain(chainID) && os.Getenv(InsecureMaterialProxyEnv) != InsecureMaterialProxyAck {
			return fmt.Errorf("v1.material.download_proxy.allow_insecure_http is for development chains (chain id %q is not one); set %s=%s only if nothing terminates TCP or TLS in front of the proxy",
				chainID, InsecureMaterialProxyEnv, InsecureMaterialProxyAck)
		}
	case u.Scheme != "https":
		return fmt.Errorf("v1.material.download_proxy.public_base_url must be https (http only with allow_insecure_http)")
	case strings.TrimSpace(p.TLSCertFile) == "" || strings.TrimSpace(p.TLSKeyFile) == "":
		return fmt.Errorf("v1.material.download_proxy needs tls_cert_file and tls_key_file: nexus terminates the proxy's TLS itself (no TLS terminator in front)")
	}
	if p.MaxConcurrent < 0 || p.MaxConcurrent > 1024 {
		return fmt.Errorf("v1.material.download_proxy.max_concurrent must be between 0 and 1024")
	}
	if p.MinBytesPerSecond != 0 && (p.MinBytesPerSecond < minProxyRateFloor || p.MinBytesPerSecond > maxProxyRate) {
		return fmt.Errorf("v1.material.download_proxy.min_bytes_per_second must be 0 (default) or between %d and %d", minProxyRateFloor, maxProxyRate)
	}
	if p.WriteBase < 0 || p.WriteBase > maxProxyWriteBase {
		return fmt.Errorf("v1.material.download_proxy.write_base must be between 0 (default) and %v", maxProxyWriteBase)
	}
	if p.SliceBytes != 0 && (p.SliceBytes < minProxySliceBytes || p.SliceBytes > maxProxySliceBytes) {
		return fmt.Errorf("v1.material.download_proxy.slice_bytes must be 0 (default) or between %d and %d", minProxySliceBytes, maxProxySliceBytes)
	}
	if p.AckTimeout < 0 || p.AckTimeout > maxProxyAckTimeout {
		return fmt.Errorf("v1.material.download_proxy.ack_timeout must be between 0 (default) and %v", maxProxyAckTimeout)
	}
	return nil
}
