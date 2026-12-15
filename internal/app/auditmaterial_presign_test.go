package app

import (
	"testing"

	"github.com/TrueOpen/nexus/internal/config"
)

func TestC4PresignEndpoint(t *testing.T) {
	ok := map[string]string{
		"":                               "",
		"https://s3.example.org":         "https://s3.example.org",
		"https://s3.example.org:8443/":   "https://s3.example.org:8443",
		" http://127.0.0.1:8333 ":        "http://127.0.0.1:8333",
		"https://217-15-167-12.sslip.io": "https://217-15-167-12.sslip.io",
	}
	for in, want := range ok {
		got, err := c4PresignEndpoint(config.AuditDataCenterConfig{ID: "dc", PresignEndpoint: in})
		if err != nil || got != want {
			t.Fatalf("%q: %q %v", in, got, err)
		}
	}
	for _, in := range []string{"s3.example.org", "ftp://s3.example.org", "https://s3.example.org/bucket", "https://s3.example.org?x=1",
		"https://user@s3.example.org", "https://", "https://s3.example.org#f"} {
		if _, err := c4PresignEndpoint(config.AuditDataCenterConfig{ID: "dc", PresignEndpoint: in}); err == nil {
			t.Fatalf("%q accepted", in)
		}
	}
}
