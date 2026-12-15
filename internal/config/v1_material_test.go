package config

import (
	"testing"
	"time"
)

func TestV1MaterialDownloadProxyValidation(t *testing.T) {
	ok := []V1DownloadProxyConfig{
		{},
		{Listen: "127.0.0.1:9443", PublicBaseURL: "https://material.example", TLSCertFile: "c.pem", TLSKeyFile: "k.pem"},
		{Listen: ":9443", PublicBaseURL: "https://material.example:8443/", TLSCertFile: "c.pem", TLSKeyFile: "k.pem", MaxConcurrent: 32},
		{Listen: "127.0.0.1:9443", PublicBaseURL: "http://127.0.0.1:9443", AllowInsecureHTTP: true},
		{Listen: "127.0.0.1:9443", PublicBaseURL: "http://127.0.0.1:9443", AllowInsecureHTTP: true,
			MinBytesPerSecond: 16 << 10, WriteBase: 30 * time.Second, SliceBytes: 1 << 20, AckTimeout: 5 * time.Minute},
	}
	for _, c := range ok {
		if err := (V1MaterialConfig{DownloadProxy: c}).Validate("trueopen-localnet-1"); err != nil {
			t.Fatalf("%+v: %v", c, err)
		}
	}
	bad := []V1DownloadProxyConfig{
		{Listen: "127.0.0.1:9443"},
		// https without nexus' own certificate (a terminator in front): refused
		{Listen: "127.0.0.1:9443", PublicBaseURL: "https://material.example"},
		{Listen: "127.0.0.1:9443", PublicBaseURL: "https://material.example", TLSCertFile: "c.pem"},
		// insecure mode is plain http only
		{Listen: "127.0.0.1:9443", PublicBaseURL: "https://material.example", AllowInsecureHTTP: true},
		{Listen: "127.0.0.1:9443", PublicBaseURL: "http://127.0.0.1:9443", AllowInsecureHTTP: true, TLSCertFile: "c.pem", TLSKeyFile: "k.pem"},
		{PublicBaseURL: "https://material.example"},
		{Listen: "127.0.0.1:9443", PublicBaseURL: "http://material.example"},
		{Listen: "127.0.0.1:9443", PublicBaseURL: "https://material.example/path"},
		{Listen: "127.0.0.1:9443", PublicBaseURL: "ftp://material.example", AllowInsecureHTTP: true},
		{Listen: "127.0.0.1:9443", PublicBaseURL: "https://material.example", TLSCertFile: "c.pem", TLSKeyFile: "k.pem", MaxConcurrent: -1},
		{Listen: "127.0.0.1:9443", PublicBaseURL: "http://127.0.0.1:9443", AllowInsecureHTTP: true, MinBytesPerSecond: 100},
		{Listen: "127.0.0.1:9443", PublicBaseURL: "http://127.0.0.1:9443", AllowInsecureHTTP: true, MinBytesPerSecond: -1},
		{Listen: "127.0.0.1:9443", PublicBaseURL: "http://127.0.0.1:9443", AllowInsecureHTTP: true, WriteBase: -time.Second},
		{Listen: "127.0.0.1:9443", PublicBaseURL: "http://127.0.0.1:9443", AllowInsecureHTTP: true, WriteBase: time.Hour},
		{Listen: "127.0.0.1:9443", PublicBaseURL: "http://127.0.0.1:9443", AllowInsecureHTTP: true, SliceBytes: 1024},
		{Listen: "127.0.0.1:9443", PublicBaseURL: "http://127.0.0.1:9443", AllowInsecureHTTP: true, SliceBytes: 1 << 30},
		{Listen: "127.0.0.1:9443", PublicBaseURL: "http://127.0.0.1:9443", AllowInsecureHTTP: true, AckTimeout: -time.Second},
	}
	for _, c := range bad {
		if err := (V1MaterialConfig{DownloadProxy: c}).Validate("trueopen-localnet-1"); err == nil {
			t.Fatalf("%+v accepted", c)
		}
	}
}

// round-02 N2: plain http only on a development chain id, or with the explicit
// confirmation in the environment.
func TestV1MaterialPlainHTTPOnlyOnDevelopmentChains(t *testing.T) {
	c := V1MaterialConfig{DownloadProxy: V1DownloadProxyConfig{Listen: "127.0.0.1:9443", PublicBaseURL: "http://127.0.0.1:9443", AllowInsecureHTTP: true}}
	for _, id := range []string{"trueopen-localnet-1", "trueopen-devnet-7"} {
		if err := c.Validate(id); err != nil {
			t.Fatalf("%s: %v", id, err)
		}
	}
	t.Setenv(InsecureMaterialProxyEnv, "")
	if err := c.Validate("trueopen-1"); err == nil {
		t.Fatal("plain http accepted on a production chain id")
	}
	t.Setenv(InsecureMaterialProxyEnv, "yes")
	if err := c.Validate("trueopen-1"); err == nil {
		t.Fatal("a wrong confirmation accepted")
	}
	t.Setenv(InsecureMaterialProxyEnv, InsecureMaterialProxyAck)
	if err := c.Validate("trueopen-1"); err != nil {
		t.Fatalf("explicit confirmation refused: %v", err)
	}
}
