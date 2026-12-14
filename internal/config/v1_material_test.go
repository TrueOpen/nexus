package config

import "testing"

func TestV1MaterialDownloadProxyValidation(t *testing.T) {
	ok := []V1DownloadProxyConfig{
		{},
		{Listen: "127.0.0.1:9443", PublicBaseURL: "https://material.example", TLSCertFile: "c.pem", TLSKeyFile: "k.pem"},
		{Listen: ":9443", PublicBaseURL: "https://material.example:8443/", TLSCertFile: "c.pem", TLSKeyFile: "k.pem", MaxConcurrent: 32},
		{Listen: "127.0.0.1:9443", PublicBaseURL: "http://127.0.0.1:9443", AllowInsecureHTTP: true},
	}
	for _, c := range ok {
		if err := (V1MaterialConfig{DownloadProxy: c}).Validate(); err != nil {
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
	}
	for _, c := range bad {
		if err := (V1MaterialConfig{DownloadProxy: c}).Validate(); err == nil {
			t.Fatalf("%+v accepted", c)
		}
	}
}
