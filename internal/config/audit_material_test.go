package config

import "testing"

func TestKeyServicePrefixes(t *testing.T) {
	if nets, err := defaults().AuditMaterial.KeyServicePrefixes(); err != nil || len(nets) != 0 {
		t.Fatalf("default = %v, %v; want public addresses only", nets, err)
	}
	for raw, ok := range map[string]bool{
		"127.0.0.1/32": true, "10.8.0.0/16": true, "100.64.0.0/10": true, "fd00::/8": true, "::1/128": true,
		"": false, "127.0.0.1": false, "10.0.0.5/8": false,
		"0.0.0.0/0": false, "8.0.0.0/7": false, "8.8.8.0/24": false, "::/0": false,
		"169.254.169.254/32": false, "fe80::/10": false,
	} {
		_, err := AuditMaterialConfig{KeyServiceAllowedPrivateCIDRs: []string{raw}}.KeyServicePrefixes()
		if (err == nil) != ok {
			t.Errorf("%q: err = %v, want accepted %v", raw, err, ok)
		}
	}
}
