package config

import "testing"

// The stream bound must hold the largest output the chain allows: max_output_tokens x bytes per
// token, within max_blob_bytes.
func TestCheckStreamBound(t *testing.T) {
	c := OutputStreamConfig{MaxStreamBytes: DefaultOutputStreamMaxBytes}
	if err := c.CheckStreamBound(1<<30, 131072); err != nil {
		t.Fatalf("default bound vs 131072 tokens: %v", err)
	}
	if err := c.CheckStreamBound(1<<30, 8_388_607); err == nil {
		t.Fatal("a 32 MiB bound passed for 8,388,607 tokens")
	}
	if err := c.CheckStreamBound(1<<30, 0); err != nil {
		t.Fatalf("no chain limit read: %v", err)
	}
	c.MaxStreamBytes = 0 // takes max_blob_bytes
	if err := c.CheckStreamBound(64<<20, 1<<20); err == nil {
		t.Fatal("a bound capped at max_blob_bytes passed for more than it can hold")
	}
	c.MaxBytesPerToken = 4
	if err := c.CheckStreamBound(64<<20, 1<<20); err != nil {
		t.Fatalf("4 bytes per token x 1Mi tokens in 64 MiB: %v", err)
	}
}
