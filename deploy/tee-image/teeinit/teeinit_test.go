package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

const goodAddress = "trueopen1sspzmuggm5j5afemjd8eexym30wt7vhknxnxdm"

func TestOperatorInputsCannotInjectConfiguration(t *testing.T) {
	const tmpl = "a: \"@BUILDER_ADDRESS@\"\nb: \"@PUBLIC_ENDPOINT@\"\n"
	out, err := renderConfig(tmpl, operatorInputs{goodAddress, "https://10.0.0.1:8080"})
	if err != nil || out != "a: \""+goodAddress+"\"\nb: \"https://10.0.0.1:8080\"\n" {
		t.Fatalf("%q, %v", out, err)
	}
	for _, in := range []operatorInputs{
		{goodAddress + "\nchain: x", "https://a.example:1"},
		{"", "https://a.example:1"},
		{goodAddress, "http://a.example:1"},
		{goodAddress, "https://a.example"},
		{goodAddress, "https://a.example:0"},
		{goodAddress, "https://a\"b:1"},
		{goodAddress, "https://a.example:1/x"},
		{goodAddress, "https://a.example:1\"\ntee: {}"},
		{goodAddress, "https://[fe80::1%25eth0\"]:1"},
		{goodAddress, "https://u@a.example:1"},
	} {
		if out, err := renderConfig(tmpl, in); err == nil {
			t.Errorf("accepted %+v: %q", in, out)
		}
	}
}

func TestLogFilterWithholdsFreeText(t *testing.T) {
	const secret = "tell me about my illness"
	var out strings.Builder
	f := newLogFilter(func(line string, _ class) { out.WriteString(line + "\n") })
	defer served.Store(false)
	served.Store(false)
	fmt.Fprint(f, `{"level":"WARN","msg":"startup chain read failed; retrying","err":"dial refused: no route"}`+"\nerror: ingress: port in use\n")
	for _, want := range []string{"dial refused: no route", "error: ingress: port in use"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("start failure hidden: missing %q in %s", want, out.String())
		}
	}
	fmt.Fprint(f, `{"level":"INFO","msg":"ingress listening with TLS (connect: grpc + grpc-web + http/json)","addr":":8080"}`+"\n")
	fmt.Fprintf(f, "error: %s\n", secret)
	fmt.Fprintf(f, `{"time":"2026-12-26T00:00:00Z","level":"ERROR","msg":"dispatch failed","task_id":"abc","n":3,"err":%q,"nested":{"x":%q}}`+"\n", secret, secret)
	fmt.Fprintf(f, `{"level":"INFO","msg":"m","status":%q}`+"\n", secret+"?!")
	fmt.Fprintf(f, "panic: %s\n\ngoroutine 1 [running]:\nmain.f(0x1)\n\t/src/nexus/main.go:12 +0x1\n%s\n", secret, secret)
	_, _ = f.Write(bytes.Repeat([]byte("x"), maxLogLine+1))
	fmt.Fprintf(f, `{"level":"INFO","msg":"m","session_id":%q}`+"\n", secret)
	got := out.String()
	if strings.Contains(got, "illness") {
		t.Fatalf("user text reached the console: %s", got)
	}
	for _, want := range []string{"dispatch failed", `"task_id":"abc"`, `"n":3`, "/src/nexus/main.go:12", "panic [text withheld]", "overlong line dropped"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in %s", want, got)
		}
	}
}

func TestStateRoundTripAndDamage(t *testing.T) {
	if _, err := decodeState(bytes.NewReader(make([]byte, 4096))); !errors.Is(err, errNoState) {
		t.Fatalf("empty partition: %v", err)
	}
	raw, err := encodeState([]byte("sealed"))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := decodeState(bytes.NewReader(append(raw, 0, 0))); err != nil || string(got) != "sealed" {
		t.Fatalf("%q, %v", got, err)
	}
	for i := range raw {
		bad := bytes.Clone(raw)
		bad[i] ^= 1
		if _, err := decodeState(bytes.NewReader(bad)); err == nil || errors.Is(err, errNoState) {
			t.Fatalf("damage at byte %d gave %v", i, err)
		}
	}
	dev := t.TempDir() + "/part"
	if err := os.WriteFile(dev, make([]byte, 8192), 0o600); err != nil {
		t.Fatal(err)
	}
	src := t.TempDir() + "/seal"
	if err := os.WriteFile(src, []byte("sealed"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := saveSeal(src, dev); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(dev)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if got, err := decodeState(f); err != nil || string(got) != "sealed" {
		t.Fatalf("%q, %v", got, err)
	}
}

// tlsEcho answers every connection with its name.
func tlsEcho(t *testing.T, name string) remote {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{NextProtos: []string{"h2"}, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.WriteString(c, name); c.Close() }()
		}
	}()
	pin := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return remote{Addr: l.Addr().String(), SPKISHA256: hex.EncodeToString(pin[:])}
}

func TestTunnelOnlyReachesPinnedNodes(t *testing.T) {
	genuine, fake := tlsEcho(t, "genuine"), tlsEcho(t, "fake")
	fake.SPKISHA256 = genuine.SPKISHA256
	read := func(node remote) string {
		tun := &tunnel{ALPN: []string{"h2"}, Remote: node}
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		go tun.serve(l)
		c, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		got, _ := io.ReadAll(c)
		return string(got)
	}
	if got := read(genuine); got != "genuine" {
		t.Fatalf("pinned node: %q", got)
	}
	if got := read(fake); got != "" {
		t.Fatalf("node with another key was accepted: %q", got)
	}
}

func TestNetworkConfigIsStrict(t *testing.T) {
	pin := strings.Repeat("ab", 32)
	good := `{"tunnels":[{"listen":"127.0.0.1:9090","alpn":["h2"],"remote":{"addr":"n:9090","spki_sha256":"` + pin + `"}}]}`
	if _, err := loadNetwork([]byte(good)); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		`{}`, strings.Replace(good, "127.0.0.1", "0.0.0.0", 1), strings.Replace(good, pin, "", 1),
		strings.Replace(good, "n:9090", "n", 1), strings.Replace(good, `"alpn"`, `"insecure":true,"alpn"`, 1),
	} {
		if _, err := loadNetwork([]byte(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

// A stalled serial port must not hold up nexus, and must cost ordinary lines before errors.
func TestConsoleNeverBlocksTheWriter(t *testing.T) {
	c := newConsole(4<<10, 1<<10)
	r, w := io.Pipe() // nobody reads yet: the first write hangs like a full serial port
	go c.run(w)
	line := strings.Repeat("x", 99)
	done := make(chan struct{})
	go func() {
		for range 1000 {
			c.put(line, ordinary)
		}
		c.put("ERROR kept", urgent)
		for i := range 100 {
			c.put(fmt.Sprintf("key %d %s", i, line), key)
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("put blocked on a stalled console")
	}
	var got bytes.Buffer
	copied := make(chan struct{})
	go func() { _, _ = io.Copy(&got, r); close(copied) }()
	c.drain(5 * time.Second)
	_ = w.Close()
	<-copied
	s := got.String()
	if !strings.Contains(s, "ERROR kept") || !strings.Contains(s, "log lines dropped") || c.droppedLines() < 900 {
		t.Fatalf("console wrote %q", s)
	}
	for i := range 100 {
		if !strings.Contains(s, fmt.Sprintf("key %d ", i)) {
			t.Fatalf("key line %d was dropped", i)
		}
	}
	if n := strings.Count(s, "\n"+line); n < 25 || n > 32 {
		t.Fatalf("%d ordinary lines kept, want about 30", n)
	}
}

func TestListeningSockets(t *testing.T) {
	const head = "  sl  local_address rem_address   st\n"
	tcp := head + "   0: 0100007F:2382 00000000:0000 0A 0\n   1: 0100007F:2382 0100007F:9C40 01 0\n"
	if got := fmt.Sprint(listening("tcp", tcp)); got != "[tcp/127.0.0.1:9090]" {
		t.Error(got)
	}
	any6 := strings.Repeat("0", 32)
	if got := fmt.Sprint(listening("tcp6", head+"   0: "+any6+":1F90 "+any6+":0000 0A 0\n")); got != "[tcp6/[::]:8080]" {
		t.Error(got)
	}
	if got := fmt.Sprint(listening("udp", head+"   0: 00000000:0044 00000000:0000 07 0\n   1: 0A00003C:D431 08080808:0035 01 0\n")); got != "[udp/0.0.0.0:68]" {
		t.Error(got)
	}
	if got := listening("packet", "sk RefCnt Type Proto\nffff 3 3 0003 2 1 0 0 1\n"); len(got) != 1 {
		t.Error(got)
	}
}

func TestOnlyTemporaryFailuresAreRetried(t *testing.T) {
	exit := func(code string) error { return fmt.Errorf("x: %w", exec.Command("sh", "-c", "exit "+code).Run()) }
	for _, tc := range []struct {
		name  string
		fails int // attempts that fail before one succeeds
		err   error
		calls int
		ok    bool
	}{
		{"works at once", 0, nil, 1, true},
		{"network comes back", 3, exit("69"), 4, true},
		{"slow once", 1, errTimeout, 2, true},
		{"network stays away", 99, exit("69"), len(bootstrapDelays) + 1, false},
		{"keys cannot be opened", 99, exit("1"), 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls, waits := 0, 0
			_, err := retryTemporary(func() ([]byte, error) {
				if calls++; calls <= tc.fails {
					return nil, tc.err
				}
				return []byte("{}"), nil
			}, func(time.Duration) { waits++ })
			if calls != tc.calls || waits != calls-1 || (err == nil) != tc.ok {
				t.Fatalf("calls %d, waits %d, err %v", calls, waits, err)
			}
		})
	}
}
