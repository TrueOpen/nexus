package main

import (
	"encoding/hex"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
)

// The operator cannot look into the VM, so it reports what accepts connections: one line whenever
// the set of listening sockets changes. Port 8080 and the loopback chain tunnel are all there
// should be.
var lastSockets string

func reportSockets() {
	var all []string
	for _, proto := range []string{"tcp", "tcp6", "udp", "udp6", "raw", "raw6", "packet"} {
		table, err := os.ReadFile("/proc/net/" + proto)
		if err != nil {
			continue // the protocol is not in this kernel
		}
		all = append(all, listening(proto, string(table))...)
	}
	slices.Sort(all)
	if now := strings.Join(slices.Compact(all), " "); now != lastSockets {
		lastSockets = now
		logf("listening sockets: %s", now)
	}
}

// listening returns "proto address:port" for every socket of a /proc/net table that takes traffic
// from anyone: TCP sockets in LISTEN, UDP and raw sockets without a peer, all packet sockets.
func listening(proto, table string) []string {
	var out []string
	for _, line := range strings.Split(table, "\n")[1:] {
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		if proto == "packet" {
			out = append(out, "packet")
			continue
		}
		if strings.HasPrefix(proto, "tcp") && f[3] != "0A" || strings.Trim(f[2], "0:") != "" {
			continue
		}
		out = append(out, proto+"/"+procAddr(f[1]))
	}
	return out
}

// procAddr decodes "0100007F:2382": each 32-bit group of the address is in host byte order.
func procAddr(s string) string {
	host, port, _ := strings.Cut(s, ":")
	n, err := strconv.ParseUint(port, 16, 16)
	raw, hexErr := hex.DecodeString(host)
	if err != nil || hexErr != nil || len(raw)%4 != 0 {
		return "?"
	}
	for i := 0; i < len(raw); i += 4 {
		slices.Reverse(raw[i : i+4])
	}
	if len(raw) == 4 {
		return fmt.Sprintf("%d.%d.%d.%d:%d", raw[0], raw[1], raw[2], raw[3], n)
	}
	if strings.Trim(host, "0") == "" {
		return fmt.Sprintf("[::]:%d", n)
	}
	return fmt.Sprintf("[%x]:%d", raw, n)
}
