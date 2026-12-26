package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
	"github.com/insomniacslk/dhcp/dhcpv4/nclient4"
	"github.com/vishvananda/netlink"
)

const metadataBase = "http://169.254.169.254/computeMetadata/v1/instance/attributes/"

func setupNetwork() error {
	if lo, err := netlink.LinkByName("lo"); err == nil {
		_ = netlink.LinkSetUp(lo)
	}
	link, err := waitForLink(20 * time.Second)
	if err != nil {
		return err
	}
	if err := netlink.LinkSetUp(link); err != nil {
		return err
	}
	var ack *dhcpv4.DHCPv4
	for attempt := 1; ; attempt++ {
		if ack, err = requestLease(link.Attrs().Name); err == nil {
			break
		}
		if attempt == 10 {
			return fmt.Errorf("DHCP: %w", err)
		}
		time.Sleep(2 * time.Second)
	}
	mask := ack.SubnetMask()
	if mask == nil {
		mask = net.CIDRMask(32, 32)
	}
	if err := netlink.AddrReplace(link, &netlink.Addr{IPNet: &net.IPNet{IP: ack.YourIPAddr, Mask: mask}}); err != nil {
		return err
	}
	if mtu, err := dhcpv4.GetUint16(dhcpv4.OptionInterfaceMTU, ack.Options); err == nil && mtu >= 1280 {
		_ = netlink.LinkSetMTU(link, int(mtu))
	}
	routers := ack.Router()
	if len(routers) == 0 {
		return fmt.Errorf("DHCP gave no gateway")
	}
	// Compute Engine hands out a /32, so the gateway needs its own on-link route first.
	idx := link.Attrs().Index
	if err := netlink.RouteReplace(&netlink.Route{LinkIndex: idx, Scope: netlink.SCOPE_LINK, Dst: &net.IPNet{IP: routers[0], Mask: net.CIDRMask(32, 32)}}); err != nil {
		return fmt.Errorf("gateway route: %w", err)
	}
	if err := netlink.RouteReplace(&netlink.Route{LinkIndex: idx, Gw: routers[0]}); err != nil {
		return fmt.Errorf("default route: %w", err)
	}
	var resolv strings.Builder
	for _, ip := range ack.DNS() {
		fmt.Fprintf(&resolv, "nameserver %s\n", ip)
	}
	if err := os.WriteFile("/etc/resolv.conf", []byte(resolv.String()), 0o644); err != nil {
		return err
	}
	logf("network up: %s", ack.YourIPAddr)
	return nil
}

func waitForLink(timeout time.Duration) (netlink.Link, error) {
	deadline := time.Now().Add(timeout)
	for {
		links, err := netlink.LinkList()
		if err != nil {
			return nil, err
		}
		for _, l := range links {
			if l.Type() == "device" && l.Attrs().Flags&net.FlagLoopback == 0 && len(l.Attrs().HardwareAddr) == 6 {
				return l, nil
			}
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("no network interface")
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func requestLease(ifname string) (*dhcpv4.DHCPv4, error) {
	c, err := nclient4.New(ifname, nclient4.WithTimeout(3*time.Second), nclient4.WithRetry(3))
	if err != nil {
		return nil, err
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	lease, err := c.Request(ctx)
	if err != nil {
		return nil, err
	}
	return lease.ACK, nil
}

// operatorInputs are the only values taken from outside the measured image. The Builder address is
// bound into the attestation and the endpoint is visible to every client. The storage holds only
// ciphertext, and nexus compares what it reads back with the hash on chain. A wrong value makes the
// Builder unusable; it cannot reach keys, dispatch or the chain connection.
type operatorInputs struct {
	BuilderAddress string
	PublicEndpoint string
	AuditStorage   auditStorage
}

// auditStorage is the S3 service with Object Lock that keeps this Builder's encrypted audit
// material. Each Builder needs a bucket of its own.
type auditStorage struct {
	Endpoint   string        `json:"endpoint"`
	Region     string        `json:"region"`
	Bucket     string        `json:"bucket"`
	Admin      s3Credentials `json:"admin"`
	Uploader   s3Credentials `json:"uploader"`
	Downloader s3Credentials `json:"downloader"`
}

type s3Credentials struct {
	AccessKey string `json:"access_key"`
	SecretKey string `json:"secret_key"`
}

var (
	builderAddressPattern = regexp.MustCompile(`^trueopen1[02-9ac-hj-np-z]{38}$`)
	hostnamePattern       = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$`)
	regionPattern         = regexp.MustCompile(`^[a-z0-9-]{1,40}$`)
	bucketPattern         = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$`)
	s3KeyPattern          = regexp.MustCompile(`^[A-Za-z0-9/+=_.-]{1,128}$`)
)

func (in operatorInputs) validate() error {
	if !builderAddressPattern.MatchString(in.BuilderAddress) {
		return fmt.Errorf("attribute trueopen-builder-address is not a trueopen1... address")
	}
	hostport, ok := strings.CutPrefix(in.PublicEndpoint, "https://")
	if !ok {
		return fmt.Errorf("attribute trueopen-public-endpoint must start with https://")
	}
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		return fmt.Errorf("attribute trueopen-public-endpoint must be https://host:port")
	}
	if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
		return fmt.Errorf("attribute trueopen-public-endpoint has an invalid port")
	}
	if ip, err := netip.ParseAddr(host); (err != nil || !ip.Is4()) && !hostnamePattern.MatchString(host) {
		return fmt.Errorf("attribute trueopen-public-endpoint has an invalid host")
	}
	return in.AuditStorage.validate()
}

func parseAuditStorage(raw string) (auditStorage, error) {
	var s auditStorage
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	// The decoder's error may quote the input, which holds secrets.
	if dec.Decode(&s) != nil || dec.More() {
		return s, fmt.Errorf("attribute trueopen-audit-storage is not the expected JSON document")
	}
	return s, nil
}

// validate never puts a value into an error: the error goes to the console.
func (s auditStorage) validate() error {
	const attr = "attribute trueopen-audit-storage: "
	host, ok := strings.CutPrefix(s.Endpoint, "https://")
	if h, port, found := strings.Cut(host, ":"); found {
		if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
			return fmt.Errorf(attr + "endpoint has an invalid port")
		}
		host = h
	}
	// A name, not an address: the certificate is checked against the public CAs.
	if _, err := netip.ParseAddr(host); !ok || err == nil || !hostnamePattern.MatchString(host) {
		return fmt.Errorf(attr + "endpoint must be https://name[:port]")
	}
	if !regionPattern.MatchString(s.Region) {
		return fmt.Errorf(attr + "invalid region")
	}
	if !bucketPattern.MatchString(s.Bucket) {
		return fmt.Errorf(attr + "invalid bucket")
	}
	for _, c := range []s3Credentials{s.Admin, s.Uploader, s.Downloader} {
		if !s3KeyPattern.MatchString(c.AccessKey) || !s3KeyPattern.MatchString(c.SecretKey) {
			return fmt.Errorf(attr + "admin, uploader and downloader each need access_key and secret_key")
		}
	}
	return nil
}

// environment passes the credentials under the names the measured configuration gives.
func (s auditStorage) environment() []string {
	var env []string
	for _, c := range []struct {
		name string
		s3Credentials
	}{{"AUDIT_S3_ADMIN", s.Admin}, {"AUDIT_S3_UPLOADER", s.Uploader}, {"AUDIT_S3_DOWNLOADER", s.Downloader}} {
		env = append(env, c.name+"_ACCESS_KEY="+c.AccessKey, c.name+"_SECRET_KEY="+c.SecretKey)
	}
	return env
}

func readOperatorInputs() (operatorInputs, error) {
	var in operatorInputs
	var err error
	if in.BuilderAddress, err = metadataAttribute("trueopen-builder-address"); err != nil {
		return in, err
	}
	if in.PublicEndpoint, err = metadataAttribute("trueopen-public-endpoint"); err != nil {
		return in, err
	}
	storage, err := metadataAttribute("trueopen-audit-storage")
	if err != nil {
		return in, err
	}
	if in.AuditStorage, err = parseAuditStorage(storage); err != nil {
		return in, err
	}
	return in, in.validate()
}

func metadataAttribute(name string) (string, error) {
	client := &http.Client{Timeout: 5 * time.Second}
	var lastErr error
	for range 10 {
		req, err := http.NewRequest(http.MethodGet, metadataBase+name, nil)
		if err != nil {
			return "", err
		}
		req.Header.Set("Metadata-Flavor", "Google")
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			time.Sleep(time.Second)
			continue
		}
		raw, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		if err != nil {
			return "", err
		}
		if resp.StatusCode != http.StatusOK {
			return "", fmt.Errorf("instance attribute %s: HTTP %d", name, resp.StatusCode)
		}
		return strings.TrimSpace(string(raw)), nil
	}
	return "", lastErr
}

// writeConfig fills the operator inputs into the measured configuration template.
func writeConfig(in operatorInputs) error {
	tmpl, err := os.ReadFile(bakedTemplate)
	if err != nil {
		return err
	}
	out, err := renderConfig(string(tmpl), in)
	if err != nil {
		return err
	}
	return os.WriteFile(nexusConf, []byte(out), 0o444)
}

func renderConfig(tmpl string, in operatorInputs) (string, error) {
	if err := in.validate(); err != nil {
		return "", err
	}
	var pairs []string
	for _, p := range [][2]string{
		{"@BUILDER_ADDRESS@", in.BuilderAddress},
		{"@PUBLIC_ENDPOINT@", in.PublicEndpoint},
		{"@AUDIT_ENDPOINT@", in.AuditStorage.Endpoint},
		{"@AUDIT_REGION@", in.AuditStorage.Region},
		{"@AUDIT_BUCKET@", in.AuditStorage.Bucket},
	} {
		if strings.Count(tmpl, p[0]) != 1 {
			return "", fmt.Errorf("configuration template must contain %s once", p[0])
		}
		pairs = append(pairs, p[0], p[1])
	}
	return strings.NewReplacer(pairs...).Replace(tmpl), nil
}
