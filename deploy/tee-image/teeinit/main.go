// Command teeinit is the only program besides nexus in the TEE Builder image. It runs as PID 1,
// prepares the machine, and starts nexus. There is no shell, no login, no package manager and no
// cloud guest agent, and teeinit reads no commands: what an operator can influence is two instance
// attributes, the sealed key blob on disk, and the network.
package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	nexusUID = 65532

	ramfsDir  = "/mnt/trueopen-ramfs"
	dataDir   = "/mnt/trueopen-tee-data"
	sealDir   = "/run/trueopen-seal"
	sealFile  = sealDir + "/sealed_keys.bin"
	nexusBin  = "/opt/trueopen/nexus"
	nexusConf = "/run/trueopen/nexus.yaml"

	nicModule     = "/gve.ko.zst"
	bakedCmdline  = "/etc/trueopen/cmdline"
	bakedTemplate = "/etc/trueopen/nexus.yaml.tmpl"
	bakedNetwork  = "/etc/trueopen/network.json"

	restartDelay = 10 * time.Second
)

func main() {
	if os.Getpid() != 1 {
		fmt.Fprintln(os.Stderr, "teeinit must run as PID 1")
		os.Exit(2)
	}
	startConsole()
	if err := run(); err != nil {
		logf("fatal: %v", err)
	}
	// Nothing useful can be done by hand, so stop instead of leaving a half-started machine.
	out.drain(10 * time.Second)
	time.Sleep(5 * time.Second) // let the serial port send what the kernel still holds
	unix.Sync()
	_ = unix.Reboot(unix.LINUX_REBOOT_CMD_POWER_OFF)
	select {}
}

func logf(format string, args ...any) {
	out.put("teeinit: "+fmt.Sprintf(format, args...), key)
}

func run() error {
	if err := mountAll(); err != nil {
		return err
	}
	logPCRs()
	if err := checkCmdline(); err != nil {
		return err
	}
	if err := loadModule(nicModule); err != nil {
		return fmt.Errorf("network driver: %w", err)
	}
	if err := harden(); err != nil {
		return err
	}
	for _, dev := range []string{"/dev/sev-guest", "/dev/tpmrm0"} {
		if err := os.Chown(dev, nexusUID, nexusUID); err != nil {
			return fmt.Errorf("this VM lacks SEV-SNP or a vTPM: %w", err)
		}
	}
	if err := setupNetwork(); err != nil {
		return fmt.Errorf("network: %w", err)
	}
	inputs, err := readOperatorInputs()
	if err != nil {
		return fmt.Errorf("operator inputs: %w", err)
	}
	logf("operator inputs (not part of the measured image): builder_address=%s public_endpoint=%s audit_endpoint=%s audit_bucket=%s",
		inputs.BuilderAddress, inputs.PublicEndpoint, inputs.AuditStorage.Endpoint, inputs.AuditStorage.Bucket)
	if err := writeConfig(inputs); err != nil {
		return err
	}
	if err := startTunnels(bakedNetwork); err != nil {
		return err
	}

	state, err := findStatePartition()
	if err != nil {
		return err
	}
	if err := restoreSeal(state, sealFile); err != nil {
		return fmt.Errorf("sealed keys: %w", err)
	}
	if err := bootstrapKeys(state); err != nil {
		return err
	}
	return supervise(inputs.AuditStorage.environment())
}

func mountAll() error {
	for _, m := range []struct {
		src, dst, fstype string
		flags            uintptr
		data             string
	}{
		{"proc", "/proc", "proc", unix.MS_NOSUID | unix.MS_NODEV | unix.MS_NOEXEC, "hidepid=2"},
		{"sysfs", "/sys", "sysfs", unix.MS_NOSUID | unix.MS_NODEV | unix.MS_NOEXEC, ""},
		{"devtmpfs", "/dev", "devtmpfs", unix.MS_NOSUID | unix.MS_NOEXEC, "mode=0755"},
		{"tmpfs", "/run", "tmpfs", unix.MS_NOSUID | unix.MS_NODEV | unix.MS_NOEXEC, "mode=0755,size=64m"},
		{"tmpfs", "/tmp", "tmpfs", unix.MS_NOSUID | unix.MS_NODEV | unix.MS_NOEXEC, "mode=1777,size=256m"},
		{"ramfs", ramfsDir, "ramfs", unix.MS_NOSUID | unix.MS_NODEV | unix.MS_NOEXEC, "mode=0700"},
		{"tmpfs", dataDir, "tmpfs", unix.MS_NOSUID | unix.MS_NODEV | unix.MS_NOEXEC, "mode=0700,size=45%"},
	} {
		if err := os.MkdirAll(m.dst, 0o755); err != nil {
			return err
		}
		if err := unix.Mount(m.src, m.dst, m.fstype, m.flags, m.data); err != nil && !errors.Is(err, unix.EBUSY) {
			return fmt.Errorf("mount %s: %w", m.dst, err)
		}
	}
	for _, dir := range []string{ramfsDir, dataDir, sealDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		if err := os.Chmod(dir, 0o700); err != nil {
			return err
		}
		if err := os.Chown(dir, nexusUID, nexusUID); err != nil {
			return err
		}
	}
	return os.MkdirAll(filepath.Dir(nexusConf), 0o755)
}

// logPCRs prints the boot chain measurements, to compare a failed attestation with image.json.
func logPCRs() {
	for _, i := range []int{0, 2, 3, 4, 11, 12, 13} {
		raw, err := os.ReadFile(fmt.Sprintf("/sys/class/tpm/tpm0/pcr-sha256/%d", i))
		if err != nil {
			logf("PCR %d not readable: %v", i, err)
			continue
		}
		logf("PCR %d %s", i, strings.ToLower(strings.TrimSpace(string(raw))))
	}
}

// checkCmdline refuses a command line other than the one built into the image. A changed one is
// also visible in PCR 12, so this only turns an attestation failure into an immediate stop.
func checkCmdline() error {
	want, err := os.ReadFile(bakedCmdline)
	if err != nil {
		return err
	}
	got, err := os.ReadFile("/proc/cmdline")
	if err != nil {
		return err
	}
	if !bytes.Equal(bytes.TrimSpace(got), bytes.TrimSpace(want)) {
		return fmt.Errorf("kernel command line is not the one of this image")
	}
	return nil
}

// loadModule loads the one driver the kernel has not built in; harden then forbids loading more.
func loadModule(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return unix.FinitModule(int(f.Fd()), "", unix.MODULE_INIT_COMPRESSED_FILE)
}

func harden() error {
	for _, kv := range [][2]string{
		{"kernel/modules_disabled", "1"},
		{"kernel/kexec_load_disabled", "1"},
		{"kernel/sysrq", "0"},
		{"kernel/core_pattern", "|/none"},
		{"fs/suid_dumpable", "0"},
		{"kernel/dmesg_restrict", "1"},
		{"kernel/kptr_restrict", "2"},
		{"kernel/yama/ptrace_scope", "3"},
		{"kernel/unprivileged_bpf_disabled", "1"},
		{"kernel/perf_event_paranoid", "3"},
		{"net/ipv4/ip_forward", "0"},
		{"net/ipv4/conf/all/accept_redirects", "0"},
		{"net/ipv4/conf/all/accept_source_route", "0"},
		{"net/ipv6/conf/all/disable_ipv6", "1"},
	} {
		if err := os.WriteFile("/proc/sys/"+kv[0], []byte(kv[1]), 0); err != nil {
			return fmt.Errorf("sysctl %s: %w", kv[0], err)
		}
	}
	return unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{})
}

// nexusCommand runs nexus without privileges and with a fixed environment: no environment variable
// can change the measured configuration.
func nexusCommand(args ...string) *exec.Cmd {
	cmd := exec.Command(nexusBin, args...)
	cmd.Env = []string{"PATH=/none", "HOME=/run/trueopen", "TZ=UTC", "SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt"}
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: nexusUID, Gid: nexusUID, NoSetGroups: false},
		Setsid:     true,
	}
	return cmd
}

// bootstrapKeys lets nexus open or create its keys, saves the sealed file, and prints the public
// identity, which the operator needs to register the Builder with a key kept outside the VM.
func bootstrapKeys(state string) error {
	summary, err := retryTemporary(func() ([]byte, error) {
		return runForJSON("tee", "bootstrap", "--config", nexusConf)
	}, time.Sleep)
	if err != nil {
		return fmt.Errorf("nexus tee bootstrap: %w", err)
	}
	if err := saveSeal(sealFile, state); err != nil {
		return fmt.Errorf("save sealed keys: %w", err)
	}
	// With the chain's current nonces the proofs also fit a key rotation. A Builder that is not
	// registered yet has none.
	if s, err := runForJSON("tee", "pubkeys", "--query-nonces", "--config", nexusConf); err == nil {
		summary = s
	} else {
		logf("chain nonces not available, printing first-registration proofs")
	}
	out.put("TRUEOPEN_PUBLIC_IDENTITY "+string(summary), key)
	return nil
}

// nexusTemporary is the exit code of nexus for a failure that a later attempt may not see, such as
// Google's certificate server being unreachable.
const nexusTemporary = 69

// errTimeout: the command did not finish in time and was killed.
var errTimeout = errors.New("timed out")

// bootstrapDelays are the waits between attempts, about six minutes in all.
var bootstrapDelays = []time.Duration{5 * time.Second, 10 * time.Second, 20 * time.Second, 40 * time.Second,
	time.Minute, time.Minute, time.Minute, time.Minute, time.Minute}

// retryTemporary repeats run while it fails for a temporary reason. Any other failure, such as keys
// that cannot be opened, is final at once.
func retryTemporary(run func() ([]byte, error), sleep func(time.Duration)) ([]byte, error) {
	for i := 0; ; i++ {
		out, err := run()
		var exit *exec.ExitError
		temporary := errors.Is(err, errTimeout) || errors.As(err, &exit) && exit.ExitCode() == nexusTemporary
		if err == nil || !temporary || i == len(bootstrapDelays) {
			return out, err
		}
		logf("keys not ready, attempt %d of %d failed, next in %s: %v", i+1, len(bootstrapDelays)+1, bootstrapDelays[i], err)
		sleep(bootstrapDelays[i])
	}
}

func runForJSON(args ...string) ([]byte, error) {
	cmd := nexusCommand(args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	timer := time.AfterFunc(90*time.Second, func() { _ = cmd.Process.Kill() })
	err := cmd.Wait()
	if !timer.Stop() {
		err = errTimeout
	}
	f := newLogFilter(out.put)
	var doc bytes.Buffer
	for _, line := range strings.Split(stdout.String(), "\n") {
		if strings.HasPrefix(line, `{"time":`) {
			f.line([]byte(line))
			continue
		}
		doc.WriteString(line)
	}
	if err != nil {
		// These commands handle no user data; their error is about configuration or keys.
		return nil, fmt.Errorf("%w: %s", err, printable(stderr.String(), 600))
	}
	return compactJSON(doc.Bytes())
}

// supervise runs the Builder. The storage credentials are the only values it adds to the environment.
func supervise(storageEnv []string) error {
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, unix.SIGTERM, unix.SIGINT)
	go watchPowerButton(stop)
	go heartbeat()
	for {
		cmd := nexusCommand("start", "--config", nexusConf)
		cmd.Env = append(cmd.Env, storageEnv...)
		f := newLogFilter(out.put)
		cmd.Stdout, cmd.Stderr = f, f
		if err := cmd.Start(); err != nil {
			return fmt.Errorf("start nexus: %w", err)
		}
		logf("nexus started")
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		select {
		case err := <-done:
			logf("nexus exited (%v), restarting in %s", err, restartDelay)
			nexusRestarts.Add(1)
			select {
			case <-time.After(restartDelay):
			case <-stop:
				return nil
			}
		case <-stop:
			logf("shutdown requested")
			_ = cmd.Process.Signal(unix.SIGTERM)
			select {
			case <-done:
			case <-time.After(60 * time.Second):
				_ = cmd.Process.Kill()
			}
			return nil
		}
	}
}
