package cli

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/cameronnewman/hikvision-tooling/internal/config"
	"github.com/cameronnewman/hikvision-tooling/internal/isapi"
	"github.com/cameronnewman/hikvision-tooling/internal/logger"
	"github.com/cameronnewman/hikvision-tooling/internal/sadp"
)

// provisioner is the subset of *isapi.Client used by activate/dhcp/reboot and
// provision; tests substitute a fake.
type provisioner interface {
	Activated(ctx context.Context) (bool, error)
	Activate(ctx context.Context, password string) error
	DeviceInfo(ctx context.Context) (*isapi.DeviceInfo, error)
	SetDHCP(ctx context.Context) (bool, error)
	Reboot(ctx context.Context) error
}

var (
	newProvisioner           = func(baseURL string, opts isapi.Options) provisioner { return isapi.New(baseURL, opts) }
	stdin          io.Reader = os.Stdin
	// runIP runs `ip <args>` (Linux iproute2); swapped in tests.
	runIP = func(args ...string) error {
		out, err := exec.Command("ip", args...).CombinedOutput() // #nosec G204 -- fixed binary, args built from parsed IPs/MACs
		if err != nil {
			return fmt.Errorf("ip %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
		}
		return nil
	}
	isRoot = func() bool { return os.Geteuid() == 0 }
	goos   = runtime.GOOS
)

// readPassword takes the password from stdin (first line) when fromStdin is
// set, else from HIKVISION_PASSWORD. Passwords are never taken from argv,
// where other local users could read them from the process list.
func readPassword(fromStdin bool, cfg *config.Config) (string, error) {
	if fromStdin {
		line, err := bufio.NewReader(stdin).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return "", fmt.Errorf("read password from stdin: %w", err)
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			return "", errors.New("empty password on stdin")
		}
		return line, nil
	}
	if cfg.HikvisionPassword == "" {
		return "", &ExitError{Code: 2, Err: errors.New("no password: set HIKVISION_PASSWORD or pass --password-stdin")}
	}
	return cfg.HikvisionPassword, nil
}

type deviceFlags struct {
	username      *string
	passwordStdin *bool
	insecure      *bool
	timeout       *time.Duration
}

func addDeviceFlags(fs *flag.FlagSet, cfg *config.Config) deviceFlags {
	user := cfg.HikvisionUsername
	if user == "" {
		user = "admin"
	}
	return deviceFlags{
		username:      fs.String("username", user, "ISAPI username (defaults to HIKVISION_USERNAME, else admin)"),
		passwordStdin: fs.Bool("password-stdin", false, "Read the password from the first line of stdin (else HIKVISION_PASSWORD)"),
		insecure:      fs.Bool("insecure", false, "Skip TLS certificate verification"),
		timeout:       fs.Duration("timeout", cfg.HTTPTimeout, "Per-request timeout"),
	}
}

// isapiActivateCmd: sadp isapi activate <HOST>
func isapiActivateCmd(args []string) error {
	return isapiDeviceCmd("activate", args, func(ctx context.Context, c provisioner, pw string, _ *flag.FlagSet) error {
		return activateOne(ctx, c, pw)
	})
}

// isapiDHCPCmd: sadp isapi dhcp <HOST> [--reboot]
func isapiDHCPCmd(args []string) error {
	var reboot *bool
	return isapiDeviceCmdWith("dhcp", args, func(fs *flag.FlagSet) {
		reboot = fs.Bool("reboot", false, "Reboot afterwards if the device needs it for the change to apply")
	}, func(ctx context.Context, c provisioner, _ string, _ *flag.FlagSet) error {
		return dhcpOne(ctx, c, *reboot)
	})
}

// isapiRebootCmd: sadp isapi reboot <HOST>
func isapiRebootCmd(args []string) error {
	return isapiDeviceCmd("reboot", args, func(ctx context.Context, c provisioner, _ string, _ *flag.FlagSet) error {
		if err := c.Reboot(ctx); err != nil {
			return mapISAPIError(err)
		}
		out("Reboot requested")
		return nil
	})
}

type deviceAction func(ctx context.Context, c provisioner, password string, fs *flag.FlagSet) error

func isapiDeviceCmd(name string, args []string, act deviceAction) error {
	return isapiDeviceCmdWith(name, args, nil, act)
}

func isapiDeviceCmdWith(name string, args []string, extra func(*flag.FlagSet), act deviceAction) error {
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("failed to load config: %w", err)
	}
	fs := flag.NewFlagSet("isapi "+name, flag.ExitOnError)
	df := addDeviceFlags(fs, cfg)
	if extra != nil {
		extra(fs)
	}
	_ = fs.Parse(args)
	if fs.NArg() < 1 {
		outf("Usage: sadp isapi %s [options] <HOST>\n\nOptions:\n", name)
		fs.PrintDefaults()
		return nil
	}
	baseURL, err := normalizeISAPIHost(fs.Arg(0))
	if err != nil {
		return fmt.Errorf("invalid host: %w", err)
	}
	pw, err := readPassword(*df.passwordStdin, cfg)
	if err != nil {
		return err
	}
	c := newProvisioner(baseURL, isapi.Options{Username: *df.username, Password: pw, Timeout: *df.timeout, InsecureSkipVerify: *df.insecure})
	ctx, cancel := context.WithTimeout(context.Background(), 4**df.timeout)
	defer cancel()
	return act(ctx, c, pw, fs)
}

// activateOne activates (if needed) and proves the password works by logging in.
func activateOne(ctx context.Context, c provisioner, pw string) error {
	ok, err := c.Activated(ctx)
	if err != nil {
		return mapISAPIError(err)
	}
	if ok {
		out("Already activated")
	} else {
		if err := c.Activate(ctx, pw); err != nil {
			return mapISAPIError(err)
		}
		out("Activated")
	}
	info, err := c.DeviceInfo(ctx)
	if err != nil {
		return mapISAPIError(fmt.Errorf("login check after activation: %w", err))
	}
	outf("Login OK: %s %s %s\n", info.Model, info.SerialNumber, info.MacAddress)
	return nil
}

func dhcpOne(ctx context.Context, c provisioner, reboot bool) error {
	need, err := c.SetDHCP(ctx)
	if err != nil {
		return mapISAPIError(err)
	}
	switch {
	case !need:
		out("DHCP set (no reboot needed, or already on DHCP)")
	case reboot:
		if err := c.Reboot(ctx); err != nil {
			return mapISAPIError(err)
		}
		out("DHCP set; rebooting to apply")
	default:
		out("DHCP set; reboot required to apply (sadp isapi reboot, or pass --reboot)")
	}
	return nil
}

// ProvisionCmd handles `sadp provision`: it activates every inactive device SADP finds,
// even when they all share the factory IP, and optionally moves them to DHCP.
//
// Factory-fresh cameras all answer on the same address (e.g. 192.168.1.64),
// so plain HTTP can't tell them apart. On Linux, as root, provision adds a
// temporary address in the devices' subnet and pins the neighbour (ARP) entry
// for the shared IP to one device's MAC at a time, so each request reaches
// exactly that device. Everything it adds is removed on exit.
func ProvisionCmd(args []string) error {
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("failed to load config: %w", err)
	}
	fs := flag.NewFlagSet("provision", flag.ExitOnError)
	df := addDeviceFlags(fs, cfg)
	iface := fs.String("iface", "", "Network interface on the cameras' LAN (required)")
	localAddr := fs.String("local-addr", "", "Temporary address/prefix for this host in the devices' subnet (default: .253 of that subnet)")
	dhcp := fs.Bool("dhcp", false, "Switch each activated device to DHCP and reboot it")
	macs := fs.String("mac", "", "Only these MACs (comma-separated)")
	dryRun := fs.Bool("dry-run", false, "List what would be provisioned and stop")
	sadpTimeout := fs.Duration("sadp-timeout", cfg.SADPTimeout, "SADP discovery timeout")
	debug := fs.Bool("debug", cfg.Debug, "Enable debug output")
	_ = fs.Parse(args)

	if goos != "linux" {
		return errors.New("provision needs Linux (iproute2) to pin neighbour entries; on other systems activate one camera at a time with `sadp isapi activate`")
	}
	if *iface == "" {
		return errors.New("--iface is required (the interface on the cameras' LAN)")
	}

	log := logger.New(*debug)
	defer func() { _ = log.Sync() }()
	devices, err := newSADPScanner(*sadpTimeout, log).Discover()
	if err != nil {
		return err
	}
	targets := selectInactive(devices, *macs)
	outf("Found %d device(s), %d inactive to provision\n", len(devices), len(targets))
	for _, d := range targets {
		outf("  %s  %-15s  %s\n", d.MAC, d.IPv4Address, d.DeviceSN)
	}
	if len(targets) == 0 || *dryRun {
		return nil
	}
	if !isRoot() {
		return &ExitError{Code: 2, Err: errors.New("provision must run as root to add a temporary address and pin neighbour entries")}
	}
	pw, err := readPassword(*df.passwordStdin, cfg)
	if err != nil {
		return err
	}
	if n := len(pw); n < isapi.MinPasswordLen || n > isapi.MaxPasswordLen {
		return fmt.Errorf("password must be %d-%d characters", isapi.MinPasswordLen, isapi.MaxPasswordLen)
	}

	var failed int
	added := map[string]bool{}
	defer func() {
		for a := range added {
			if err := runIP("addr", "del", a, "dev", *iface); err != nil {
				errf("cleanup: %v\n", err)
			}
		}
	}()
	for _, d := range targets {
		if err := provisionOne(d, *iface, *localAddr, added, pw, df, *dhcp); err != nil {
			failed++
			errf("%s: %v\n", d.MAC, err)
		}
	}
	outf("\nDone: %d ok, %d failed\n", len(targets)-failed, failed)
	if failed > 0 {
		return fmt.Errorf("%d device(s) failed", failed)
	}
	return nil
}

func provisionOne(d *sadp.Device, iface, localAddr string, added map[string]bool, pw string, df deviceFlags, dhcp bool) error {
	outf("\n== %s (%s)\n", d.MAC, d.DeviceSN)
	ip := net.ParseIP(d.IPv4Address).To4()
	mask := net.IPMask(net.ParseIP(d.IPv4SubnetMask).To4())
	if ip == nil || mask == nil {
		return fmt.Errorf("unusable address %q/%q", d.IPv4Address, d.IPv4SubnetMask)
	}
	la, err := tempAddr(ip, mask, localAddr)
	if err != nil {
		return err
	}
	if !added[la] {
		if err := runIP("addr", "add", la, "dev", iface); err != nil && !strings.Contains(err.Error(), "File exists") {
			return err
		}
		added[la] = true
	}
	mac := strings.ToLower(strings.ReplaceAll(d.MAC, "-", ":"))
	if err := runIP("neigh", "replace", ip.String(), "lladdr", mac, "dev", iface, "nud", "permanent"); err != nil {
		return err
	}
	defer func() { _ = runIP("neigh", "del", ip.String(), "dev", iface) }()

	c := newProvisioner("http://"+ip.String(), isapi.Options{Username: *df.username, Password: pw, Timeout: *df.timeout, InsecureSkipVerify: *df.insecure})
	ctx, cancel := context.WithTimeout(context.Background(), 6**df.timeout)
	defer cancel()
	if err := activateOne(ctx, c, pw); err != nil {
		return err
	}
	if dhcp {
		return dhcpOne(ctx, c, true)
	}
	return nil
}

// selectInactive returns devices with Activated=false, optionally limited to macs.
func selectInactive(devices []*sadp.Device, macs string) []*sadp.Device {
	want := map[string]bool{}
	for _, m := range strings.Split(macs, ",") {
		if m = normMAC(m); m != "" {
			want[m] = true
		}
	}
	var outDevs []*sadp.Device
	for _, d := range devices {
		if d.Activated != "false" {
			continue
		}
		if len(want) > 0 && !want[normMAC(d.MAC)] {
			continue
		}
		outDevs = append(outDevs, d)
	}
	return outDevs
}

func normMAC(m string) string {
	m = strings.ToLower(strings.TrimSpace(m))
	return strings.NewReplacer("-", "", ":", "", ".", "").Replace(m)
}

// tempAddr picks this host's temporary address in the device's subnet: the
// override if given, else .253 of the subnet (.252 if the device is on .253).
func tempAddr(ip net.IP, mask net.IPMask, override string) (string, error) {
	ones, _ := mask.Size()
	if override != "" {
		if _, _, err := net.ParseCIDR(override); err != nil {
			return "", fmt.Errorf("--local-addr: %w", err)
		}
		return override, nil
	}
	if ones > 24 {
		return "", errors.New("subnet smaller than /24: pass --local-addr")
	}
	host := ip.Mask(mask)
	host[3] = 253
	if host.Equal(ip) {
		host[3] = 252
	}
	return fmt.Sprintf("%s/%d", host, ones), nil
}
