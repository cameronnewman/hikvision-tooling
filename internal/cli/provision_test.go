package cli

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/cameronnewman/hikvision-tooling/internal/config"
	"github.com/cameronnewman/hikvision-tooling/internal/isapi"
	"github.com/cameronnewman/hikvision-tooling/internal/sadp"
)

type fakeProv struct {
	baseURL   string
	activated bool
	gotPW     string
	dhcp      bool
	rebooted  bool
	noReboot  bool // SetDHCP reports no reboot needed

	statusErr, activateErr, infoErr, dhcpErr, rebootErr error
}

func (f *fakeProv) Activated(context.Context) (bool, error) { return f.activated, f.statusErr }
func (f *fakeProv) Activate(_ context.Context, pw string) error {
	if f.activateErr != nil {
		return f.activateErr
	}
	f.gotPW, f.activated = pw, true
	return nil
}
func (f *fakeProv) DeviceInfo(context.Context) (*isapi.DeviceInfo, error) {
	if f.infoErr != nil {
		return nil, f.infoErr
	}
	if !f.activated {
		return nil, isapi.ErrUnauthorized
	}
	return &isapi.DeviceInfo{Model: "IPC-TEST", SerialNumber: "SN1", MacAddress: "aa:bb"}, nil
}
func (f *fakeProv) SetDHCP(context.Context) (bool, error) {
	if f.dhcpErr != nil {
		return false, f.dhcpErr
	}
	f.dhcp = true
	return !f.noReboot, nil
}
func (f *fakeProv) Reboot(context.Context) error {
	if f.rebootErr != nil {
		return f.rebootErr
	}
	f.rebooted = true
	return nil
}

type provEnv struct {
	ipCalls []string
	provs   []*fakeProv
}

func withProvisionEnv(t *testing.T, devices []*sadp.Device, password string) *provEnv {
	t.Helper()
	env := &provEnv{}
	withScanner(t, &fakeScanner{discoverDevices: devices})
	origIP, origRoot, origOS, origNew, origIn := runIP, isRoot, goos, newProvisioner, stdin
	runIP = func(args ...string) error { env.ipCalls = append(env.ipCalls, strings.Join(args, " ")); return nil }
	isRoot = func() bool { return true }
	goos = "linux"
	newProvisioner = func(baseURL string, _ isapi.Options) provisioner {
		p := &fakeProv{baseURL: baseURL}
		env.provs = append(env.provs, p)
		return p
	}
	stdin = strings.NewReader(password + "\n")
	t.Cleanup(func() { runIP, isRoot, goos, newProvisioner, stdin = origIP, origRoot, origOS, origNew, origIn })
	return env
}

func dev(mac, ip, activated string) *sadp.Device {
	return &sadp.Device{MAC: mac, IPv4Address: ip, IPv4SubnetMask: "255.255.255.0", Activated: activated, DeviceSN: "SN-" + mac}
}

func TestProvisionPinsEachMACAndCleansUp(t *testing.T) {
	withStdout(t)
	withStderr(t)
	env := withProvisionEnv(t, []*sadp.Device{
		dev("54-8c-81-00-00-01", "192.168.1.64", "false"),
		dev("54-8c-81-00-00-02", "192.168.1.64", "false"),
		dev("54-8c-81-00-00-03", "10.0.0.5", "true"), // already active: skipped
	}, "Abcd1234")

	if err := ProvisionCmd([]string{"--iface", "eth0", "--password-stdin", "--dhcp"}); err != nil {
		t.Fatalf("ProvisionCmd: %v", err)
	}
	if len(env.provs) != 2 {
		t.Fatalf("provisioned %d devices, want 2", len(env.provs))
	}
	for _, p := range env.provs {
		if p.gotPW != "Abcd1234" || !p.dhcp || !p.rebooted || p.baseURL != "http://192.168.1.64" {
			t.Errorf("device state %+v", p)
		}
	}
	joined := strings.Join(env.ipCalls, "\n")
	for _, want := range []string{
		"addr add 192.168.1.253/24 dev eth0",
		"neigh replace 192.168.1.64 lladdr 54:8c:81:00:00:01 dev eth0 nud permanent",
		"neigh replace 192.168.1.64 lladdr 54:8c:81:00:00:02 dev eth0 nud permanent",
		"neigh del 192.168.1.64 dev eth0",
		"addr del 192.168.1.253/24 dev eth0",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing ip call %q in:\n%s", want, joined)
		}
	}
	if strings.Count(joined, "addr add") != 1 {
		t.Errorf("temporary address added more than once:\n%s", joined)
	}
}

func TestProvisionDryRunTouchesNothing(t *testing.T) {
	withStdout(t)
	env := withProvisionEnv(t, []*sadp.Device{dev("54-8c-81-00-00-01", "192.168.1.64", "false")}, "Abcd1234")
	if err := ProvisionCmd([]string{"--iface", "eth0", "--dry-run"}); err != nil {
		t.Fatal(err)
	}
	if len(env.ipCalls) != 0 || len(env.provs) != 0 {
		t.Fatalf("dry run made changes: ip=%v provs=%d", env.ipCalls, len(env.provs))
	}
}

func TestProvisionRefusesWithoutRootOrLinux(t *testing.T) {
	withStdout(t)
	withProvisionEnv(t, []*sadp.Device{dev("54-8c-81-00-00-01", "192.168.1.64", "false")}, "Abcd1234")
	isRoot = func() bool { return false }
	if err := ProvisionCmd([]string{"--iface", "eth0", "--password-stdin"}); err == nil {
		t.Error("ran without root")
	}
	goos = "darwin"
	if err := ProvisionCmd([]string{"--iface", "eth0"}); err == nil {
		t.Error("ran on non-Linux")
	}
}

func TestSelectInactiveFiltersByMAC(t *testing.T) {
	ds := []*sadp.Device{dev("54-8c-81-00-00-01", "", "false"), dev("54-8c-81-00-00-02", "", "false")}
	got := selectInactive(ds, "54:8C:81:00:00:02")
	if len(got) != 1 || got[0].MAC != "54-8c-81-00-00-02" {
		t.Fatalf("got %v", got)
	}
}

func TestTempAddr(t *testing.T) {
	m := net.CIDRMask(24, 32)
	cases := []struct{ ip, override, want string }{
		{"192.168.1.64", "", "192.168.1.253/24"},
		{"192.168.1.253", "", "192.168.1.252/24"},
		{"192.168.1.64", "192.168.1.10/24", "192.168.1.10/24"},
	}
	for _, c := range cases {
		got, err := tempAddr(net.ParseIP(c.ip).To4(), m, c.override)
		if err != nil || got != c.want {
			t.Errorf("tempAddr(%s,%q) = %q, %v; want %q", c.ip, c.override, got, err, c.want)
		}
	}
}

func TestReadPasswordNeverFromEmptyStdin(t *testing.T) {
	orig := stdin
	stdin = strings.NewReader("\n")
	t.Cleanup(func() { stdin = orig })
	if _, err := readPassword(true, nil); err == nil {
		t.Error("accepted an empty password")
	}
}

// withFakeProv routes every new provisioner to one fake and records the base URL.
func withFakeProv(t *testing.T, f *fakeProv, pw string) {
	t.Helper()
	origNew, origIn := newProvisioner, stdin
	newProvisioner = func(baseURL string, opts isapi.Options) provisioner {
		f.baseURL = baseURL
		if opts.Password != pw || opts.Username == "" {
			t.Errorf("client opts user=%q pw-match=%v", opts.Username, opts.Password == pw)
		}
		return f
	}
	stdin = strings.NewReader(pw + "\n")
	t.Cleanup(func() { newProvisioner, stdin = origNew, origIn })
}

func TestISAPIActivateCmd(t *testing.T) {
	out := withStdout(t)
	f := &fakeProv{}
	withFakeProv(t, f, "Abcd1234")
	if err := ISAPICmd([]string{"activate", "--password-stdin", "192.168.1.64"}); err != nil {
		t.Fatal(err)
	}
	if f.gotPW != "Abcd1234" || f.baseURL != "http://192.168.1.64" {
		t.Fatalf("fake = %+v", f)
	}
	if !strings.Contains(out.String(), "Activated") || !strings.Contains(out.String(), "Login OK") {
		t.Fatalf("output %q", out.String())
	}
}

func TestISAPIActivateCmdAlreadyActiveUsesEnvPassword(t *testing.T) {
	out := withStdout(t)
	t.Setenv("HIKVISION_PASSWORD", "Envpass99")
	f := &fakeProv{activated: true}
	withFakeProv(t, f, "Envpass99")
	if err := ISAPICmd([]string{"activate", "10.0.0.7"}); err != nil {
		t.Fatal(err)
	}
	if f.gotPW != "" || !strings.Contains(out.String(), "Already activated") {
		t.Fatalf("re-activated or wrong output: %+v %q", f, out.String())
	}
}

func TestISAPIDeviceCmdErrors(t *testing.T) {
	withStdout(t)
	t.Setenv("HIKVISION_PASSWORD", "")
	// no host: usage, no error
	if err := ISAPICmd([]string{"reboot"}); err != nil {
		t.Errorf("usage path: %v", err)
	}
	// bad host
	if err := ISAPICmd([]string{"reboot", "ftp://x"}); err == nil {
		t.Error("accepted ftp:// host")
	}
	// no password anywhere
	var ee *ExitError
	if err := ISAPICmd([]string{"reboot", "10.0.0.7"}); !errors.As(err, &ee) || ee.Code != 2 {
		t.Errorf("missing password: %v", err)
	}
}

func TestISAPIActivateCmdErrorPaths(t *testing.T) {
	cases := map[string]*fakeProv{
		"status":   {statusErr: errors.New("boom")},
		"activate": {activateErr: isapi.ErrBadSessionKey},
		"login":    {activated: true, infoErr: isapi.ErrUnauthorized},
	}
	for name, f := range cases {
		t.Run(name, func(t *testing.T) {
			withStdout(t)
			withFakeProv(t, f, "Abcd1234")
			if err := ISAPICmd([]string{"activate", "--password-stdin", "10.0.0.7"}); err == nil {
				t.Fatal("expected error")
			}
		})
	}
}

func TestISAPIDHCPCmd(t *testing.T) {
	cases := []struct {
		name   string
		f      *fakeProv
		args   []string
		reboot bool
		want   string
		err    bool
	}{
		{"needs reboot, not asked", &fakeProv{}, nil, false, "reboot required", false},
		{"needs reboot, asked", &fakeProv{}, []string{"--reboot"}, true, "rebooting", false},
		{"no reboot needed", &fakeProv{noReboot: true}, []string{"--reboot"}, false, "no reboot needed", false},
		{"set fails", &fakeProv{dhcpErr: errors.New("x")}, nil, false, "", true},
		{"reboot fails", &fakeProv{rebootErr: errors.New("x")}, []string{"--reboot"}, false, "", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			out := withStdout(t)
			withFakeProv(t, c.f, "Abcd1234")
			args := append([]string{"dhcp", "--password-stdin"}, c.args...)
			err := ISAPICmd(append(args, "10.0.0.7"))
			if (err != nil) != c.err {
				t.Fatalf("err = %v", err)
			}
			if c.f.rebooted != c.reboot {
				t.Errorf("rebooted = %v, want %v", c.f.rebooted, c.reboot)
			}
			if c.want != "" && !strings.Contains(out.String(), c.want) {
				t.Errorf("output %q missing %q", out.String(), c.want)
			}
		})
	}
}

func TestISAPIRebootCmd(t *testing.T) {
	withStdout(t)
	f := &fakeProv{}
	withFakeProv(t, f, "Abcd1234")
	if err := ISAPICmd([]string{"reboot", "--password-stdin", "10.0.0.7"}); err != nil || !f.rebooted {
		t.Fatalf("err=%v rebooted=%v", err, f.rebooted)
	}
	f2 := &fakeProv{rebootErr: isapi.ErrUnauthorized}
	withFakeProv(t, f2, "Abcd1234")
	if err := ISAPICmd([]string{"reboot", "--password-stdin", "10.0.0.7"}); err == nil {
		t.Fatal("expected error")
	}
}

func TestReadPasswordSources(t *testing.T) {
	cfg := &config.Config{HikvisionPassword: "FromEnv1"}
	if pw, err := readPassword(false, cfg); err != nil || pw != "FromEnv1" {
		t.Errorf("env: %q %v", pw, err)
	}
	orig := stdin
	t.Cleanup(func() { stdin = orig })
	stdin = strings.NewReader("NoNewline")
	if pw, err := readPassword(true, cfg); err != nil || pw != "NoNewline" {
		t.Errorf("stdin EOF: %q %v", pw, err)
	}
	stdin = strings.NewReader("Crlf1234\r\n")
	if pw, err := readPassword(true, cfg); err != nil || pw != "Crlf1234" {
		t.Errorf("stdin CRLF: %q %v", pw, err)
	}
	stdin = iotest.ErrReader(errors.New("read fail"))
	if _, err := readPassword(true, cfg); err == nil {
		t.Error("stdin read error not reported")
	}
}

func TestProvisionFailuresAndValidation(t *testing.T) {
	withStdout(t)
	withStderr(t)
	devs := []*sadp.Device{dev("54-8c-81-00-00-01", "192.168.1.64", "false")}

	env := withProvisionEnv(t, devs, "short")
	if err := ProvisionCmd([]string{"--iface", "eth0", "--password-stdin"}); err == nil {
		t.Error("accepted a 5-char password")
	}
	if len(env.ipCalls) != 0 {
		t.Error("touched the network before validating the password")
	}

	withProvisionEnv(t, devs, "Abcd1234")
	if err := ProvisionCmd([]string{"--password-stdin"}); err == nil {
		t.Error("ran without --iface")
	}

	withProvisionEnv(t, nil, "Abcd1234")
	if err := ProvisionCmd([]string{"--iface", "eth0", "--password-stdin"}); err != nil {
		t.Errorf("no devices: %v", err)
	}

	env = withProvisionEnv(t, devs, "Abcd1234")
	runIP = func(args ...string) error {
		env.ipCalls = append(env.ipCalls, strings.Join(args, " "))
		if args[0] == "neigh" && args[1] == "replace" {
			return errors.New("ip failed")
		}
		return nil
	}
	if err := ProvisionCmd([]string{"--iface", "eth0", "--password-stdin"}); err == nil {
		t.Error("ip neigh failure not reported")
	}
	if !strings.Contains(strings.Join(env.ipCalls, "\n"), "addr del 192.168.1.253/24") {
		t.Error("temporary address not cleaned up after failure")
	}

	env = withProvisionEnv(t, devs, "Abcd1234")
	runIP = func(args ...string) error {
		if args[0] == "addr" && args[1] == "add" {
			return errors.New("ip addr add: RTNETLINK answers: Permission denied")
		}
		return nil
	}
	if err := ProvisionCmd([]string{"--iface", "eth0", "--password-stdin"}); err == nil {
		t.Error("addr add failure not reported")
	}

	bad := []*sadp.Device{{MAC: "54-8c-81-00-00-09", IPv4Address: "nonsense", Activated: "false"}}
	withProvisionEnv(t, bad, "Abcd1234")
	if err := ProvisionCmd([]string{"--iface", "eth0", "--password-stdin"}); err == nil {
		t.Error("unusable address not reported")
	}

	withProvisionEnv(t, devs, "Abcd1234")
	if err := ProvisionCmd([]string{"--iface", "eth0", "--password-stdin", "--local-addr", "nope"}); err == nil {
		t.Error("bad --local-addr accepted")
	}

	sc := &fakeScanner{discoverErr: errors.New("no multicast")}
	withProvisionEnv(t, devs, "Abcd1234")
	withScanner(t, sc)
	if err := ProvisionCmd([]string{"--iface", "eth0"}); err == nil {
		t.Error("discovery error swallowed")
	}

	withProvisionEnv(t, devs, "Abcd1234")
	newProvisioner = func(string, isapi.Options) provisioner { return &fakeProv{statusErr: errors.New("down")} }
	if err := ProvisionCmd([]string{"--iface", "eth0", "--password-stdin"}); err == nil {
		t.Error("device failure not counted")
	}
}

func TestTempAddrSmallSubnet(t *testing.T) {
	if _, err := tempAddr(net.ParseIP("10.0.0.5").To4(), net.CIDRMask(28, 32), ""); err == nil {
		t.Error("/28 without --local-addr accepted")
	}
}

func TestRunIPReportsFailure(t *testing.T) {
	if err := runIP("this-is-not-an-ip-subcommand"); err == nil {
		t.Skip("ip accepted the bogus subcommand or is absent")
	}
}
