//go:build linux

package network

import "os/exec"

// defaultArpCommand reads the kernel's neighbour table directly: net-tools
// (`arp`) is no longer installed by default on current Debian/Raspberry Pi OS.
// /proc/net/arp lines are "IP HWtype Flags HWaddress Mask Device", which
// ParseARPLine already handles; the header line is skipped because its first
// field is not an IP.
func defaultArpCommand() *exec.Cmd { return exec.Command("cat", "/proc/net/arp") }

func defaultPingCommand(ip string) *exec.Cmd {
	return exec.Command("ping", "-c", "1", "-W", "1", ip) // #nosec G204 -- ip validated by net.ParseIP in PingHost
}
