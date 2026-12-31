// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build darwin

package client

import "golang.org/x/sys/unix"

// forwardingEnabled reports whether this host forwards, per family, nil for a
// family whose setting it cannot read. See the linux file for what it decides.
// A Mac is not necessarily a leaf: anything that turns on subnet routing,
// tailscale among them, sets these.
func forwardingEnabled() (v4, v6 *bool) {
	return sysctlIsOne("net.inet.ip.forwarding"), sysctlIsOne("net.inet6.ip6.forwarding")
}

// forwardedFollowsTheMode is true: cap.exit is routes in the one table, and
// this build has no rule that routes a forwarded packet by the link it arrived
// on, nor one that tells a service's answer from a connection the host opens
const forwardedFollowsTheMode = true

func sysctlIsOne(name string) *bool {
	value, err := unix.SysctlUint32(name)
	if err != nil {
		return nil
	}
	return new(value != 0)
}

// Sysctl reads no setting, since the paths the kernel exit names are linux's
// and this build carries no kernel exit
func Sysctl(string) string { return "" }
