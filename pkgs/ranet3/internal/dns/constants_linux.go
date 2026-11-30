// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package dns

import (
	"net/netip"
	"unsafe"

	"golang.org/x/sys/unix"
)

// controlSize holds the one packet information message of either family
var controlSize = unix.CmsgSpace(int(max(unsafe.Sizeof(unix.Inet4Pktinfo{}), unsafe.Sizeof(unix.Inet6Pktinfo{}))))

// refusal is why cap.dns does not load here, empty where it does
const refusal = ""

// listenAddresses is the address a listener binds in each family. Linux
// holds all of 127.0.0.0/8 on its loopback, and this one is neither of
// systemd-resolved's stubs, 127.0.0.53 and 127.0.0.54.
var listenAddresses = []netip.Addr{netip.AddrFrom4([4]byte{127, 0, 0, 153}), netip.IPv6Loopback()}
