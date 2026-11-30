// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build darwin && !ios

package dns

import (
	"net/netip"
	"unsafe"

	"golang.org/x/sys/unix"
)

// controlSize holds the one packet information message of either family
var controlSize = unix.CmsgSpace(int(max(unsafe.Sizeof(unix.Inet4Pktinfo{}), unsafe.Sizeof(unix.Inet6Pktinfo{}))))

// refusal is why cap.dns does not load here, empty where it does
const refusal = "dns: cap.dns is refused on darwin until a query a session delivers through the utun is shown refused there"

// listenAddresses is the address a listener binds in each family. darwin's
// loopback holds 127.0.0.1 and no other address of 127.0.0.0/8 unless one is
// added to it.
var listenAddresses = []netip.Addr{netip.AddrFrom4([4]byte{127, 0, 0, 1}), netip.IPv6Loopback()}
