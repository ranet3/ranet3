// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package transport

import (
	"net"
	"net/netip"
	"testing"
)

// an endpoint names an IPv4 address it arrived at in its 4-octet form, whether its source holds that form or the 16-octet one net.IPv4 gives, so it compares equal to the address a peer names
func TestEndpointNamesAnIPv4ArrivalInItsOwnForm(t *testing.T) {
	want := netip.MustParseAddr("192.0.2.1")
	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 1), Port: 4500}
	for name, source := range map[string]net.IP{"4 octets": net.IPv4(192, 0, 2, 1).To4(), "16 octets": net.IPv4(192, 0, 2, 1)} {
		if got := pinnedEndpoint(peer, source, 1, false).Local(); got != want {
			t.Errorf("a source of %s arrived at %s, want %s", name, got, want)
		}
	}
}
