// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package transport

import (
	"bytes"
	"net/netip"
	"testing"

	"hegel.dev/go/hegel"

	"ranet3.com/pkgs/ranet3/internal/pbt"
)

// a message of any size between any two addresses of one family arrives as it was sent, naming both of them
// with one bit of its packet changed on the way it is left to the tun, or arrives the same where the bit is one of an IPv6 header no checksum covers, as the hop limit is
func TestOverlayDatagramsArriveWholeOrNotAtAll(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		addresses := hegel.IPAddresses().IPv6()
		header := overlayIPv6Header
		if hegel.Draw(ht, hegel.Booleans()) {
			addresses, header = hegel.IPAddresses().IPv4(), overlayIPv4Header
		}
		family := hegel.Filter(addresses, func(a netip.Addr) bool { return !a.Is4In6() })
		from, to := hegel.Draw(ht, family), hegel.Draw(ht, family)
		size := hegel.Draw(ht, pbt.Spanning(0, overlayMTU-header-overlayUDPHeader-nonESPMarkerLen))
		message := hegel.Draw(ht, hegel.Binary(size, size))

		b := &overlayBind{closed: make(chan struct{}), arrived: make(chan overlayArrival, 2)}
		h := &OverlayHub{Hub: startHub(b, nil, OverlayPort, Runtime{}), mesh: b}
		defer h.Close()
		b.Own = func(addr netip.Addr) bool { return true }
		var carried []byte
		b.Overlay.Send = func(at netip.Addr, raw []byte) error {
			carried = raw
			return nil
		}
		mux, err := h.NewMuxFrom(Pair{Local: from, Remote: netip.AddrPortFrom(to, OverlayPort)})
		if err != nil {
			ht.Fatal(err)
		}
		if err := mux.SendIKE(message); err != nil {
			ht.Fatal(err)
		}
		if len(carried) != header+overlayUDPHeader+nonESPMarkerLen+size {
			ht.Fatalf("a message of %d octets went as a packet of %d", size, len(carried))
		}
		arrived := func() {
			if len(b.arrived) == 0 {
				ht.Fatal("the hub took the packet and handed nothing on")
			}
			got := <-b.arrived
			if !bytes.Equal(got.datagram, withMarker(message)) || got.endpoint.local != to || got.endpoint.remote != netip.AddrPortFrom(from, OverlayPort) {
				ht.Errorf("%x arrived at %s from %s", got.datagram, got.endpoint.local, got.endpoint.remote)
			}
		}
		if !h.Deliver(carried) {
			ht.Fatal("the packet was left to the tun")
		}
		arrived()
		bit := hegel.Draw(ht, pbt.Spanning(0, 8*len(carried)-1))
		carried[bit/8] ^= 1 << (bit % 8)
		if h.Deliver(carried) {
			// a bit of an IPv6 header alone can lie outside both checksums
			if from.Is4() {
				ht.Fatalf("the hub took an IPv4 packet whose octet %d was damaged", bit/8)
			}
			arrived()
		}
	})
}
