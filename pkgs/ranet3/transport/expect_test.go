// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package transport

import (
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"
)

// a pair whose local address the host does not hold sends nothing, where a dialed mux reaches the same peer from the address the kernel chooses
func TestPairFromAnAddressTheHostLacksSendsNothing(t *testing.T) {
	for _, family := range []struct{ network, loopback, lacks string }{
		{"udp4", "127.0.0.1", "192.0.2.77"},
		{"udp6", "::1", "2001:db8::77"},
	} {
		t.Run(family.network, func(t *testing.T) {
			hub, peer, mux := pairHub(t, family.network, family.loopback)
			remote := peer.LocalAddr().(*net.UDPAddr).AddrPort()
			lacking, err := hub.NewMuxFrom(Pair{Local: netip.MustParseAddr(family.lacks), Remote: remote})
			if err != nil {
				t.Fatal(err)
			}
			if err := lacking.SendIKE([]byte("lacking")); !errors.Is(err, ErrSourceRefused) {
				t.Errorf("a send from %s answered %v, want %v", family.lacks, err, ErrSourceRefused)
			}
			if err := mux.SendIKE([]byte("dialed")); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, readBufferSize)
			if err := peer.SetReadDeadline(time.Now().Add(arrivalBudget)); err != nil {
				t.Fatal(err)
			}
			n, _, err := peer.ReadFromUDPAddrPort(buf)
			if err != nil {
				t.Fatal(err)
			}
			if got := string(buf[:n]); got != string(withMarker([]byte("dialed"))) {
				t.Errorf("the peer read %q first, want the dialed mux's", got)
			}
		})
	}
}

// a pair names its interface as it names its address, so one that names an interface the host lacks sends nothing
func TestPairOnAnAbsentInterfaceSendsNothing(t *testing.T) {
	links, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	absent := 1
	for _, link := range links {
		absent = max(absent, link.Index+1)
	}
	for _, family := range []struct{ network, loopback string }{{"udp4", "127.0.0.1"}, {"udp6", "::1"}} {
		t.Run(family.network, func(t *testing.T) {
			hub, peer, dialed := pairHub(t, family.network, family.loopback)
			mux, err := hub.NewMuxFrom(Pair{Local: netip.MustParseAddr(family.loopback), Interface: absent, Remote: peer.LocalAddr().(*net.UDPAddr).AddrPort()})
			if err != nil {
				t.Fatal(err)
			}
			if err := mux.SendIKE([]byte("elsewhere")); !errors.Is(err, ErrSourceRefused) {
				t.Errorf("a send from %s on interface %d, which the host lacks, answered %v, want %v", family.loopback, absent, err, ErrSourceRefused)
			}
			if err := dialed.SendIKE([]byte("dialed")); err != nil {
				t.Fatal(err)
			}
			readFrom(t, peer, withMarker([]byte("dialed")))
		})
	}
}

func TestPairOfTwoFamiliesIsRefused(t *testing.T) {
	hub, _, _ := pairHub(t, "udp4", "127.0.0.1")
	v4, v6 := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")
	for _, p := range []Pair{
		{Local: v4, Remote: netip.AddrPortFrom(v6, 4500)},
		{Local: v6, Remote: netip.AddrPortFrom(v4, 4500)},
		{Remote: netip.AddrPortFrom(v4, 4500)},
		{Local: v4},
	} {
		if _, err := hub.NewMuxFrom(p); err == nil {
			t.Errorf("a mux goes from %q to %q", p.Local, p.Remote)
		}
	}
	mapped := Pair{Local: netip.AddrFrom16(v4.As16()), Remote: netip.AddrPortFrom(v4, 4500)}
	if _, err := hub.NewMuxFrom(mapped); err != nil {
		t.Errorf("an IPv4 address in its IPv6 form: %v", err)
	}
}
