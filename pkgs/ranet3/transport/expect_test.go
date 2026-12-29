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

// the end that expects a message sends one octet, which the other end's hub counts and leaves unanswered
// its tagged message then reaches the attempt on a hub that does not listen, and the answer comes back to the mux that dialed
// a message without a tag from the same address and port is refused, as it is once the attempt ended
func TestAttemptMeetsOverTheSocket(t *testing.T) {
	for _, loopback := range []string{"127.0.0.1", "::1"} {
		t.Run(loopback, func(t *testing.T) {
			at := netip.MustParseAddr(loopback)
			var hubs [2]*Hub
			for i := range hubs {
				hub, err := NewHub(0, Runtime{Prepare: testPrepare()})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = hub.Close() })
				hubs[i] = hub
			}
			dialing, answering := hubs[0], hubs[1]
			expected, err := answering.Expect(Pair{Local: at, Remote: netip.AddrPortFrom(at, dialing.port)}, readTag(1))
			if err != nil {
				t.Fatal(err)
			}
			counts := func(what string, count func() uint64, want uint64) {
				t.Helper()
				for deadline := time.Now().Add(arrivalBudget); count() != want; time.Sleep(pollInterval) {
					if time.Now().After(deadline) {
						t.Fatalf("%s counts %d, want %d", what, count(), want)
					}
				}
			}
			if err := expected.Open(); err != nil {
				t.Fatal(err)
			}
			counts("the dialing hub's keepalives", dialing.Keepalives, 1)
			mux, err := dialing.NewMuxFrom(Pair{Local: at, Remote: netip.AddrPortFrom(at, answering.port)})
			if err != nil {
				t.Fatal(err)
			}
			if err := mux.RegisterIKE(7); err != nil {
				t.Fatal(err)
			}
			request := taggedMessage(7, 1)
			if err := mux.SendIKE(request); err != nil {
				t.Fatal(err)
			}
			first := firstUnclaimed(t, expected.Unclaimed(), netip.AddrPortFrom(at, answering.port))
			if string(first.Raw) != string(request) || first.Endpoint.Local() != at || first.Endpoint.AddrPort() != netip.AddrPortFrom(at, dialing.port) {
				t.Errorf("the attempt got %x at %s from %s", first.Raw, first.Endpoint.Local(), first.Endpoint)
			}
			if on, err := net.InterfaceByIndex(first.Interface); err != nil || on.Flags&net.FlagLoopback == 0 {
				t.Errorf("the request came in on interface %d, want that of the loopback: %v", first.Interface, err)
			}
			answer := []byte("answer")
			if err := answering.SendIKETo(append(ikeMessage(7, 8), answer...), first.Endpoint); err != nil {
				t.Fatal(err)
			}
			if raw, _, err := mux.RecvIKEFromUntil(time.Now().Add(arrivalBudget)); err != nil || string(raw[8:]) != string(answer) {
				t.Errorf("the mux that dialed got %q, %v", raw, err)
			}
			if err := mux.SendIKE(taggedMessage(7, 0)); err != nil {
				t.Fatal(err)
			}
			counts("the answering hub's refusals", answering.Refused, 1)
			expected.Close()
			if err := expected.Open(); !errors.Is(err, net.ErrClosed) {
				t.Errorf("an octet once the attempt ended answered %v, want %v", err, net.ErrClosed)
			}
			if err := mux.SendIKE(request); err != nil {
				t.Fatal(err)
			}
			counts("the answering hub's refusals", answering.Refused, 2)
			if got := refusedByLabel(answering)["unknown_ike"]; got != 2 || len(expected.Unclaimed()) != 0 || answering.Keepalives() != 0 || dialing.Refused() != 0 {
				t.Errorf("the answering hub refused %d as unknown, holds %d and counts %d keepalives, the dialing one refused %d",
					got, len(expected.Unclaimed()), answering.Keepalives(), dialing.Refused())
			}
		})
	}
}
