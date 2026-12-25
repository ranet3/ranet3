// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package transport

import (
	"encoding/binary"
	"net"
	"net/netip"
	"runtime"
	"testing"
	"time"
)

// The non-ESP marker and SPI suffice for IKE demultiplexing.
func ikeRequest() []byte {
	return withMarker(binary.BigEndian.AppendUint64(nil, pairTestIKESPI))
}

func firstUnclaimed(t *testing.T, unclaimed <-chan Unclaimed, to netip.AddrPort) Unclaimed {
	t.Helper()
	select {
	case first := <-unclaimed:
		return first
	case <-time.After(arrivalBudget):
		t.Fatalf("the request to %s never reached the hub", to)
		return Unclaimed{}
	}
}

// On Linux, a second loopback address distinguishes the datagram destination from the socket binding.
func TestReceivedEndpointNamesTheAddressItArrivedAt(t *testing.T) {
	reached := []string{"127.0.0.1", "::1"}
	if runtime.GOOS == "linux" {
		reached = append(reached, "127.0.0.2")
	}
	for _, at := range reached {
		t.Run(at, func(t *testing.T) {
			hub, err := NewHub(0, Runtime{Prepare: testPrepare()})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = hub.Close() })
			unclaimed := hub.Listen()
			want := netip.MustParseAddr(at)
			to := netip.AddrPortFrom(want, hub.port)
			conn, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(to))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = conn.Close() })
			if _, err := conn.Write(ikeRequest()); err != nil {
				t.Fatalf("a request to %s: %v", to, err)
			}
			first := firstUnclaimed(t, unclaimed, to)
			if got := first.Endpoint.Local(); got != want {
				t.Errorf("the request to %s came with an endpoint that arrived at %s", to, got)
			}
			if got := first.Endpoint.withoutSource().Local(); got.IsValid() {
				t.Errorf("the endpoint without its source arrived at %s, want none", got)
			}
		})
	}
}

// A handshake needs the count from its first datagram to detect a subsequent network change.
// a reader compares for equality alone, so the count has to grow, since one that came back to an earlier value would make a reading from before the change hold again
func TestHubCountsNetworkChanges(t *testing.T) {
	network := NewMemoryNetwork()
	hub, err := network.NewHub()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = hub.Close() })
	unclaimed := hub.Listen()
	conn, err := network.ListenUDP(net.ParseIP("127.0.0.1"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	to := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), hub.port)
	for changes := range 3 {
		count := hub.Network()
		if _, err := conn.WriteToUDP(ikeRequest(), net.UDPAddrFromAddrPort(to)); err != nil {
			t.Fatal(err)
		}
		if got := firstUnclaimed(t, unclaimed, to).Network; got != count {
			t.Errorf("a datagram after %d changes carries the count %d, want %d", changes, got, count)
		}
		hub.NetworkChanged()
		if got := hub.Network(); got <= count {
			t.Errorf("a change moved the count from %d to %d", count, got)
		}
	}
	var none *Hub
	if got := none.Network(); got != 0 {
		t.Errorf("a nil hub has the count %d, want 0", got)
	}
}

func TestMemoryEndpointNamesTheAddressItArrivedAt(t *testing.T) {
	network := NewMemoryNetwork()
	hub, err := network.NewHub()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = hub.Close() })
	unclaimed := hub.Listen()
	conn, err := network.ListenUDP(net.ParseIP("127.0.0.1"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	to := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.2"), hub.port)
	if _, err := conn.WriteToUDP(ikeRequest(), net.UDPAddrFromAddrPort(to)); err != nil {
		t.Fatal(err)
	}
	first := firstUnclaimed(t, unclaimed, to)
	if got := first.Endpoint.Local(); got != to.Addr() {
		t.Errorf("the request to %s came with an endpoint that arrived at %s", to, got)
	}
	if got := first.Endpoint.withoutSource().Local(); got.IsValid() {
		t.Errorf("the endpoint without its source arrived at %s, want none", got)
	}
	if got := newMemoryEndpoint(to).Local(); got.IsValid() {
		t.Errorf("an endpoint no datagram brought arrived at %s, want none", got)
	}
}
