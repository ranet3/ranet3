// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"net"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/bubble"
	"ranet3.com/pkgs/ranet3/transport"
)

var (
	overIPv4 = net.IPv4(127, 0, 0, 1)
	overIPv6 = net.IPv6loopback
)

// waitingSession is a session as Run serves it toward an address of the family of stored under a path MTU of mtu, with one of the family of waiting waiting for a check where that is not nil
func waitingSession(t *testing.T, stored, waiting net.IP, mtu int) *Session {
	t.Helper()
	mux, err := testNetwork(t).Dial(stored, 4500)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { mux.Close() })
	s := newSession(mux, &transport.Hub{}, testContext(), RekeyTiming{}, func() Suites { return Suites{} }, true, pathMTUOf(mtu))
	s.nat = NATNone
	s.serving.Store(true)
	if waiting != nil {
		away, err := testNetwork(t).Dial(waiting, 4501)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { away.Close() })
		seenGen, hubGen := s.networkGenerations()
		s.candidate = &candidate{endpoint: away.Endpoint(), seenGen: seenGen, hubGen: hubGen}
	}
	return s
}

// a request that goes to an address waiting for a check too steps down to the smaller floor of the two families, and every other message is cut as without that address
// RFC 7383 section 2.5.1 recommends 1280 bytes over IPv6 and 576 over IPv4
func TestRequestStepsDownToTheSmallerFloorOfItsTwoAddresses(t *testing.T) {
	for _, test := range []struct {
		name            string
		stored, waiting net.IP
		mtu             int
		flags           uint8
		// sends is the sends of the backoff the message had under its cut, and want the threshold it goes under next
		sends, want int
	}{
		{"IPv6 while IPv4 waits", overIPv6, overIPv4, 1500, FlagInitiator, stepDownSends, 576},
		{"IPv6 while IPv4 waits, at the IPv6 floor already", overIPv6, overIPv4, 1280, FlagInitiator, stepDownSends, 576},
		{"IPv4 while IPv6 waits", overIPv4, overIPv6, 1500, FlagInitiator, stepDownSends, 576},
		{"IPv6 while IPv6 waits", overIPv6, overIPv6, 1500, FlagInitiator, stepDownSends, 1280},
		{"IPv4 while IPv4 waits", overIPv4, overIPv4, 1500, FlagInitiator, stepDownSends, 576},
		{"IPv6 while none waits", overIPv6, nil, 1500, FlagInitiator, stepDownSends, 1280},
		{"IPv6 while none waits, at the floor already", overIPv6, nil, 1280, FlagInitiator, stepDownSends, 1280},
		{"IPv4 while none waits", overIPv4, nil, 1500, FlagInitiator, stepDownSends, 576},
		{"one send before the step", overIPv6, overIPv4, 1500, FlagInitiator, stepDownSends - 1, 1500},
		{"answer", overIPv6, overIPv4, 1500, FlagInitiator | FlagResponse, stepDownSends, 1500},
	} {
		t.Run(test.name, bubble.Run(func(t *testing.T) {
			s := waitingSession(t, test.stored, test.waiting, test.mtu)
			sent := firstCut(t, s, test.flags)
			before := sent.total
			sent.sends = test.sends
			threshold, size := s.cutFor(sent, 0)
			if _, err := s.sendCut(sent, threshold, size, func([]byte) error { return nil }); err != nil {
				t.Fatal(err)
			}
			if sent.threshold != test.want || (sent.total > before) != (test.want < test.mtu) {
				t.Fatalf("the message went in %d fragments under %d, from %d under %d, want it under %d", sent.total, sent.threshold, before, test.mtu, test.want)
			}
			// the IPv4 floor is that of a datagram to the IPv4 address, whichever of the two that is
			edge := around(s.mux.Endpoint().AddrPort())
			if test.want == 576 {
				edge = 20 + 8 + NonESPMarkerLen
			}
			wantFits(t, sent.datagrams, test.want-edge)
		}))
	}
}

// a probe that a change of the network asks for cuts a request for the stored address alone, since the change left no address to check
func TestProbeAfterAChangeOfTheNetworkCutsForTheStoredAddress(t *testing.T) {
	for name, test := range map[string]struct {
		changed bool
		want    int
	}{"change": {true, 1280}, "no change": {false, 576}} {
		t.Run(name, bubble.Run(func(t *testing.T) {
			s := waitingSession(t, overIPv6, overIPv4, 1500)
			pending, err := s.startRequest(&localRequest{exchange: INFORMATIONAL, inner: []RawPayload{bulkyStatus(2000)}})
			if err != nil {
				t.Fatal(err)
			}
			for pending.sends < stepDownSends {
				s.sendPending(pending)
			}
			if test.changed {
				s.hub.NetworkChanged()
			}
			if _, err := s.probe(pending, true); err != nil {
				t.Fatal(err)
			}
			if pending.threshold != test.want {
				t.Errorf("the probe sent the request under %d, want %d", pending.threshold, test.want)
			}
		}))
	}
}

// the requests of a handshake go out before Run serves the session, and their cut does not look at the address only Run's goroutine may read
func TestRequestBeforeRunIsCutForTheStoredAddressAlone(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		s := waitingSession(t, overIPv6, overIPv4, 1500)
		s.serving.Store(false)
		sent := firstCut(t, s, FlagInitiator)
		sent.sends = stepDownSends
		if threshold, _ := s.cutFor(sent, 0); threshold != 1280 {
			t.Errorf("the request goes under %d, want 1280", threshold)
		}
	})(t)
}
