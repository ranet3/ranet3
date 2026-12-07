// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package babel

import (
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/internal/netstack"
)

// clockReadSpeaker is a speaker whose neighbors, each reachable through a
// session peer, all offer every one of prefixes host routes, the shape of a
// transit server's table
func clockReadSpeaker(t *testing.T, neighbors, prefixes int) (*Speaker, []*neighborState) {
	t.Helper()
	s, err := New(Config{}, Routes{}, Runtime{}, &netstack.Mesh{Routes: netstack.NewRouteTable()})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	var states []*neighborState
	for i := range neighbors {
		n := s.AddPeer(newTestPeer(t, fmt.Sprintf("peer%03d", i), nil).Peer, identity.Identity{}).state
		makeNeighborReachable(n)
		n.helloInterval = 4 * time.Second
		n.addr = netip.AddrFrom16([16]byte{0xfe, 0x80, 14: byte(i >> 8), 15: byte(i)})
		states = append(states, n)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range prefixes {
		for j, n := range states {
			s.routes.update(n, clockReadKey(i), advertisement{routerID: clockReadOrigin(i), seqno: 1, metric: uint16(100 + j)}, time.Hour, now)
		}
	}
	return s, states
}

func clockReadKey(i int) routeKey {
	return routeKey{dest: netip.PrefixFrom(netip.AddrFrom16([16]byte{0xfd, 0, 0, 1, 14: byte(i >> 8), 15: byte(i)}), 128)}
}

func clockReadOrigin(i int) [8]byte { return [8]byte{0xaa, byte(i >> 8), byte(i)} }

// TestPacketReadsTheBootClockOnce is the regression check for a boot clock read
// per route cost. Selection weighs every neighbor's route of each key it
// reselects, and a hold-clock read per route weighed is a system call per
// route where CLOCK_BOOTTIME has no vDSO. A Hello with its IHU and an update
// packet, each handed to Receive as a session's emitter hands it, read the
// clock once however large the table, and so does a sweep, the selection of a
// run-loop pass.
func TestPacketReadsTheBootClockOnce(t *testing.T) {
	boot := neighborHoldNow
	t.Cleanup(func() { neighborHoldNow = boot })
	reads := 0
	neighborHoldNow = func() time.Duration { reads++; return boot() }
	for _, size := range []struct{ neighbors, prefixes int }{{4, 4}, {40, 50}} {
		s, states := clockReadSpeaker(t, size.neighbors, size.prefixes)
		n := states[len(states)-1]
		var updates []RawTLV
		for i := range min(size.prefixes, 25) {
			updates = append(updates, EncodeRouterID(clockReadOrigin(i)), EncodeUpdate(Update{AE: AEIPv6, Plen: 128, Interval: 1600, Seqno: 1, Metric: 50, Prefix: net.IP(clockReadKey(i).dest.Addr().AsSlice())}))
		}
		packets := []struct {
			name    string
			payload []byte
		}{
			{"a Hello with its IHU", EncodePacket([]RawTLV{EncodeHello(Hello{Seqno: 2, Interval: 400}), EncodeIHU(IHU{RxCost: 96, Interval: 400})})},
			{"an update packet", EncodePacket(updates)},
		}
		for _, p := range packets {
			reads = 0
			if !s.Receive(n.peer, buildPacket(n.addr, multicastGroup, p.payload)) {
				t.Fatalf("Receive did not take %s", p.name)
			}
			if reads != 1 {
				t.Errorf("%s at %d neighbors x %d prefixes read the boot clock %d times, want 1", p.name, size.neighbors, size.prefixes, reads)
			}
		}
		reads = 0
		s.mu.Lock()
		s.sweepExpiredLocked(time.Now())
		s.mu.Unlock()
		if reads != 1 {
			t.Errorf("a sweep at %d neighbors x %d prefixes read the boot clock %d times, want 1", size.neighbors, size.prefixes, reads)
		}
		if got := s.routes.entries[clockReadKey(0)].routes[n].rxMetric; got != 50 {
			t.Errorf("after the update at metric 50 %s's route holds metric %d, so the packet did not reach the table", n.peer.ID, got)
		}
	}
}
