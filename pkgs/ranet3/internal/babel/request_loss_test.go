// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package babel

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/internal/netstack"
)

// flapFixture is a relay whose neighbor m holds the selected route for one prefix
// every holder offers the same origin at a worse metric than the relay has advertised, so each of their routes is unfeasible
type flapFixture struct {
	*Speaker
	t       *testing.T
	now     time.Time
	m       *neighborState
	holders []*neighborState
	peers   []*testPeer
	key     routeKey
	next    uint32
}

const flapHolders = 8

func newFlapFixture(t *testing.T) *flapFixture {
	t.Helper()
	f := &flapFixture{t: t, now: time.Now(), key: routeKey{dest: netip.MustParsePrefix("2001:db8:1::/64")}}
	oldWall, oldHold, oldLead := wallNow, neighborHoldNow, startLead
	startLead = 24 * time.Hour
	start := f.now
	neighborHoldNow = func() time.Duration { return 2*time.Hour + f.now.Sub(start) }
	wallNow = func() time.Time { return f.now }
	t.Cleanup(func() { wallNow, neighborHoldNow, startLead = oldWall, oldHold, oldLead })
	s, err := New(Config{}, Routes{}, Runtime{RouterID: routerID("self")}, &netstack.Mesh{Routes: netstack.NewRouteTable()})
	if err != nil {
		t.Fatal(err)
	}
	f.Speaker = s
	add := func(id string) *neighborState {
		p := newHeldPeer(t, id, nil)
		h := s.AddPeer(p.Peer, identity.Identity{})
		t.Cleanup(h.Close)
		makeNeighborReachable(h.state)
		h.state.addr, h.state.sentHello = s.linkLocal, true
		f.peers = append(f.peers, p)
		return h.state
	}
	f.m = add("m")
	for i := range flapHolders {
		f.holders = append(f.holders, add(fmt.Sprintf("h%02d", i)))
	}
	f.update(f.m, f.origin(100, 0))
	f.advertise()
	worse := f.origin(100, 192)
	for _, n := range f.holders {
		f.update(n, worse)
	}
	e, fd := s.routes.entries[f.key], s.routes.sources[sourceKey{route: f.key, routerID: routerID("o")}]
	if e == nil || e.selected.neighbor != f.m || len(e.routes) != 1+flapHolders ||
		fd == nil || fd.reserved || s.routes.feasible(f.key, worse, f.holders[0].peer.ID) {
		t.Fatal("m is not selected beside unfeasible routes of the holders")
	}
	f.sent()
	return f
}

func (f *flapFixture) origin(seqno, metric uint16) advertisement {
	return advertisement{routerID: routerID("o"), seqno: seqno, metric: metric}
}

// fresh is an advertisement under an origin nobody has named before
func (f *flapFixture) fresh() advertisement {
	f.next++
	adv := advertisement{routerID: [8]byte{0xaa}, seqno: 1}
	binary.BigEndian.PutUint32(adv.routerID[4:], f.next)
	return adv
}

func (f *flapFixture) receive(n *neighborState, tlvs ...RawTLV) {
	f.mu.Lock()
	actions, _ := f.handlePacketLocked(n, n.addr, EncodePacket(tlvs), f.clock.now(), nowMicros())
	send := f.emitLocked(actions)
	f.mu.Unlock()
	send()
}

func (f *flapFixture) update(n *neighborState, adv advertisement) {
	f.receive(n, updateTLVs(f.key, adv, time.Minute)...)
}

// flap is a finite update and its retraction
func (f *flapFixture) flap(adv advertisement) []RawTLV {
	gone := adv
	gone.metric = MetricInfinity
	return append(updateTLVs(f.key, adv, time.Minute), updateTLVs(f.key, gone, time.Minute)[1:]...)
}

func (f *flapFixture) advertise() {
	f.mu.Lock()
	send := f.emitLocked(f.updateActions(f.clock.now()))
	f.mu.Unlock()
	send()
}

// repeat runs the part of a pass that sends seqno requests
func (f *flapFixture) repeat() {
	f.mu.Lock()
	send := f.emitLocked(f.retryStarvedLocked(f.clock.now()))
	f.mu.Unlock()
	send()
}

func (f *flapFixture) sweep() {
	f.mu.Lock()
	f.sweepExpiredLocked(f.clock.now())
	f.mu.Unlock()
}

// sent takes the seqno requests every holder was sent since the last call, and fails where two holders were asked differently
// m is left out, since a repeat goes to it too while its retracted route stands
func (f *flapFixture) sent() []SeqnoRequest {
	f.t.Helper()
	var first []SeqnoRequest
	for i, p := range f.peers {
		p.settle(f.t)
		var got []SeqnoRequest
		for raw := p.take(); raw != nil; raw = p.take() {
			tlvs, err := DecodePacket(raw[ipv6HeaderLen+udpHeaderLen:])
			if err != nil {
				f.t.Fatal(err)
			}
			for _, tlv := range tlvs {
				if tlv.Type != TLVSeqnoRequest {
					continue
				}
				q, err := DecodeSeqnoRequest(tlv.Body)
				if err != nil {
					f.t.Fatal(err)
				}
				got = append(got, q)
			}
		}
		switch i {
		case 0:
		case 1:
			first = got
		default:
			if fmt.Sprint(got) != fmt.Sprint(first) {
				f.t.Errorf("%s was asked %v and %s %v", p.ID, got, f.peers[1].ID, first)
			}
		}
	}
	return first
}

// want checks the sequence number of every request each holder was sent since the last call, each of which names the origin of the holder's own route
func (f *flapFixture) want(seqnos ...uint16) {
	f.t.Helper()
	got := f.sent()
	if len(got) != len(seqnos) {
		f.t.Fatalf("each holder was sent %d requests, want %d", len(got), len(seqnos))
	}
	for i, q := range got {
		if q.RouterID != routerID("o") || q.Seqno != seqnos[i] || q.Prefix != f.key.dest {
			f.t.Errorf("request %d asks %x for seqno %d, want the holder's origin and %d", i, q.RouterID, q.Seqno, seqnos[i])
		}
	}
}

// TestFlappingRouteDrawsOneRequestInTwoSeconds has one neighbor send and retract the selected route as often as it likes
// what that draws to each of the others does not depend on how often it does, nor on how many origins it names
func TestFlappingRouteDrawsOneRequestInTwoSeconds(t *testing.T) {
	for _, c := range []struct {
		name            string
		packets, cycles int
		next            func(*flapFixture) advertisement
	}{
		{"one origin", 100, 1, func(f *flapFixture) advertisement { return f.origin(100, 0) }},
		{"one origin many times in a packet", 10, 23, func(f *flapFixture) advertisement { return f.origin(100, 0) }},
		{"a new origin each time", 50, 23, (*flapFixture).fresh},
		{"a newer seqno of an origin never advertised", 50, 23, func(f *flapFixture) advertisement {
			f.next++
			return advertisement{routerID: routerID("p"), seqno: uint16(f.next)}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFlapFixture(t)
			for window := range 3 {
				requests := 0
				for i := range c.packets {
					if i == c.packets-1 {
						f.now = f.now.Add(seqnoRequestSuppress - 1)
					}
					var tlvs []RawTLV
					for range c.cycles {
						tlvs = append(tlvs, f.flap(c.next(f))...)
					}
					f.receive(f.m, tlvs...)
					requests += len(f.sent())
				}
				if requests != 1 {
					t.Errorf("window %d: each holder was sent %d requests, want 1", window, requests)
				}
				f.now = f.now.Add(1)
			}
		})
	}
}

// TestLossAfterANewerAdvertisedSeqnoIsAskedAbout raises the seqno this node advertises between two losses, so the second asks for more than the first
func TestLossAfterANewerAdvertisedSeqnoIsAskedAbout(t *testing.T) {
	f := newFlapFixture(t)
	for seqno := uint16(100); seqno < 110; seqno++ {
		f.update(f.m, f.origin(seqno, 0))
		f.advertise()
		f.receive(f.m, f.flap(f.origin(seqno, 0))...)
		f.want(seqno + 1)
	}
}

// TestLossInsideTwoSecondsIsRepeated loses a second origin less than 2 s after the first, whose request stands for both until the repeats
func TestLossInsideTwoSecondsIsRepeated(t *testing.T) {
	f := newFlapFixture(t)
	f.receive(f.m, f.flap(f.origin(100, 0))...)
	f.want(101)
	f.now = f.now.Add(time.Second)
	f.receive(f.m, f.flap(f.fresh())...)
	f.want()
	for _, after := range []time.Duration{3 * time.Second, 3 * time.Second, 6 * time.Second, 12 * time.Second} {
		f.now = f.now.Add(after - 1)
		f.repeat()
		f.want()
		f.now = f.now.Add(1)
		f.repeat()
		f.want(101)
	}
	f.now = f.now.Add(time.Hour)
	f.repeat()
	f.want()
}

// TestOneOffRequestStandsForTheLossesAfterIt has each holder draw a request by an update of its own just before two origins are lost
func TestOneOffRequestStandsForTheLossesAfterIt(t *testing.T) {
	f := newFlapFixture(t)
	gone := f.origin(100, MetricInfinity)
	f.update(f.m, gone)
	f.want(101)
	f.now = f.now.Add(10 * time.Second)
	for _, n := range f.holders {
		f.update(n, f.origin(100, 192))
	}
	f.want(101)
	f.receive(f.m, f.flap(f.origin(100, 0))...)
	f.receive(f.m, f.flap(f.fresh())...)
	f.want()
}

// TestRenewedRouteDrawsNoSecondRequest has each holder retract its route and announce it again, the route between the two flushed, within 2 s of a request
func TestRenewedRouteDrawsNoSecondRequest(t *testing.T) {
	f := newFlapFixture(t)
	f.receive(f.m, f.flap(f.origin(100, 0))...)
	f.want(101)
	for _, n := range f.holders {
		for _, metric := range []uint16{192, MetricInfinity} {
			f.receive(n, updateTLVs(f.key, f.origin(100, metric), 100*time.Millisecond)...)
		}
	}
	f.now = f.now.Add(time.Second)
	f.sweep()
	if entry := f.routes.entries[f.key]; entry != nil && entry.routes[f.holders[0]] != nil {
		t.Fatal("the retracted route was not flushed, so this proves nothing")
	}
	for _, n := range f.holders {
		f.update(n, f.origin(100, 192))
	}
	f.receive(f.m, f.flap(f.fresh())...)
	f.want()
}

// TestRepeatsEndWhoeverIsSilent has the holders renew their routes for an hour without a Hello, so that no repeat goes to them
// the four repeats pass all the same, and none is left for the holders once they are heard again
func TestRepeatsEndWhoeverIsSilent(t *testing.T) {
	f := newFlapFixture(t)
	f.receive(f.m, f.flap(f.origin(100, 0))...)
	f.want(101)
	for range 240 {
		f.now = f.now.Add(15 * time.Second)
		for _, n := range f.holders {
			n.lastHelloHold = neighborHoldNow() - time.Hour
			f.update(n, f.origin(100, 192))
		}
		f.sweep()
		if len(f.routes.entries[f.key].routes) < flapHolders {
			t.Fatal("a renewed route ran out, so this proves nothing")
		}
		f.repeat()
		f.want()
	}
	for _, n := range f.holders {
		n.alive, n.lastHelloHold = true, neighborHoldNow()
		f.receive(n, updateTLVs(f.key, f.origin(100, 192), time.Hour)...)
	}
	f.sent()
	for range 60 {
		f.now = f.now.Add(time.Second)
		f.repeat()
	}
	f.want()
}
