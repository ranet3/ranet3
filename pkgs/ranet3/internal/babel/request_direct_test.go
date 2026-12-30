// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package babel

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/internal/netstack"
)

// directLoss is a speaker with a direct link, the ordinary neighbor transit and another that holds a stale route
type directLoss struct {
	*Speaker
	t                      *testing.T
	now                    *time.Time
	h                      *PeerHandle
	direct, transit, stale *neighborState
	key                    routeKey
}

func newDirectLoss(t *testing.T) *directLoss {
	t.Helper()
	now := directClock(t)
	s, h, transit := directSpeaker(t)
	r := s.AddPeer(newHeldPeer(t, "stale", nil).Peer, identity.Identity{})
	t.Cleanup(r.Close)
	makeNeighborReachable(r.state)
	r.state.addr = s.linkLocal
	return &directLoss{Speaker: s, t: t, now: now, h: h, direct: h.state, transit: transit, stale: r.state, key: clockReadKey(1)}
}

// update is an update of origin 1 and names who is asked for which seqno by what it draws
func (f *directLoss) update(n *neighborState, seqno, metric uint16) []string {
	f.t.Helper()
	return f.updateBehind(n, nil, seqno, metric)
}

// updateBehind is an update that other TLVs of its packet go ahead of, and for the direct neighbor the pass it wakes
func (f *directLoss) updateBehind(n *neighborState, ahead []RawTLV, seqno, metric uint16) []string {
	f.t.Helper()
	adv := advertisement{routerID: [8]byte{1}, seqno: seqno, metric: metric}
	tlvs := append(slices.Clone(ahead), updateTLVs(f.key, adv, 10*time.Minute)...)
	actions, _ := f.handlePacketLocked(n, n.addr, EncodePacket(tlvs), *f.now, nowMicros())
	if n.direct != nil {
		actions = append(actions, f.starve()...)
	}
	return f.asks(actions)
}

func (f *directLoss) asks(actions []sendAction) []string {
	f.t.Helper()
	var out []string
	for _, action := range actions {
		for _, q := range seqnoRequestsFor(f.t, action.tlvs, f.key.dest) {
			out = append(out, fmt.Sprint(action.neighbor.peer.ID, " ", q.Seqno))
		}
	}
	slices.Sort(out)
	return out
}

func (f *directLoss) want(what string, got []string, want ...string) {
	f.t.Helper()
	if !slices.Equal(got, want) {
		f.t.Errorf("%s drew %q, want %q", what, got, want)
	}
}

// retry is the part of a pass that asks again
func (f *directLoss) retry() []sendAction {
	return append(f.retryStarvedLocked(*f.now), f.retryDirectLocked(*f.now)...)
}

func (f *directLoss) starve() []sendAction {
	return append(f.starvedActions(*f.now), f.starvedDirectActions(*f.now)...)
}

// repeats runs a pass each second for a minute and names what it asks and when
func (f *directLoss) repeats() []string {
	f.t.Helper()
	var out []string
	for second := range 60 {
		*f.now = f.now.Add(time.Second)
		for _, ask := range f.asks(f.retry()) {
			out = append(out, fmt.Sprint(second+1, " ", ask))
		}
	}
	return out
}

// Both choices lose the one feasible route at once, and each neighbor is asked once for the two.
func TestLossOfBothChoicesIsAskedAboutOnce(t *testing.T) {
	f := newDirectLoss(t)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.want("a feasible route", f.update(f.transit, 5, 96))
	f.advertiseTo(f.stale, f.key, true, *f.now)
	f.want("a stale route", f.update(f.stale, 5, 200))
	f.want("a stale direct claim", f.update(f.direct, 4, 0), "direct 6")
	*f.now = f.now.Add(seqnoRequestSuppress)
	wantHop(t, f.Speaker, f.key, f.transit)
	f.want("the loss", f.update(f.transit, 5, MetricInfinity), "direct 6", "stale 6")
	f.want("a minute of passes", f.repeats(),
		"3 direct 6", "3 stale 6", "3 transit 6", "6 direct 6", "6 stale 6", "6 transit 6",
		"12 direct 6", "12 stale 6", "12 transit 6", "24 direct 6", "24 stale 6", "24 transit 6")
}

// The advertised choice starves behind a direct link as it does without one, and no direct neighbor is asked while its link carries the packets.
func TestOrdinaryLossBehindADirectRouteIsAskedAbout(t *testing.T) {
	f := newDirectLoss(t)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.update(f.transit, 5, 96)
	f.advertiseTo(f.stale, f.key, true, *f.now)
	f.update(f.stale, 5, 200)
	f.update(f.direct, 5, 0)
	wantHop(t, f.Speaker, f.key, f.direct)
	f.want("the loss", f.update(f.transit, 5, MetricInfinity), "stale 6")
	wantHop(t, f.Speaker, f.key, f.direct)
	f.want("a minute of passes", f.repeats(),
		"3 stale 6", "3 transit 6", "6 stale 6", "6 transit 6", "12 stale 6", "12 transit 6", "24 stale 6", "24 transit 6")
}

// The loss of the direct route asks the ordinary neighbors too, once their route is all that is left. A direct route that comes back ends these repeats,
// but not those of an ordinary loss before it.
func TestLossOfTheDirectRouteAsksTheOrdinaryNeighbors(t *testing.T) {
	for _, tc := range []struct {
		name  string
		after time.Duration // between the ordinary loss and the direct one
		loss  []string
		left  []string
	}{
		{"long after the ordinary loss", time.Hour, []string{"stale 6"}, nil},
		{"while the ordinary loss is repeated", 5 * time.Second, []string{"stale 6"}, []string{"1 stale 6", "7 stale 6", "19 stale 6"}},
		{"inside 2 s of the ordinary loss", time.Second, nil, []string{"1 stale 6", "4 stale 6", "10 stale 6", "22 stale 6"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDirectLoss(t)
			f.mu.Lock()
			defer f.mu.Unlock()
			f.update(f.transit, 5, 96)
			f.advertiseTo(f.stale, f.key, true, *f.now)
			f.update(f.stale, 5, 200)
			f.update(f.direct, 5, 0)
			f.want("the ordinary loss", f.update(f.transit, 5, MetricInfinity), "stale 6")
			f.routes.dropRoute(f.transit, f.key, f.routes.entries[f.key], *f.now)
			for range int(tc.after / time.Second) {
				*f.now = f.now.Add(time.Second)
				f.retry()
			}
			if tc.after > time.Minute {
				f.update(f.stale, 5, 200)
				f.update(f.direct, 5, 0)
				*f.now = f.now.Add(seqnoRequestSuppress)
				f.want("a pass with a direct route", f.asks(f.retry()))
			}
			f.want("the direct loss", f.update(f.direct, 5, MetricInfinity), tc.loss...)
			wantHop(t, f.Speaker, f.key, nil)
			*f.now = f.now.Add(time.Second)
			f.update(f.direct, 5, 0)
			wantHop(t, f.Speaker, f.key, f.direct)
			f.want("a minute of passes with the direct route back", f.repeats(), tc.left...)
		})
	}
}

// The one stale route at an ordinary loss is the direct neighbor's, which answers. Then nothing is left to ask for, and no ordinary neighbor is.
func TestAnsweredDirectClaimIsNotAskedForAgain(t *testing.T) {
	for _, answered := range []bool{false, true} {
		t.Run(fmt.Sprint("answered ", answered), func(t *testing.T) {
			f := newDirectLoss(t)
			f.mu.Lock()
			defer f.mu.Unlock()
			f.update(f.transit, 5, 96)
			f.advertiseTo(f.stale, f.key, true, *f.now)
			f.want("a stale direct claim", f.update(f.direct, 4, 0), "direct 6")
			*f.now = f.now.Add(seqnoRequestSuppress)
			f.want("the ordinary loss", f.update(f.transit, 5, MetricInfinity), "direct 6")
			if len(f.starveRetries)+len(f.pendingSeqno) != 0 {
				t.Error("the direct claim is among the ordinary requests")
			}
			*f.now = f.now.Add(100 * time.Millisecond)
			if answered {
				f.update(f.direct, 6, 0)
				wantHop(t, f.Speaker, f.key, f.direct)
				f.want("a minute of passes", f.repeats())
				return
			}
			f.want("a minute of passes", f.repeats(), "3 direct 6", "3 transit 6", "6 direct 6", "6 transit 6", "12 direct 6", "12 transit 6", "24 direct 6", "24 transit 6")
		})
	}
}

// An ordinary loss waits for the next pass when the direct neighbor sends something. Its packet draws no request ahead of that, or the one another neighbor sends
// for the same in between would not be passed on.
func TestDirectPacketLeavesOrdinaryRequestsToThePass(t *testing.T) {
	f := newDirectLoss(t)
	f.noTransit = false
	f.mu.Lock()
	defer f.mu.Unlock()
	other := f.addPeerLocked("other")
	f.update(f.transit, 5, 96)
	f.advertiseTo(f.stale, f.key, true, *f.now)
	f.update(f.stale, 5, 200)
	*f.now = f.now.Add(seqnoRequestSuppress)
	f.mu.Unlock()
	f.removePeer(f.transit)
	f.mu.Lock()
	for _, packet := range [][]byte{recomputeHello(1, centis(directInterval), 96), updatePacket(1, clockReadKey(3), 0, directInterval)} {
		actions, _ := f.handlePacketLocked(f.direct, f.direct.addr, packet, *f.now, nowMicros())
		f.want("a packet of the direct neighbor", f.asks(actions))
	}
	if !f.pendingWorkLocked() {
		t.Error("the packet wakes no pass for the requests it leaves")
	}
	request := SeqnoRequest{AE: AEIPv6, Prefix: f.key.dest, RouterID: [8]byte{1}, Seqno: 6, HopCount: 8}
	f.want("the request of another, and this node's own", f.asks(directSeqnoActions(t, f.Speaker, other, request, *f.now)), "stale 6", "stale 6")
}

// A direct neighbor is asked no more often than any other, however often it sends a claim that cannot be used.
func TestDirectClaimDrawsOneRequestInTwoSeconds(t *testing.T) {
	f := newDirectLoss(t)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.update(f.transit, 5, 96)
	f.advertiseTo(f.stale, f.key, true, *f.now)
	f.update(f.transit, 5, MetricInfinity)
	for window := range 3 {
		var asked []string
		for range 100 {
			asked = append(asked, f.update(f.direct, 4, 0)...)
			f.update(f.direct, 4, MetricInfinity)
		}
		f.want(fmt.Sprint("window ", window), asked, "direct 6")
		*f.now = f.now.Add(seqnoRequestSuppress)
	}
}

// The key this node gives up has a direct offer that carries the packets at once, and an ordinary one that needs a newer seqno.
// An ordinary offer that can be used leaves nothing to ask for.
func TestDirectOfferLeavesTheOrdinaryOnesToBeAsked(t *testing.T) {
	for _, usable := range []bool{false, true} {
		t.Run(fmt.Sprint("usable ", usable), func(t *testing.T) { testDirectOffer(t, usable) })
	}
}

func testDirectOffer(t *testing.T, usable bool) {
	f := newDirectLoss(t)
	f.mu.Lock()
	f.update(f.transit, 5, 96)
	f.advertiseTo(f.stale, f.key, true, *f.now)
	f.mu.Unlock()
	f.SetAssigned([]netip.Addr{f.key.dest.Addr()})
	f.mu.Lock()
	if !usable {
		f.update(f.transit, 5, MetricInfinity)
	}
	f.update(f.stale, 5, 200)
	f.update(f.direct, 5, 0)
	f.mu.Unlock()
	f.SetAssigned(nil)
	f.mu.Lock()
	defer f.mu.Unlock()
	wantHop(t, f.Speaker, f.key, f.direct)
	if usable {
		f.want("giving the key up", f.asks(f.starve()))
		return
	}
	f.want("giving the key up", f.asks(f.starve()), "stale 6")
	f.want("a minute of passes", f.repeats(), "3 stale 6", "6 stale 6", "12 stale 6", "24 stale 6")
}

// The key this node gives up has an unfeasible direct offer. The direct neighbor is asked where nothing carries the packets, and not among the ordinary requests.
func TestUnfeasibleDirectOfferIsAskedForWithoutForwarding(t *testing.T) {
	for _, forwards := range []bool{false, true} {
		t.Run(fmt.Sprint("forwards ", forwards), func(t *testing.T) {
			f := newDirectLoss(t)
			second := addDirectPath(t, f.Speaker, "second", f.direct.identity).state
			second.addr = f.linkLocal
			f.mu.Lock()
			f.update(f.transit, 5, 96)
			f.advertiseTo(f.stale, f.key, true, *f.now)
			f.mu.Unlock()
			f.SetAssigned([]netip.Addr{f.key.dest.Addr()})
			f.mu.Lock()
			f.update(f.transit, 5, MetricInfinity)
			f.update(f.direct, 4, 0)
			if forwards {
				f.update(second, 5, 0)
			}
			f.mu.Unlock()
			f.SetAssigned(nil)
			f.mu.Lock()
			defer f.mu.Unlock()
			if forwards {
				wantHop(t, f.Speaker, f.key, second)
				f.want("giving the key up", f.asks(f.starve()))
				return
			}
			f.want("giving the key up", f.asks(f.starve()), "direct 6")
			if len(f.starveRetries)+len(f.pendingSeqno) != 0 {
				t.Error("the direct offer is among the ordinary requests")
			}
			f.want("a minute of passes", f.repeats(), "3 direct 6", "6 direct 6", "12 direct 6", "24 direct 6")
		})
	}
}

// unreachable is an IHU that says the neighbor hears nothing of this node, so the link costs infinity
var unreachable = []RawTLV{EncodeIHU(IHU{RxCost: MetricInfinity, Interval: 6000})}

// The ordinary choice is lost by an unfeasible update, also one whose route costs infinity at that moment. A direct route goes on carrying the packets,
// and the repeats go on.
func TestOrdinaryLossOfInfiniteCostIsRepeatedBehindADirectRoute(t *testing.T) {
	for _, tc := range []struct {
		name   string
		ahead  []RawTLV
		metric uint16
	}{
		{"finite cost", nil, 200},
		{"metric near infinity", nil, MetricInfinity - 1},
		{"unreachable by the same packet", unreachable, 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDirectLoss(t)
			f.mu.Lock()
			defer f.mu.Unlock()
			f.update(f.transit, 5, 96)
			f.advertiseTo(f.stale, f.key, true, *f.now)
			f.update(f.direct, 5, 0)
			f.want("the loss", f.updateBehind(f.transit, tc.ahead, 5, tc.metric), "transit 6")
			if f.routes.entries[f.key].selected.neighbor != nil {
				t.Fatal("the ordinary route is still selected")
			}
			wantHop(t, f.Speaker, f.key, f.direct)
			f.want("a minute of passes", f.repeats(), "3 transit 6", "6 transit 6", "12 transit 6", "24 transit 6")
		})
	}
}

// The direct route carries the packets alone and is lost by an update of its own, also where its link costs infinity at that moment. The direct neighbor
// is asked and asked again either way.
func TestLossByADirectClaimIsRepeated(t *testing.T) {
	for _, tc := range []struct {
		name    string
		ahead   []RawTLV
		expired bool
	}{
		{"finite cost", nil, false},
		{"link run out since the last pass", nil, true},
		{"unreachable by the same packet", unreachable, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDirectLoss(t)
			f.mu.Lock()
			defer f.mu.Unlock()
			f.update(f.transit, 5, 96)
			f.advertiseTo(f.stale, f.key, true, *f.now)
			f.update(f.direct, 5, 0)
			f.update(f.transit, 5, MetricInfinity)
			f.routes.dropRoute(f.transit, f.key, f.routes.entries[f.key], *f.now)
			wantHop(t, f.Speaker, f.key, f.direct)
			if tc.expired {
				f.direct.ihuHoldExpiry = neighborHoldNow() - 1
			}
			f.want("the claim", f.updateBehind(f.direct, tc.ahead, 4, 0), "direct 6")
			wantHop(t, f.Speaker, f.key, nil)
			f.want("a minute of passes", f.repeats(), "3 direct 6", "6 direct 6", "12 direct 6", "24 direct 6")
		})
	}
}

// The last ordinary route is lost while the link of the direct neighbor costs infinity, so nobody asks that neighbor then. The repeats go to it as to every other
// one with a route whose Hellos arrive, but not while a direct route carries the packets.
func TestRepeatsReachADirectNeighborOfInfiniteCost(t *testing.T) {
	for _, tc := range []struct {
		name           string
		hears, carried bool
	}{
		{"it hears this node again ahead of the first", true, false},
		{"it hears this node in none of them", false, false},
		{"another direct route carries the packets", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDirectLoss(t)
			second := addDirectPath(t, f.Speaker, "second", f.direct.identity).state
			second.addr = f.linkLocal
			f.mu.Lock()
			defer f.mu.Unlock()
			f.update(f.transit, 5, 96)
			f.advertiseTo(f.stale, f.key, true, *f.now)
			f.update(f.stale, 5, 200)
			f.update(f.direct, 4, 0)
			*f.now = f.now.Add(seqnoRequestSuppress)
			f.direct.ihuHoldExpiry = neighborHoldNow() - 1
			f.want("the loss", f.update(f.transit, 5, MetricInfinity), "stale 6")
			want := []string{"3 direct 6", "3 stale 6", "3 transit 6", "6 direct 6", "6 stale 6", "6 transit 6",
				"12 direct 6", "12 stale 6", "12 transit 6", "24 direct 6", "24 stale 6", "24 transit 6"}
			if tc.hears {
				f.direct.ihuHoldExpiry = neighborHoldNow() + time.Hour
			}
			if tc.carried {
				f.update(second, 5, 0)
				wantHop(t, f.Speaker, f.key, second)
				want = slices.DeleteFunc(want, func(ask string) bool { return strings.HasSuffix(ask, "direct 6") })
			}
			f.want("a minute of passes", f.repeats(), want...)
		})
	}
}

// A request to the direct neighbor alone is none that an ordinary neighbor's request repeats. That one goes on to the next hop, and the
// seqno it draws is announced at once.
func TestDirectClaimLeavesForwardedRequestsAlone(t *testing.T) {
	for _, claimed := range []bool{false, true} {
		t.Run(fmt.Sprint("claimed ", claimed), func(t *testing.T) {
			f := newDirectLoss(t)
			f.noTransit = false
			f.mu.Lock()
			defer f.mu.Unlock()
			f.update(f.transit, 5, 96)
			f.advertiseTo(f.stale, f.key, true, *f.now)
			if claimed {
				f.want("a stale direct claim", f.update(f.direct, 4, 0), "direct 6")
			}
			request := SeqnoRequest{AE: AEIPv6, Prefix: f.key.dest, RouterID: [8]byte{1}, Seqno: 6, HopCount: 8}
			f.want("the request of another", f.asks(directSeqnoActions(t, f.Speaker, f.stale, request, *f.now)), "transit 6")
			f.routes.takeDirty()
			f.update(f.transit, 6, 96)
			if len(f.routes.dirty) != 1 {
				t.Error("the seqno asked for draws no triggered update")
			}
		})
	}
}

// Forwarding is lost and given back every second while the ordinary loss is repeated. The ordinary neighbor is asked again when it would be without a direct link.
func TestDirectLossesLeaveTheOrdinaryRepeatsAlone(t *testing.T) {
	f := newDirectLoss(t)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.update(f.transit, 5, 96)
	f.advertiseTo(f.stale, f.key, true, *f.now)
	f.update(f.direct, 5, 0)
	f.want("the ordinary loss", f.update(f.transit, 5, MetricInfinity-1), "transit 6")
	var asked []string
	for second := range 60 {
		*f.now = f.now.Add(time.Second)
		f.update(f.direct, 4, 0)
		wantHop(t, f.Speaker, f.key, nil)
		f.update(f.direct, 5, 0)
		wantHop(t, f.Speaker, f.key, f.direct)
		for _, ask := range f.asks(f.retry()) {
			asked = append(asked, fmt.Sprint(second+1, " ", ask))
		}
	}
	f.want("a minute of passes", asked, "3 transit 6", "6 transit 6", "12 transit 6", "24 transit 6")
}

// beforeForwardingIsLost leaves the stale route as the only one beside the direct route, long after the ordinary loss
func (f *directLoss) beforeForwardingIsLost() {
	f.t.Helper()
	f.update(f.transit, 5, 96)
	f.advertiseTo(f.stale, f.key, true, *f.now)
	f.update(f.direct, 5, 0)
	f.update(f.transit, 5, MetricInfinity)
	f.routes.dropRoute(f.transit, f.key, f.routes.entries[f.key], *f.now)
	f.update(f.stale, 5, 200)
	for range 60 {
		*f.now = f.now.Add(time.Second)
		f.retry()
		f.sweepRequestsLocked(*f.now)
	}
	if len(f.starveRetries)+len(f.pendingSeqno)+len(f.directAsks.retries)+len(f.directAsks.asked) != 0 {
		f.t.Fatal("the ordinary loss is still accounted for")
	}
}

func (f *directLoss) loseForwarding() {
	f.t.Helper()
	f.beforeForwardingIsLost()
	f.want("the loss of forwarding", f.update(f.direct, 5, MetricInfinity), "stale 6")
}

// This node asks an ordinary neighbor for the sake of forwarding alone. Another's request for the same seqno goes on to the next hop all the same, and the
// seqno it draws is announced at once.
func TestLossOfForwardingLeavesForwardedRequestsAlone(t *testing.T) {
	f := newDirectLoss(t)
	f.noTransit = false
	f.mu.Lock()
	defer f.mu.Unlock()
	f.loseForwarding()
	*f.now = f.now.Add(time.Second)
	f.update(f.transit, 5, 90)
	wantHop(t, f.Speaker, f.key, f.transit)
	f.retry()
	request := SeqnoRequest{AE: AEIPv6, Prefix: f.key.dest, RouterID: [8]byte{1}, Seqno: 6, HopCount: 8}
	f.want("the request of another", f.asks(directSeqnoActions(t, f.Speaker, f.stale, request, *f.now)), "transit 6")
	f.routes.takeDirty()
	f.update(f.transit, 6, 90)
	if len(f.routes.dirty) != 1 {
		t.Error("the seqno asked for draws no triggered update")
	}
}

// One place is left among the requests this node remembers and one among those it repeats. A loss of forwarding alone takes neither from an ordinary request.
func TestLossOfForwardingTakesNoPlaceOfOrdinaryRequests(t *testing.T) {
	f := newDirectLoss(t)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.loseForwarding()
	for i := range maxPendingSeqno - 1 {
		f.recordSeqnoRequest(sourceKey{routerID: [8]byte{2, byte(i >> 8), byte(i)}}, 1, fmt.Sprint(i%5), *f.now)
	}
	for i := range maxStarveRetriesPerNeighbor - 1 {
		f.rememberStarved(routeKey{}, [8]byte{2, byte(i >> 8), byte(i)}, 1, "stale", *f.now)
	}
	*f.now = f.now.Add(seqnoRequestSuppress)
	other := clockReadKey(3)
	if !f.allowSeqnoRequest(sourceKey{route: other, routerID: [8]byte{1}}, 6, "transit", *f.now) {
		t.Error("an ordinary request finds no place to be remembered in")
	}
	f.rememberStarved(other, [8]byte{1}, 6, "stale", *f.now)
	if f.starveRetries[sourceKey{route: other, routerID: [8]byte{1}}] == nil {
		t.Error("an ordinary loss finds no place to be repeated from")
	}
}

// The stale neighbor was asked for the sake of forwarding a second before the ordinary loss, which is asked about, booked and repeated all the same. The other
// way around the ordinary request serves a loss of forwarding for 2 s.
func TestRequestForForwardingLeavesTheOrdinaryOneAlone(t *testing.T) {
	f := newDirectLoss(t)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.loseForwarding()
	*f.now = f.now.Add(time.Second)
	f.update(f.transit, 5, 90)
	f.want("the ordinary loss", f.update(f.transit, 5, MetricInfinity), "stale 6")
	index := sourceKey{route: f.key, routerID: [8]byte{1}}
	if p := f.pendingSeqno[index]; p.seqno != 6 || p.asker != "" || !p.sentAt.Equal(*f.now) {
		t.Errorf("remembers %+v, want seqno 6 now", p)
	}
	if asked := f.askedSeqno[askedKey{index, f.stale}]; asked.seqno != 6 || !asked.at.Equal(*f.now) {
		t.Errorf("has the stale neighbor down as asked %+v, want seqno 6 now", asked)
	}
	if retry := f.starveRetries[index]; retry == nil || retry.seqno != 6 || !retry.nextAt.Equal(f.now.Add(seqnoRetryInitial)) {
		t.Errorf("repeats %+v, want seqno 6 in %s", retry, seqnoRetryInitial)
	}
	loss := func() []string {
		f.update(f.direct, 5, 0)
		wantHop(t, f.Speaker, f.key, f.direct)
		return f.update(f.direct, 5, MetricInfinity)
	}
	*f.now = f.now.Add(seqnoRequestSuppress - 1)
	f.want("a loss of forwarding inside the 2 s of the ordinary request", loss())
	*f.now = f.now.Add(1)
	f.want("a loss of forwarding after them", loss(), "stale 6")
}

// An ordinary repeat inside 2 s of a request for forwarding goes out as well.
func TestRequestForForwardingLeavesTheOrdinaryRepeatsAlone(t *testing.T) {
	f := newDirectLoss(t)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.update(f.transit, 5, 96)
	f.advertiseTo(f.stale, f.key, true, *f.now)
	f.update(f.stale, 5, 200)
	f.update(f.direct, 5, 0)
	f.want("the ordinary loss", f.update(f.transit, 5, MetricInfinity), "stale 6")
	f.routes.dropRoute(f.transit, f.key, f.routes.entries[f.key], *f.now)
	*f.now = f.now.Add(seqnoRequestSuppress)
	f.want("the loss of forwarding", f.update(f.direct, 5, MetricInfinity), "stale 6")
	f.update(f.direct, 5, 0)
	f.want("a minute of passes from 2 s on", f.repeats(), "1 stale 6", "4 stale 6", "10 stale 6", "22 stale 6")
}

// Everyone with a route is asked again after a loss of forwarding, direct or not. With nothing else to wake for, the passes that repeat a request and forget
// it are due when they have to be. The records of these requests wake nobody, since each pass is one in which expired routes and distances go.
func TestLossOfForwardingIsRepeatedInTime(t *testing.T) {
	f := newDirectLoss(t)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.loseForwarding()
	due := func(what string, repeat time.Duration, since time.Time) {
		t.Helper()
		if got := f.nextStarveRetry.Sub(since); got != repeat {
			t.Errorf("%s the next repeat is due in %s, want %s", what, got, repeat)
		}
		if !f.nextRequestSweep.IsZero() {
			t.Errorf("%s a pass is due at %s for the records alone", what, f.nextRequestSweep)
		}
	}
	lost := *f.now
	due("at the loss", seqnoRetryInitial, lost)
	*f.now = lost.Add(time.Second)
	f.sweepRequestsLocked(*f.now)
	f.want("a pass for something else", f.asks(f.retry()))
	due("after a pass for something else", seqnoRetryInitial, lost)
	*f.now = lost.Add(seqnoRetryInitial)
	f.sweepRequestsLocked(*f.now)
	f.want("the first repeat", f.asks(f.retry()), "direct 6", "stale 6")
	due("after the first repeat", seqnoRetryInitial, *f.now)
	f.want("a minute of passes from 3 s on", f.repeats(), "3 direct 6", "3 stale 6", "9 direct 6", "9 stale 6", "21 direct 6", "21 stale 6")
}

// A reload sweeps the table, which here ends the last route that carries packets. The ordinary choice stays as it is, and the pass that asks for another route is
// woken at once.
func TestReloadThatLosesForwardingWakesAPass(t *testing.T) {
	f := newDirectLoss(t)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.beforeForwardingIsLost()
	wantHop(t, f.Speaker, f.key, f.direct)
	f.updatePending, f.sleepUntil = false, *f.now
	clear(f.routes.dirty)
	select {
	case <-f.changed:
	default:
	}
	f.direct.ihuHoldExpiry = neighborHoldNow() - 1
	f.setConfigLocked(Config{Hello: dur(2 * time.Second)}, *f.now, neighborHoldNow())
	wantHop(t, f.Speaker, f.key, nil)
	if len(f.changed) == 0 {
		t.Error("the loop sleeps on with a request to make")
	}
	f.want("the pass after it", f.asks(f.starve()), "stale 6")
}

// oneLeft leaves one place in the queue of an ordinary neighbor, which nothing leaves before the test ends.
func (f *directLoss) oneLeft(n *neighborState) {
	fill := func(p *netstack.Peer, limit int) int {
		var places []*netstack.Place
		for len(places) < limit {
			place, err := p.ReserveRawOrDrop([]byte("bulk"), 41)
			if err != nil {
				break
			}
			places = append(places, place)
		}
		f.t.Cleanup(func() {
			for _, place := range places {
				_ = place.Send()
			}
		})
		return len(places)
	}
	fill(n.peer, fill(newHeldPeer(f.t, "probe", nil).Peer, 1<<20)-1)
}

// A pass owes an ordinary neighbor an update and asks it for the sake of forwarding, with one place left in its queue. The update takes the place, as it does
// without a direct link, and the request that was refused stands for no later one.
func TestRequestForForwardingTakesNoPlaceOfAnUpdate(t *testing.T) {
	f := newDirectLoss(t)
	f.noTransit = false
	f.mu.Lock()
	defer f.mu.Unlock()
	f.beforeForwardingIsLost()
	f.routes.takeDirty()
	directUpdate(f.Speaker, f.transit, clockReadKey(3), 96, *f.now)
	f.mu.Unlock()
	f.h.Unselect(LinkDown)
	f.mu.Lock()
	f.oneLeft(f.stale)
	actions := append(f.triggeredActions(*f.now), f.starve()...)
	f.want("the pass", f.asks(actions), "stale 6")
	defer f.emitLocked(actions)()
	if len(f.stale.owed) != 0 {
		t.Error("the queue refused the update and took the request")
	}
	*f.now = f.now.Add(time.Second)
	f.update(f.transit, 5, 90)
	f.want("the ordinary loss", f.update(f.transit, 5, MetricInfinity), "stale 6")
}

// A closed session leaves nothing it was asked behind, whatever for.
func TestClosedSessionTakesItsRequestsForForwardingAlong(t *testing.T) {
	f := newDirectLoss(t)
	f.mu.Lock()
	f.loseForwarding()
	f.mu.Unlock()
	f.removePeer(f.stale)
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.directAsks.asked) != 0 {
		t.Errorf("%d records of requests to a closed session are left", len(f.directAsks.asked))
	}
}

func (f *directLoss) addPeerLocked(id string) *neighborState {
	f.mu.Unlock()
	r := f.AddPeer(newHeldPeer(f.t, id, nil).Peer, identity.Identity{})
	f.t.Cleanup(r.Close)
	f.mu.Lock()
	makeNeighborReachable(r.state)
	r.state.addr = f.linkLocal
	return r.state
}

// The places of a host are taken, those of the stale neighbor and those for repeats. A loss of forwarding then neither asks that neighbor nor is repeated until
// there is room. Another neighbor, another host and an ordinary loss are as ever.
func TestFullPlacesOfAHostLeaveEverythingElseAlone(t *testing.T) {
	f := newDirectLoss(t)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.beforeForwardingIsLost()
	other := f.addPeerLocked("other")
	f.want("a stale route", f.update(other, 5, 200), "other 6")
	*f.now = f.now.Add(seqnoRequestSuppress)
	for i := range maxDirectOrigins {
		id := [8]byte{2, byte(i)}
		f.askDirect(nil, f.stale, f.key, id, 1, *f.now)
		f.rememberDirectLoss(starveRequest{key: f.key, routerID: id, seqno: 1, link: f.direct}, *f.now)
	}
	asked, repeats := f.directAsks.asked[directAsked{f.key, f.stale}], f.directAsks.retries[f.key].origins
	f.want("the loss of forwarding", f.update(f.direct, 5, MetricInfinity), "other 6")
	if len(asked) != maxDirectOrigins || len(repeats) != maxDirectOrigins || repeats[[8]byte{1}] != nil {
		t.Fatalf("%d origins asked about and %d asked about again, want %d of each and not the last", len(asked), len(repeats), maxDirectOrigins)
	}
	f.update(f.transit, 5, 90)
	f.want("an ordinary loss", f.update(f.transit, 5, MetricInfinity), "other 6", "stale 6")
	if len(asked) != maxDirectOrigins || f.starveRetries[sourceKey{route: f.key, routerID: [8]byte{1}}] == nil {
		t.Error("the ordinary loss is not repeated, or took a place of the requests for direct links")
	}
	host := f.key
	f.key = clockReadKey(3)
	f.update(f.transit, 5, 96)
	f.advertiseTo(f.stale, f.key, true, *f.now)
	f.update(f.stale, 5, 200)
	f.update(f.direct, 5, 0)
	f.update(f.transit, 5, MetricInfinity)
	*f.now = f.now.Add(seqnoRequestSuppress)
	f.want("the loss of another host", f.update(f.direct, 5, MetricInfinity), "stale 6")
	f.key = host
	f.sweepRequestsLocked(*f.now)
	if len(asked) != 0 || len(f.directAsks.asked) != 1 {
		t.Errorf("%d origins outlive their 2 s, and %d hosts and neighbors are remembered, want the last alone", len(asked), len(f.directAsks.asked))
	}
	f.forgetDirectLoss(f.key)
	f.forgetDirectLoss(clockReadKey(3))
	f.update(f.direct, 5, 0)
	f.want("a loss of forwarding with room for it", f.update(f.direct, 5, MetricInfinity), "other 6", "stale 6")
	if len(f.directAsks.asked[directAsked{f.key, f.stale}]) != 1 || len(f.directAsks.retries[f.key].origins) != 1 {
		t.Error("the loss is not remembered, or is not repeated")
	}
	for i := range maxDirectOrigins - 1 {
		f.askDirect(nil, f.stale, f.key, [8]byte{2, byte(i)}, 1, *f.now)
	}
	late := f.now.Add(seqnoRequestSuppress)
	if len(f.askDirect(nil, f.stale, f.key, [8]byte{3}, 1, late.Add(-1))) != 0 || len(f.askDirect(nil, f.stale, f.key, [8]byte{3}, 1, late)) != 1 {
		t.Error("the places are not free as soon as their 2 s end, whenever the sweep comes")
	}
}

// Every host a direct neighbor may announce goes with its link, and everyone who holds a stale route is asked for each.
func TestLossOfEveryHostAsksEveryHolder(t *testing.T) {
	const holders = 40
	f := newDirectLoss(t)
	f.mu.Lock()
	defer f.mu.Unlock()
	stale := []*neighborState{f.stale}
	for i := range holders - 1 {
		stale = append(stale, f.addPeerLocked(fmt.Sprint("holder ", i)))
	}
	for i := range maxDirectRoutes {
		f.key = clockReadKey(3 + i)
		f.update(f.transit, 5, 96)
		f.advertiseTo(f.stale, f.key, true, *f.now)
		f.update(f.direct, 5, 0)
		f.update(f.transit, 5, MetricInfinity)
		f.routes.dropRoute(f.transit, f.key, f.routes.entries[f.key], *f.now)
		for _, n := range stale {
			f.update(n, 5, 200)
		}
		wantHop(t, f.Speaker, f.key, f.direct)
	}
	// each stale route drew a request of its own as it came
	*f.now = f.now.Add(seqnoRequestSuppress)
	f.mu.Unlock()
	f.h.Unselect(LinkDown)
	f.mu.Lock()
	if asks := f.starvedDirectActions(*f.now); len(asks) != maxDirectRoutes*holders {
		t.Errorf("%d requests, want %d", len(asks), maxDirectRoutes*holders)
	}
	*f.now = f.now.Add(seqnoRetryInitial)
	if asks := f.retryDirectLocked(*f.now); len(asks) != maxDirectRoutes*(holders+1) {
		t.Errorf("%d requests in the first repeat, want %d and those to the direct neighbor", len(asks), maxDirectRoutes*holders)
	}
}

// A direct neighbor that goes from host to host has as many of them repeated as it may hold at a time, whatever becomes of its routes and its session. Each loss is
// asked about all the same, and it takes nothing from another direct neighbor.
func TestNeighborThatLosesHostAfterHost(t *testing.T) {
	f := newDirectLoss(t)
	second := addDirectPath(t, f.Speaker, "second", f.direct.identity).state
	second.addr = f.linkLocal
	f.mu.Lock()
	defer f.mu.Unlock()
	next := 3
	lose := func(n *neighborState) []string {
		t.Helper()
		f.key = clockReadKey(next)
		next++
		f.update(f.transit, 5, 96)
		f.advertiseTo(f.stale, f.key, true, *f.now)
		f.update(f.stale, 5, 200)
		f.update(n, 5, 0)
		f.update(f.transit, 5, MetricInfinity)
		f.routes.dropRoute(f.transit, f.key, f.routes.entries[f.key], *f.now)
		wantHop(t, f.Speaker, f.key, n)
		*f.now = f.now.Add(seqnoRequestSuppress)
		asked := f.update(n, 5, MetricInfinity)
		f.routes.dropRoute(n, f.key, f.routes.entries[f.key], *f.now)
		return asked
	}
	repeated := func(want bool) {
		t.Helper()
		if _, got := f.directAsks.retries[f.key]; got != want {
			t.Fatalf("host %d is repeated: %t, want %t", next-1, got, want)
		}
	}
	for range maxDirectRoutes {
		f.want("a loss", lose(f.direct), "stale 6")
		repeated(true)
	}
	f.want("a loss past the bound", lose(f.direct), "stale 6")
	repeated(false)
	f.want("a loss of another neighbor", lose(second), "stale 6")
	repeated(true)
	f.mu.Unlock()
	again := addDirectPath(t, f.Speaker, f.direct.peer.ID, f.direct.identity).state
	again.addr = f.linkLocal
	f.mu.Lock()
	f.want("a loss of the next session", lose(again), "stale 6")
	repeated(false)
	f.key = clockReadKey(3)
	f.update(f.transit, 6, 96)
	wantHop(t, f.Speaker, f.key, f.transit)
	f.want("a loss after the first host has recovered", lose(again), "stale 6")
	repeated(true)
	f.repeats()
	if len(f.directAsks.retries) != 0 {
		t.Fatalf("%d hosts are still repeated", len(f.directAsks.retries))
	}
	f.want("a loss with room for it", lose(again), "stale 6")
	repeated(true)
}

// pass runs the part of a pass that expires routes and asks for them, and names what it asks
func (f *directLoss) pass() []string {
	f.t.Helper()
	f.sweepExpiredLocked(*f.now)
	actions := append(f.starvedActions(*f.now), f.retryStarvedLocked(*f.now)...)
	actions = append(actions, f.starvedDirectActions(*f.now)...)
	return f.asks(append(actions, f.retryDirectLocked(*f.now)...))
}

// passes runs a pass each second and names what they ask and when
func (f *directLoss) passes(seconds int) []string {
	f.t.Helper()
	var out []string
	for second := range seconds {
		*f.now = f.now.Add(time.Second)
		for _, ask := range f.pass() {
			out = append(out, fmt.Sprint(second+1, " ", ask))
		}
	}
	return out
}

// The hosts of a full direct session are lost at once with it. Each place is free again for the first loss that comes when its repeats are over, be it at that very
// moment, or when this node announces the host itself.
func TestEndedLossMakesRoomForTheNext(t *testing.T) {
	for _, own := range []bool{false, true} {
		t.Run(fmt.Sprint("announced here ", own), func(t *testing.T) {
			f := newDirectLoss(t)
			f.mu.Lock()
			defer f.mu.Unlock()
			for i := range maxDirectRoutes + 1 {
				f.key = clockReadKey(3 + i)
				f.update(f.transit, 5, 96)
				f.advertiseTo(f.stale, f.key, true, *f.now)
				f.update(f.stale, 5, 200)
				if i < maxDirectRoutes {
					f.update(f.direct, 5, 0)
				}
				f.update(f.transit, 5, MetricInfinity)
				f.routes.dropRoute(f.transit, f.key, f.routes.entries[f.key], *f.now)
			}
			f.passes(60)
			f.mu.Unlock()
			f.h.Close()
			again := addDirectPath(t, f.Speaker, f.direct.peer.ID, f.direct.identity).state
			again.addr = f.linkLocal
			f.mu.Lock()
			f.pass()
			if len(f.starveRetries) != 0 || len(f.directAsks.retries) != maxDirectRoutes {
				t.Fatalf("%d ordinary losses and %d hosts are repeated, want none and %d", len(f.starveRetries), len(f.directAsks.retries), maxDirectRoutes)
			}
			f.want("the passes before the next host", f.passes(6))
			if own {
				f.mu.Unlock()
				f.SetOriginated([]OriginatedRoute{{Destination: clockReadKey(3).dest}})
				f.mu.Lock()
				f.passes(1)
			}
			// its route expires 42 s from now, with the last repeats
			adv := advertisement{routerID: [8]byte{1}, seqno: 5}
			f.handlePacketLocked(again, again.addr, EncodePacket(updateTLVs(f.key, adv, 12*time.Second)), *f.now, nowMicros())
			wantHop(t, f.Speaker, f.key, again)
			if own {
				f.want("the loss", f.update(again, 5, MetricInfinity), "stale 6")
				f.want("the passes after it", f.passes(60), "3 direct 6", "3 stale 6", "6 direct 6", "6 stale 6", "12 direct 6", "12 stale 6", "24 direct 6", "24 stale 6")
				return
			}
			f.want("the passes before the loss", f.passes(41))
			if len(f.directAsks.retries) != maxDirectRoutes {
				t.Fatalf("%d hosts are left before the repeats are over, want %d", len(f.directAsks.retries), maxDirectRoutes)
			}
			f.want("the loss and the passes after it", f.passes(60),
				"1 stale 6", "4 direct 6", "4 stale 6", "7 direct 6", "7 stale 6", "13 direct 6", "13 stale 6", "25 direct 6", "25 stale 6")
		})
	}
}

// The direct neighbor is the only one to ask when its claim ends forwarding, and its session closes before a pass. The loss is repeated all the same, to the one
// whose link has a finite cost again by then.
func TestLossOutlivesTheSessionToAsk(t *testing.T) {
	f := newDirectLoss(t)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.beforeForwardingIsLost()
	f.handlePacketLocked(f.stale, f.stale.addr, EncodePacket(unreachable), *f.now, nowMicros())
	adv := advertisement{routerID: [8]byte{1}, seqno: 4}
	f.handlePacketLocked(f.direct, f.direct.addr, EncodePacket(updateTLVs(f.key, adv, 10*time.Minute)), *f.now, nowMicros())
	f.mu.Unlock()
	f.h.Close()
	f.mu.Lock()
	reachable := []RawTLV{EncodeIHU(IHU{RxCost: 96, Interval: 6000})}
	actions, _ := f.handlePacketLocked(f.stale, f.stale.addr, EncodePacket(reachable), *f.now, nowMicros())
	f.want("the packet that takes the waiting requests", f.asks(actions))
	f.want("a minute of passes", f.passes(60), "3 stale 6", "6 stale 6", "12 stale 6", "24 stale 6")
}

// The direct route is lost and back before the pass that asks. The request goes out as it would for an ordinary route, and there is nothing to repeat or to count.
func TestRecoveryBeforeThePassLeavesNothingToRepeat(t *testing.T) {
	f := newDirectLoss(t)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.beforeForwardingIsLost()
	for _, metric := range []uint16{MetricInfinity, 0} {
		adv := advertisement{routerID: [8]byte{1}, seqno: 5, metric: metric}
		f.handlePacketLocked(f.direct, f.direct.addr, EncodePacket(updateTLVs(f.key, adv, 10*time.Minute)), *f.now, nowMicros())
	}
	wantHop(t, f.Speaker, f.key, f.direct)
	f.want("the pass", f.asks(f.starve()), "stale 6")
	if len(f.directAsks.retries)+len(f.directAsks.lost) != 0 {
		t.Error("a host that has a route again is repeated")
	}
	f.want("a minute of passes", f.repeats())
}
