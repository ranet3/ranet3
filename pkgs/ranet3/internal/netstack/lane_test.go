// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package netstack

import (
	"bytes"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/schema"
	"ranet3.com/pkgs/ranet3/srv6"
	"ranet3.com/pkgs/wireguard/tun"
)

// newLaneNode is newTransitNode on a mesh opened ownedOnly, as every platform
// shipping a userspace exit opens it, so a read off the tun from a source this
// node does not own is dropped toward any destination
func newLaneNode(tb testing.TB) *transitNode {
	tb.Helper()
	dev := &scriptedDevice{writes: make(chan recordedWrite, 64), reads: make(chan scriptedRead), closed: make(chan struct{})}
	m := &Mesh{Name: "test0", Routes: NewRouteTable(), closed: make(chan struct{}), ownedOnly: true}
	m.setDevice(dev)
	m.startSegmentReports()
	m.startOutboundPipeline()
	m.SetOverlay(transitOverlay)
	m.SetAnswerSources(AnswerSources{Router4: transitOwn[4], Router6: transitOwn[6]})
	m.SetAnswerTTL(64)
	tb.Cleanup(m.Close)
	n := &transitNode{m: m, tun: dev, from: &recordingPeer{}, out: &recordingPeer{}, exit: &recordingExit{}}
	n.fromPeer = n.from.peer(tb, "from")
	n.outPeer = n.out.peer(tb, "out")
	for _, family := range []int{4, 6} {
		m.Routes.Set(netip.Prefix{}, hostPrefix(transitSender[family]), n.fromPeer)
		m.Routes.Set(netip.Prefix{}, hostPrefix(transitFar[family]), n.outPeer)
		m.Routes.Set(netip.Prefix{}, hostPrefix(transitOwn[family]), Local)
	}
	return n
}

// laid is a fill laying packets as a tun read lays them
func laid(packets ...[]byte) func([]byte, []tun.ReadPacket) int {
	return func(slab []byte, reads []tun.ReadPacket) int { return layOut(slab, reads, packets) }
}

// An exit's reply comes from the destination its leaf sent to, a source this
// node does not own, which a read off the tun of an ownedOnly mesh drops. The
// lane carries it to the leaf's session, and still drops a source another node
// owns, as a read off the tun does.
func TestLaneCarriesExitReplyTunReadDropsAsUnowned(t *testing.T) {
	for _, family := range []int{4, 6} {
		t.Run(fmt.Sprintf("IPv%d", family), func(t *testing.T) {
			n := newLaneNode(t)
			reply := udpPacket(transitNowhere[family], transitSender[family], 100, false)

			b := newOutboundBatch(1)
			if peer := rereadTo(n.m, b, reply)[0]; peer != nil {
				t.Fatalf("a read off the tun from %s, which this node does not own, went to %v, so this proves nothing", transitNowhere[family], peer)
			}

			lane := n.m.OpenLane()
			defer lane.Close()
			if !lane.Fill(laid(reply)) {
				t.Fatal("an open lane of an open mesh filled nothing")
			}
			forged := udpPacket(transitFar[family], transitSender[family], 100, false)
			if !lane.Fill(laid(forged)) {
				t.Fatal("an open lane of an open mesh filled nothing")
			}
			sent := n.from.packets(t)
			if len(sent) != 1 || !bytes.Equal(sent[0], reply) {
				t.Errorf("the leaf's session was sent %d packets, want the reply alone", len(sent))
			}
			if counted := n.m.TransitCounters(); counted.UnownedSource != 1 || counted.Forged != 1 {
				t.Errorf("counted %+v, want the tun read's unowned source and the lane's forged one", counted)
			}
		})
	}
}

// The mesh's Close waits for an open lane as for a tun reader, and returns once
// the lane is given back. A lane opened after Close began fills nothing, and
// Close does not wait for it.
func TestMeshCloseWaitsForOpenLaneAndRefusesLaterOne(t *testing.T) {
	n := newLaneNode(t)
	lane := n.m.OpenLane()
	closed := make(chan struct{})
	go func() { n.m.Close(); close(closed) }()
	select {
	case <-closed:
		t.Fatal("Close returned while a lane was open")
	case <-time.After(closeHold):
	}
	select {
	case <-lane.Done():
	default:
		t.Fatal("the lane's Done is open while the mesh closes")
	}
	if lane.Fill(laid(udpPacket(transitNowhere[4], transitSender[4], 100, false))) {
		t.Error("a lane filled once the mesh was closing")
	}
	lane.Close()
	select {
	case <-closed:
	case <-time.After(deliveryTimeout):
		t.Fatal("Close did not return once the lane was given back")
	}
	late := n.m.OpenLane()
	if late.Fill(laid(udpPacket(transitNowhere[4], transitSender[4], 100, false))) {
		t.Error("a lane opened after Close filled")
	}
	late.Close()
	lane.Close()
}

// A full outbound queue cannot hold an answer to another peer, and Close
// keeps its workers until an open lane has finished submitting.
func TestLaneAnswerAndFillFinishBeforeMeshCloseDrainsOpenLane(t *testing.T) {
	release := make(chan struct{})
	sealing := make(chan struct{}, 1)
	blocked := NewPeer("blocked", func(int) (BatchSealer, error) {
		return func(raw [][]byte, headers []byte, out [][]byte) ([][]byte, error) {
			select {
			case sealing <- struct{}{}:
			default:
			}
			<-release
			return cloning(raw, headers, out)
		}, nil
	}, func([][]byte) error { return nil }, nil)
	t.Cleanup(blocked.Close)
	ungated := (&recordingPeer{}).peer(t, "ungated")
	m := &Mesh{
		Routes:       NewRouteTable(),
		closed:       make(chan struct{}),
		outboundJobs: make(chan *outboundBatch, 1),
		outboundFree: make(chan *outboundBatch, 3),
	}
	m.startSegmentReports()
	for range cap(m.outboundFree) {
		m.outboundFree <- newOutboundBatch(1)
	}
	m.outboundWorkerWG.Add(1)
	go m.outboundWorker()
	m.SetOverlay(transitOverlay)
	m.SetAnswerSources(AnswerSources{Router4: transitOwn[4]})
	m.SetAnswerTTL(64)
	m.Routes.Set(netip.Prefix{}, hostPrefix(transitFar[4]), blocked)
	m.Routes.Set(netip.Prefix{}, hostPrefix(transitSender[4]), ungated)
	lane := m.OpenLane()
	t.Cleanup(func() {
		select {
		case <-release:
		default:
			close(release)
		}
		lane.Close()
		m.Close()
	})

	reply := udpPacket(transitNowhere[4], transitFar[4], 100, false)
	if !lane.Fill(laid(reply)) {
		t.Fatal("the first batch was not submitted")
	}
	select {
	case <-sealing:
	case <-time.After(deliveryTimeout):
		t.Fatal("the worker did not begin sealing")
	}
	if !lane.Fill(laid(reply)) {
		t.Fatal("the second batch did not fill the queue")
	}
	filling := make(chan struct{})
	filled := make(chan bool, 1)
	go func() {
		filled <- lane.Fill(func(slab []byte, reads []tun.ReadPacket) int {
			close(filling)
			return layOut(slab, reads, [][]byte{reply})
		})
	}()
	select {
	case <-filling:
	case <-time.After(deliveryTimeout):
		t.Fatal("the third Fill did not take a free batch")
	}
	select {
	case <-filled:
		t.Fatal("Fill returned while the job queue was full")
	case <-time.After(closeHold):
	}

	answered := make(chan bool, 1)
	go func() {
		answered <- lane.Answer(udpPacket(transitSender[4], transitNowhere[4], 100, false), ExitNoRoute, 0)
	}()
	select {
	case ok := <-answered:
		if !ok {
			t.Fatal("the answer to the ungated peer was not sent")
		}
	case <-time.After(deliveryTimeout):
		t.Fatal("the answer waited for the full job queue")
	}
	closed := make(chan struct{})
	go func() { m.Close(); close(closed) }()
	select {
	case <-lane.Done():
	case <-time.After(deliveryTimeout):
		t.Fatal("Close did not begin")
	}
	select {
	case <-closed:
		t.Fatal("Close returned while the lane was open")
	case <-time.After(closeHold):
	}
	close(release)
	select {
	case ok := <-filled:
		if !ok {
			t.Fatal("Fill refused the queued batch")
		}
	case <-time.After(deliveryTimeout):
		t.Fatal("Fill did not finish after the worker resumed")
	}
	select {
	case <-closed:
		t.Fatal("Close returned before the lane closed")
	case <-time.After(closeHold):
	}
	lane.Close()
	select {
	case <-closed:
	case <-time.After(deliveryTimeout):
		t.Fatal("Close did not return after the lane closed")
	}
}

// Each kind of an exit's answer is sent toward the leaf from the router-id as
// its family's error: a flow past a limit is host
// unreachable over IPv4 and administratively prohibited over IPv6, as RFC 6888
// REQ-11 has it, and a too big carries the MTU it is given
func TestLaneAnswersEachKindAsItsFamilyAnswersIt(t *testing.T) {
	type want struct{ kind, code byte }
	for _, c := range []struct {
		name string
		kind ExitAnswer
		by   map[int]want
		rest uint32
	}{
		{"expired", ExitExpired, map[int]want{4: {11, 0}, 6: {3, 0}}, 0},
		{"prohibited", ExitProhibited, map[int]want{4: {3, 13}, 6: {1, 1}}, 0},
		{"too big", ExitTooBig, map[int]want{4: {3, 4}, 6: {2, 0}}, 1280},
		{"past the limit", ExitPastLimit, map[int]want{4: {3, 1}, 6: {1, 1}}, 0},
		{"no route", ExitNoRoute, map[int]want{4: {3, 0}, 6: {1, 0}}, 0},
	} {
		for _, family := range []int{4, 6} {
			t.Run(fmt.Sprintf("%s IPv%d", c.name, family), func(t *testing.T) {
				n := newLaneNode(t)
				lane := n.m.OpenLane()
				defer lane.Close()
				offending := udpPacket(transitSender[family], transitNowhere[family], 1400, true)
				if !lane.Answer(offending, c.kind, 1280) {
					t.Fatal("the answer did not go out")
				}
				sent := n.from.packets(t)
				if len(sent) != 1 {
					t.Fatalf("the leaf's session was sent %d packets, want the answer", len(sent))
				}
				got := readAnswer(t, sent[0])
				if got.kind != c.by[family].kind || got.code != c.by[family].code || got.rest != c.rest {
					t.Errorf("answered type %d code %d carrying %d, want type %d code %d carrying %d", got.kind, got.code, got.rest, c.by[family].kind, c.by[family].code, c.rest)
				}
				if got.from != transitOwn[family] || got.to != transitSender[family] {
					t.Errorf("answered from %s to %s, want from the router-id %s to the leaf %s", got.from, got.to, transitOwn[family], transitSender[family])
				}
			})
		}
	}
}

// Each kind of an exit's answer but a too big, which no limit holds back,
// draws on its source's ICMP bucket as the mesh's own answers do, so past the
// bucket's burst none goes out and Answer reports false
func TestLaneAnswersWithinTheSourcesICMPLimit(t *testing.T) {
	for _, c := range []struct {
		name string
		kind ExitAnswer
	}{
		{"expired", ExitExpired}, {"prohibited", ExitProhibited}, {"too big", ExitTooBig},
		{"past the limit", ExitPastLimit}, {"no route", ExitNoRoute},
	} {
		for _, family := range []int{4, 6} {
			t.Run(fmt.Sprintf("%s IPv%d", c.name, family), func(t *testing.T) {
				n := newLaneNode(t)
				lane := n.m.OpenLane()
				defer lane.Close()
				offending := udpPacket(transitSender[family], transitNowhere[family], 1400, true)
				for i := range icmpSourceBurst {
					if !lane.Answer(offending, c.kind, 1280) {
						t.Fatalf("answer %d of the %d the bucket holds did not go out", i+1, icmpSourceBurst)
					}
				}
				limited := c.kind != ExitTooBig
				if past := lane.Answer(offending, c.kind, 1280); past == limited {
					t.Errorf("the answer past the bucket went out %t, want %t", past, !limited)
				}
				want := icmpSourceBurst + 1
				if limited {
					want = icmpSourceBurst
				}
				if sent := n.from.packets(t); len(sent) != want {
					t.Errorf("the leaf's session was sent %d packets, want %d", len(sent), want)
				}
			})
		}
	}
}

// MTU is the largest packet the leaf's session carries, and zero toward an
// address the mesh routes to no peer
func TestLaneMTUIsTheSessionsTowardTheLeaf(t *testing.T) {
	n := newLaneNode(t)
	n.fromPeer.SetMTU(1360)
	lane := n.m.OpenLane()
	defer lane.Close()
	for _, family := range []int{4, 6} {
		if got := lane.MTU(transitNowhere[family], transitSender[family]); got != 1360 {
			t.Errorf("IPv%d: the MTU toward the leaf is %d, want its session's 1360", family, got)
		}
		if got := lane.MTU(transitNowhere[family], transitUnrouted[family]); got != 0 {
			t.Errorf("IPv%d: the MTU toward an unrouted address is %d, want 0", family, got)
		}
	}
}

// SameSession holds where the mesh sends toward both addresses through one
// peer, and fails where they sit behind two peers or either is no peer's
func TestLaneSameSessionIsOnePeerTowardBoth(t *testing.T) {
	n := newLaneNode(t)
	lane := n.m.OpenLane()
	defer lane.Close()
	for _, family := range []int{4, 6} {
		for _, c := range []struct {
			a, b netip.Addr
			want bool
		}{
			{transitSender[family], transitSender[family], true},
			{transitSender[family], transitFar[family], false},
			{transitFar[family], transitSender[family], false},
			{transitOwn[family], transitOwn[family], false},
			{transitUnrouted[family], transitUnrouted[family], false},
		} {
			if got := lane.SameSession(transitNowhere[family], c.a, c.b); got != c.want {
				t.Errorf("IPv%d: SameSession toward %s and %s is %t, want %t", family, c.a, c.b, got, c.want)
			}
		}
	}
}

// A steer entry sends a lane's packets toward the leaf by its first segment's
// session, not by the plain route's, and SameSession judges the leaf by that
// session: an address behind the waypoint's peer shares it, and one behind the
// plain route's peer, the leaf's neighbor there, does not. Without the entry
// the plain route's peer holds.
func TestLaneSameSessionIsTheSessionASteeredPacketLeavesBy(t *testing.T) {
	waypoint := segAddr("3fff:7::1")
	neighbor := map[int]netip.Addr{4: segAddr("192.0.2.6"), 6: segAddr("3fff::6")}
	for _, family := range []int{4, 6} {
		t.Run(fmt.Sprintf("IPv%d", family), func(t *testing.T) {
			n := newLaneNode(t)
			n.m.Routes.Set(netip.Prefix{}, hostPrefix(waypoint), n.outPeer)
			n.m.Routes.Set(netip.Prefix{}, hostPrefix(neighbor[family]), n.fromPeer)
			lane := n.m.OpenLane()
			defer lane.Close()
			leaf := transitSender[family]
			if !lane.SameSession(transitNowhere[family], neighbor[family], leaf) || lane.SameSession(transitNowhere[family], transitFar[family], leaf) {
				t.Fatal("unsteered, the leaf's session is not the plain route's peer's")
			}
			steering, err := srv6.NewSteerTable([]srv6.Steer{{To: schema.PrefixFrom(hostPrefix(leaf)), Via: []schema.Addr{schema.AddrFrom(waypoint)}}}, schema.MustAddr("3fff:b:0:100::1"))
			if err != nil {
				t.Fatal(err)
			}
			n.m.SetSteering(steering)
			if !lane.Fill(laid(udpPacket(transitNowhere[family], leaf, 100, false))) {
				t.Fatal("an open lane of an open mesh filled nothing")
			}
			if sent := n.out.packets(t); len(sent) != 1 {
				t.Fatalf("the waypoint's session was sent %d packets, want the steered one", len(sent))
			}
			if sent := n.from.packets(t); len(sent) != 0 {
				t.Fatalf("the plain route's session was sent %d packets, want none", len(sent))
			}
			if !lane.SameSession(transitNowhere[family], transitFar[family], leaf) {
				t.Errorf("an address behind the waypoint's peer does not share the steered leaf's session")
			}
			if lane.SameSession(transitNowhere[family], neighbor[family], leaf) {
				t.Errorf("an address behind the plain route's peer shares the steered leaf's session")
			}
		})
	}
}

// cap.exit via's path reaches its first segment only through the segment's
// own /128, so where only a covering route leads there classify sends the
// path's reads nowhere, and SameSession holds for no address the path takes.
// Through the /128 the waypoint's peer holds.
func TestLaneSameSessionIsNoneWhereThePathsFirstSegmentIsUnrouted(t *testing.T) {
	waypoint := segAddr("3fff:7::1")
	for _, family := range []int{4, 6} {
		t.Run(fmt.Sprintf("IPv%d", family), func(t *testing.T) {
			n := newLaneNode(t)
			n.m.Routes.Set(netip.Prefix{}, netip.PrefixFrom(waypoint, 64).Masked(), n.outPeer)
			steering, err := (*srv6.SteerTable)(nil).WithDefault(segAddr("3fff:b:0:100::1"), []netip.Addr{waypoint})
			if err != nil {
				t.Fatal(err)
			}
			n.m.SetSteering(steering)
			lane := n.m.OpenLane()
			defer lane.Close()
			away := transitNowhere[family]
			if lane.SameSession(transitSender[family], away, away) {
				t.Errorf("an address the path takes shares a session though its first segment has only a covering route")
			}
			n.m.Routes.Set(netip.Prefix{}, hostPrefix(waypoint), n.outPeer)
			if !lane.SameSession(transitSender[family], away, away) {
				t.Errorf("an address the path takes shares no session once its first segment has its own /128")
			}
		})
	}
}
