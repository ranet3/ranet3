// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/internal/bubble"
	"ranet3.com/pkgs/ranet3/transport"
)

func followPeer(t *testing.T, dialed bool, nat NAT) *collisionPeer {
	t.Helper()
	p, _ := chainPeer(t, time.Now())
	p.session = newSession(p.session.mux, nil, p.old, RekeyTiming{}, p.session.suites, true, nil)
	p.session.dialed, p.session.announced = dialed, true
	p.session.nat = nat
	runSession(t, p.session)
	synctest.Wait()
	return p
}

func movedRequest(p *collisionPeer, moved *transport.MemoryConn, mid uint32) {
	p.t.Helper()
	stored := p.conn
	defer func() { p.conn = stored }()
	p.conn = moved
	p.request(INFORMATIONAL, mid, nil)
	p.next("the answer at the request's source", INFORMATIONAL, true)
}

// answerCheck answers, from moved, the check of it the session sends there
func answerCheck(p *collisionPeer, moved *transport.MemoryConn) {
	p.t.Helper()
	stored := p.conn
	defer func() { p.conn = stored }()
	p.conn = moved
	check, inner := p.next("the check of the new address", INFORMATIONAL, false)
	p.reply(INFORMATIONAL, check.MessageID, copiedCookies(inner))
	synctest.Wait()
}

func sendsTo(p *collisionPeer, at, other *transport.MemoryConn) bool {
	p.t.Helper()
	const silenceWindow = time.Nanosecond
	stored := p.conn
	defer func() { p.conn = stored }()
	p.session.Probe()
	synctest.Wait()
	p.conn = other
	if !p.silent(silenceWindow) {
		return false
	}
	p.conn = at
	check, _ := p.next("the liveness check", INFORMATIONAL, false)
	p.reply(INFORMATIONAL, check.MessageID, nil)
	synctest.Wait()
	return true
}

// a dial through a relay that rewrites both ends' addresses leaves both ends behind a NAT, and of them the end that dialed stays where its peer moves while the end that answered follows
func TestHandshakeTellsWhichEndFollows(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		pair := dialSeenPair(t, true)
		if pair.initiator.follows() || !pair.responder.follows() {
			t.Errorf("behind a NAT the end that dialed follows %v and the end that answered %v, want false and true", pair.initiator.follows(), pair.responder.follows())
		}
	})(t)
}

// RFC 7296 section 2.23: "A host behind a NAT SHOULD NOT do this type of dynamic address update"
// a fresh request from a new address is answered there whatever the session does, as section 2.11 has it, and the session's own requests then go to the new address only where it follows
// the end that dialed follows only where it finds no NAT, and the end that answered follows whatever it finds
func TestOnlyAnEndThatFollowsMovesToAPeersNewAddress(t *testing.T) {
	for _, test := range []struct {
		name    string
		dialed  bool
		nat     NAT
		follows bool
	}{
		{"end that dialed, behind a NAT", true, NATBehind, false},
		{"end that dialed, with no NAT known", true, NATUnknown, false},
		{"end that dialed, behind none", true, NATNone, true},
		{"end that answered, behind a NAT", false, NATBehind, true},
		{"end that answered, with no NAT known", false, NATUnknown, true},
	} {
		t.Run(test.name, bubble.Run(func(t *testing.T) {
			p := followPeer(t, test.dialed, test.nat)
			stored := p.session.Mux().Endpoint().AddrPort()
			moved := listenPeer(t)
			movedRequest(p, moved, 0)
			at, other := p.conn, moved
			if test.follows {
				answerCheck(p, moved)
				at, other = moved, p.conn
			}
			if !sendsTo(p, at, other) {
				t.Errorf("the session sent its next request to %s, want it to follow %v", other.LocalAddr(), test.follows)
			}
			if got := p.session.Mux().Endpoint().AddrPort(); (got != stored) != test.follows {
				t.Errorf("the session sends to %s, stored %s, want it to follow %v", got, stored, test.follows)
			}
		}))
	}
}

// the record of sends is about the endpoint, so an answer sent to the new address of a peer that moved ends an outage only at an end that follows, once the peer answered the check of that address
func TestAnswerToAMovedPeerCountsOnlyAtAnEndThatFollows(t *testing.T) {
	for _, follows := range []bool{false, true} {
		t.Run(map[bool]string{false: "stays", true: "follows"}[follows], bubble.Run(func(t *testing.T) {
			p, _ := chainPeer(t, time.Now())
			events := &recorder{}
			s := newSession(p.session.mux, nil, p.old, RekeyTiming{}, p.session.suites, true, nil)
			p.session = s
			s.dialed, s.nat, s.events, s.sendFailures = true, NATBehind, events.record, 1
			if follows {
				s.nat = NATNone
			}
			// an end that stays checks its endpoint at such a request, and that send would end the outage by itself
			s.quiet.Store(!follows)
			runSession(t, s)
			synctest.Wait()
			moved := listenPeer(t)
			answers := func(mid uint32, when string, failures, recovered int) {
				t.Helper()
				movedRequest(p, moved, mid)
				synctest.Wait()
				if got := recordedKind(events, "ike.send.recovered"); s.sendFailures != failures || got != recovered {
					t.Errorf("behind the answer at the new address %s %d failed sends are recorded and %d recoveries, want %d and %d", when, s.sendFailures, got, failures, recovered)
				}
			}
			answers(0, "no check has shown", 1, 0)
			if follows {
				answerCheck(p, moved)
				answers(1, "a check has shown", 0, 1)
			} else {
				answers(1, "a second time", 1, 0)
			}
		}))
	}
}

func TestEndThatStaysAnswersAQuestionWithItsSource(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		p := followPeer(t, true, NATBehind)
		stored := p.session.Mux().Endpoint().AddrPort()
		moved := listenPeer(t)
		kept := p.conn
		p.conn = moved
		p.request(INFORMATIONAL, 0, []RawPayload{seenNotify(nil)})
		_, inner := p.next("the answer at the question's source", INFORMATIONAL, true)
		p.conn = kept
		if want := []RawPayload{seenNotify(encodeSeen(addrOf(moved.LocalAddr().(*net.UDPAddr))))}; !samePayloads(inner, want) {
			t.Errorf("the session answered %v, want %v", inner, want)
		}
		if got := p.session.Mux().Endpoint().AddrPort(); got != stored {
			t.Errorf("the session sends to %s, want %s as before", got, stored)
		}
	})(t)
}

// After a network change the dialer stays put until a fresh comparison rules out NAT at this end.
func TestDialerFollowsAgainOnlyOnceAnAnswerSaysNoNAT(t *testing.T) {
	for _, announced := range []bool{true, false} {
		name := map[bool]string{true: "peer that answers", false: "peer that does not"}[announced]
		t.Run(name, bubble.Run(func(t *testing.T) {
			p := newHubFollowPeer(t, true, announced)
			s := p.session
			runSession(t, s)
			synctest.Wait()
			s.hub.NetworkChanged()
			moved := listenPeer(t)
			movedRequest(p, moved, 0)
			if !sendsTo(p, p.conn, moved) {
				t.Fatal("the end that dialed followed with no NAT known")
			}
			if asked := ask(t, s); asked != announced {
				t.Fatalf("AskSeen started a question %v, want %v", asked, announced)
			}
			if announced {
				request, _ := p.next("the question", INFORMATIONAL, false)
				p.reply(INFORMATIONAL, request.MessageID, []RawPayload{seenNotify(encodeSeen(addrOf(p.addr)))})
				synctest.Wait()
			}
			movedRequest(p, moved, 1)
			at, other := p.conn, moved
			if announced {
				answerCheck(p, moved)
				at, other = moved, p.conn
			}
			if !sendsTo(p, at, other) {
				t.Errorf("after the peer's answer %v the session sent its next request to %s", announced, other.LocalAddr())
			}
		}))
	}
}

func TestSeenAnswerArrivalPrecedesRecording(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		const (
			transit     = time.Millisecond
			answerDelay = 3 * time.Millisecond
		)
		p, _ := chainPeer(t, time.Now())
		p.session = newSession(p.session.mux, nil, p.old, RekeyTiming{}, p.session.suites, true, nil)
		s := p.session
		s.dialed, s.announced = true, true
		s.nat = NATNone
		wantEvents := []string{"ike.answer", "ike.seen"}
		var events []string
		var firstOut time.Time
		s.events = func(_, _ identity.Identity, kind string, attrs ...slog.Attr) {
			if slices.Contains(wantEvents, kind) {
				events = append(events, kind)
			}
			if kind == "ike.answer" {
				for _, attr := range attrs {
					if attr.Key == "first_out" {
						firstOut, _ = time.Parse(time.RFC3339Nano, attr.Value.String())
					}
				}
				time.Sleep(answerDelay)
			}
		}
		runSession(t, s)

		old := s.Mux().Endpoint().AddrPort()
		sent := time.Now()
		asked := s.AskSeen(t.Context())
		if !asked.Started() {
			t.Fatalf("the session asked nothing, for %q", asked.NotAsked)
		}
		request, _ := p.next("the question", INFORMATIONAL, false)
		stored := p.conn
		defer func() { p.conn = stored }()
		p.conn = listenPeer(t)
		local := addrOf(p.addr)
		time.Sleep(transit)
		arrived := time.Now()
		p.reply(INFORMATIONAL, request.MessageID, []RawPayload{seenNotify(encodeSeen(local))})
		select {
		case <-asked.Answered:
		case <-time.After(answerBudget):
			t.Fatal("no answer arrived")
		}

		synctest.Wait()
		want := SeenAddress{Address: local, Local: local, At: arrived}
		if nat, got := s.SeenState(); nat != NATNone || got != want {
			t.Errorf("SeenState() = %v, %+v, want %v, %+v", nat, got, NATNone, want)
		}
		if got := s.Mux().Endpoint().AddrPort(); got != old {
			t.Errorf("the answer moved the endpoint from %v to %v", old, got)
		}
		if !slices.Equal(events, wantEvents) {
			t.Errorf("events %q, want %q", events, wantEvents)
		}
		if !firstOut.Equal(sent) {
			t.Errorf("the answer's event has the question first out at %s, want %s", firstOut, sent)
		}
	})(t)
}

// the answer that tells this end of a NAT moves nothing itself, wherever it comes from, and decides whether the peer's next request has a new address checked
func TestDialerChecksANewAddressByTheNATOfItsLastAnswer(t *testing.T) {
	for _, test := range []struct {
		before, after NAT
		follows       bool
	}{
		{NATNone, NATBehind, false},
		{NATBehind, NATNone, true},
	} {
		t.Run(test.before.String()+" to "+test.after.String(), bubble.Run(func(t *testing.T) {
			p := followPeer(t, true, test.before)
			s := p.session
			old, moved := p.conn, listenPeer(t)
			want := s.Mux().Endpoint().AddrPort()
			reported := *p.addr
			if test.after == NATBehind {
				reported.IP = net.IPv4(192, 0, 2, 1)
			}

			if !ask(t, s) {
				t.Fatal("AskSeen started no question")
			}
			request, _ := p.next("the question", INFORMATIONAL, false)
			p.conn = moved
			p.reply(INFORMATIONAL, request.MessageID, []RawPayload{seenNotify(encodeSeen(addrOf(&reported)))})
			p.conn = old
			synctest.Wait()

			if got := s.Mux().Endpoint().AddrPort(); got != want {
				t.Errorf("after the answer the endpoint is %s, want %s", got, want)
			}
			if got := s.NAT(); got != test.after {
				t.Errorf("after the answer the NAT is %s, want %s", got, test.after)
			}
			movedRequest(p, moved, 0)
			at, other := old, moved
			if test.follows {
				answerCheck(p, moved)
				at, other = moved, old
			}
			checkFollowDestination(p, at, other)
		}))
	}
}

func newHubFollowPeer(t *testing.T, dialed, announced bool) *collisionPeer {
	t.Helper()
	p, _ := chainPeer(t, time.Now())
	hub := &transport.Hub{}
	hub.NetworkChanged()
	network := hub.Network()
	s := newSession(p.session.mux, hub, p.old, RekeyTiming{}, p.session.suites, true, nil)
	p.session = s
	s.dialed, s.announced = dialed, announced
	s.seenMu.Lock()
	s.nat, s.natGen = NATNone, network
	s.seenMu.Unlock()
	if got := s.NAT(); got != NATNone {
		t.Fatalf("initial NAT = %v, want none", got)
	}
	return p
}

func checkFollowDestination(p *collisionPeer, at, other *transport.MemoryConn) {
	p.t.Helper()
	want := addrOf(at.LocalAddr().(*net.UDPAddr))
	if got := p.session.Mux().Endpoint().AddrPort(); got != want {
		p.t.Errorf("stored endpoint = %s, want %s", got, want)
	}
	if !sendsTo(p, at, other) {
		p.t.Fatalf("the next probe went to %s, want %s", other.LocalAddr(), want)
	}
}

func TestMovedRequestRightAfterANetworkChange(t *testing.T) {
	for _, tc := range []struct {
		name   string
		dialed bool
		moves  int
	}{
		{"dialer", true, 0},
		{"responder", false, 1},
	} {
		t.Run(tc.name, bubble.Run(func(t *testing.T) {
			p := newHubFollowPeer(t, tc.dialed, false)
			s := p.session
			moves := &kindRecorder{kind: "ike.endpoint.moved"}
			s.events = moves.record
			runSession(t, s)
			synctest.Wait()
			notAsked(t, s, SeenUnannounced)

			moved := listenPeer(t)
			s.hub.NetworkChanged()
			movedRequest(p, moved, 0)
			synctest.Wait()
			if !tc.dialed {
				answerCheck(p, moved)
			}
			if got := s.NAT(); got != NATUnknown {
				t.Errorf("NAT after the change = %v, want unknown", got)
			}
			if got := len(moves.events()); got != tc.moves {
				t.Errorf("got %d ike.endpoint.moved events, want %d", got, tc.moves)
			}
			if tc.dialed {
				checkFollowDestination(p, p.conn, moved)
			} else {
				checkFollowDestination(p, moved, p.conn)
			}
		}))
	}
}

func TestDialerUsesFreshAnswerOnlyForLaterMoves(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		p := newHubFollowPeer(t, true, true)
		s := p.session
		var events []string
		s.events = func(_, _ identity.Identity, kind string, _ ...slog.Attr) {
			switch kind {
			case "ike.answer", "ike.endpoint.moved", "ike.seen":
				events = append(events, kind)
			}
		}
		runSession(t, s)
		synctest.Wait()

		old, moved := p.conn, listenPeer(t)
		local := addrOf(p.addr)
		answer := func(what string, from *transport.MemoryConn, change bool) {
			t.Helper()
			asked := s.AskSeen(t.Context())
			if !asked.Started() {
				t.Fatalf("%s did not start, reason %q", what, asked.NotAsked)
			}
			request, _ := p.next(what, INFORMATIONAL, false)
			synctest.Wait()
			events = nil
			reported := *p.addr
			if change {
				s.hub.NetworkChanged()
				reported.IP = net.IPv4(192, 0, 2, 1)
			}
			select {
			case <-asked.Answered:
				t.Fatalf("%s completed before its reply", what)
			default:
			}
			arrived := time.Now()
			p.conn = from
			p.reply(INFORMATIONAL, request.MessageID, []RawPayload{seenNotify(encodeSeen(addrOf(&reported)))})
			p.conn = old
			synctest.Wait()
			select {
			case _, ok := <-asked.Answered:
				if ok {
					t.Fatalf("%s sent a value instead of closing Answered", what)
				}
			default:
				t.Fatalf("%s did not complete", what)
			}
			want := []string{"ike.answer"}
			if !change {
				want = append(want, "ike.seen")
				seen := SeenAddress{Address: local, Local: local, At: arrived}
				if nat, got := s.SeenState(); nat != NATNone || got != seen || s.NAT() != NATNone {
					t.Fatalf("after %s SeenState() = %v, %+v and NAT() = %v, want none and %+v", what, nat, got, s.NAT(), seen)
				}
			}
			if !slices.Equal(events, want) {
				t.Errorf("after %s got events %q, want %q", what, events, want)
			}
		}

		answer("initial question", old, false)
		_, before := s.SeenState()

		idleFor(seenAskInterval, s)
		answer("question sent before the hub changed", moved, true)
		if nat, got := s.SeenState(); nat != NATUnknown || got != before || s.NAT() != NATUnknown {
			t.Errorf("after the stale answer SeenState() = %v, %+v and NAT() = %v, want unknown and %+v", nat, got, s.NAT(), before)
		}
		checkFollowDestination(p, old, moved)

		idleFor(seenAskInterval, s)
		answer("question sent after the hub changed", moved, false)
		_, fresh := s.SeenState()
		checkFollowDestination(p, old, moved)

		events = nil
		movedRequest(p, moved, 0)
		answerCheck(p, moved)
		if want := []string{"ike.endpoint.moved", "ike.answer"}; !slices.Equal(events, want) {
			t.Errorf("after the later request got events %q, want %q", events, want)
		}
		checkFollowDestination(p, moved, old)
		if nat, got := s.SeenState(); nat != NATNone || got != fresh || s.NAT() != NATNone {
			t.Fatalf("after the move SeenState() = %v, %+v and NAT() = %v, want none and %+v", nat, got, s.NAT(), fresh)
		}

		events = nil
		s.hub.NetworkChanged()
		movedRequest(p, old, 1)
		synctest.Wait()
		if len(events) != 0 {
			t.Errorf("after the request on the changed network got events %q, want none", events)
		}
		if nat, got := s.SeenState(); nat != NATUnknown || got != fresh || s.NAT() != NATUnknown {
			t.Errorf("after the request on the changed network SeenState() = %v, %+v and NAT() = %v, want unknown and %+v", nat, got, s.NAT(), fresh)
		}
		checkFollowDestination(p, moved, old)
	})(t)
}

// a session whose mux keeps an IPv4 address takes fresh requests of its peer's from an IPv6 address, which nothing sent from that source reaches
// each answer goes back there, and the session checks no address for it, and leaves the check of an address it can reach alone
func TestRequestFromTheFamilyAKeptSourceCannotReachNamesNoAddress(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		near, away, far := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.3")
		near6, far6 := netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::3")
		m := newMesh(t, []netip.Addr{near, away, near6}, []netip.Addr{far, far6})
		events := &recorder{}
		s, session := m.established(t, near, far, events.record)
		session.dpdEvery = noDPD
		runSession(t, session)

		for i, step := range []struct {
			from, to netip.Addr
			// sent is where the session's messages of the step go, its answer first
			sent     []netip.Addr
			recorded []string
		}{
			{near6, far6, []netip.Addr{near6}, nil},
			{away, far, []netip.Addr{away, away}, []string{"check 192.0.2.2:29584 sent"}},
			{near6, far6, []netip.Addr{near6}, []string{"check 192.0.2.2:29584 sent"}},
		} {
			s.to = m.mux(step.from, step.to).Endpoint()
			s.send(INFORMATIONAL, uint32(2+i), nil)
			time.Sleep(time.Second / 2)
			var sent []netip.Addr
			for _, c := range m.answered(INFORMATIONAL) {
				if c.from != step.to {
					t.Errorf("step %d: the session sent to %s from %s, want %s", i, c.to, c.from, step.to)
				}
				sent = append(sent, c.to)
			}
			if !slices.Equal(sent, step.sent) {
				t.Errorf("step %d: the session sent to %v, want %v", i, sent, step.sent)
			}
			if got := endpointEvents(events.recorded(), func(addr string) string { return addr }); !slices.Equal(got, step.recorded) {
				t.Errorf("step %d: the session recorded %q, want %q", i, got, step.recorded)
			}
		}
	})(t)
}
