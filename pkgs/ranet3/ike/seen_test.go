// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/internal/bubble"
	"ranet3.com/pkgs/ranet3/transport"
)

const (
	seenPostSendChangeDelay  = time.Millisecond
	seenRecorderHold         = 4 * time.Second
	seenStartTimeout         = 3 * time.Second
	seenLookupDelay          = 4 * time.Second
	seenMidLookupChangeDelay = 2 * time.Second
	seenAskTimeout           = time.Minute
	seenDeadlineOffset       = time.Second
	seenSilenceWindow        = time.Nanosecond
	seenShutdownTimeout      = time.Minute
)

var vendorPayload = RawPayload{Type: PayloadV, Body: []byte("ranet3.com peer address")}

func carriesVendor(t *testing.T, payloads []RawPayload) bool {
	t.Helper()
	found := false
	for _, p := range payloads {
		if p.Type != PayloadV || !bytes.Equal(p.Body, vendorPayload.Body) {
			continue
		}
		found = true
		if p.Critical {
			t.Error("the IKE_AUTH Vendor ID has the critical bit set")
		}
	}
	return found
}

// seenNotify is a SEEN_ADDRESS notification of data, a question where data is empty
func seenNotify(data []byte) RawPayload {
	return RawPayload{Type: PayloadN, Body: EncodeNotify(Notify{Type: N_SEEN_ADDRESS, Data: data})}
}

func addrOf(a *net.UDPAddr) netip.AddrPort {
	return netip.AddrPortFrom(a.AddrPort().Addr().Unmap(), a.AddrPort().Port())
}

// The fixture sets the announcement state directly, without negotiating it.
func seenPeer(t *testing.T, announced bool) (*collisionPeer, *kindRecorder) {
	t.Helper()
	return seenPeerWithHub(t, announced, nil)
}

func seenPeerWithHub(t *testing.T, announced bool, hub *transport.Hub) (*collisionPeer, *kindRecorder) {
	t.Helper()
	p, _ := chainPeer(t, time.Now())
	seen := &kindRecorder{kind: "ike.seen"}
	p.session = newSession(p.session.mux, hub, p.old, RekeyTiming{}, p.session.suites, true, nil)
	p.session.events = seen.record
	p.session.announced = announced
	runSession(t, p.session)
	synctest.Wait()
	return p, seen
}

// idleFor lets d pass on the bubble's clock with traffic noted at each of sessions every few seconds, so no liveness check goes meanwhile
func idleFor(d time.Duration, sessions ...*Session) {
	for d > 0 {
		step := min(d, defaultDPDInterval/2)
		for _, s := range sessions {
			s.NoteTraffic()
		}
		time.Sleep(step)
		d -= step
	}
	synctest.Wait()
}

var announcing = []struct {
	name                 string
	fragments, announces bool
	extra                []RawPayload
}{
	{"fragments and announces", true, true, []RawPayload{vendorPayload}},
	{"fragments and does not announce", true, false, nil},
	{"does not fragment and announces", false, true, []RawPayload{vendorPayload}},
	{"does neither", false, false, nil},
	{"fragments and sends an unfamiliar Vendor ID", true, false, []RawPayload{{Type: PayloadV, Body: append(bytes.Clone(vendorPayload.Body), 'x')}}},
}

// RFC 7296 section 3.12: "MUST define a Vendor ID payload to announce the ability to implement the extension"
func TestDialAnnouncesOnlyWhereBothEndsFragment(t *testing.T) {
	for _, test := range announcing {
		t.Run("responder that "+test.name, bubble.Run(func(t *testing.T) {
			p := dialPlayed(t, classicalLists, nil)
			p.fragments = test.fragments
			p.authExtra = test.extra
			p.answerSAInit(1, modelBase, false)
			inner, _ := p.open(IKE_AUTH, 1)
			if sent := carriesVendor(t, inner); sent != test.fragments {
				t.Errorf("the IKE_AUTH request carries the Vendor ID %v, want %v", sent, test.fragments)
			}
			p.sendAuth(1, nil)
			session, err := p.ended()
			if err != nil {
				t.Fatalf("the dial ended with %v", err)
			}
			want := test.fragments && test.announces
			if got := session.Announced(); got != want {
				t.Errorf("the session counts the responder as announcing %v, want %v", got, want)
			}
		}))
	}
}

func TestResponderAnnouncesOnlyWhereBothEndsFragment(t *testing.T) {
	for _, test := range announcing {
		t.Run("initiator that "+test.name, bubble.Run(func(t *testing.T) {
			h := newResponderHarness(t, nil)
			var extra []RawPayload
			if test.fragments {
				extra = []RawPayload{fragmentationSupported}
			}
			s, refused := openScriptedWith(t, h, ikeOffer(), extra, false)
			if s == nil {
				t.Fatalf("the responder refused the offer with notify %d", refused)
			}
			request := s.authPayloads(s.model.signed(s.message1, s.model.nr, s.model.keys[3], scriptedIDi, 1))
			request = append(request, test.extra...)
			s.send(IKE_AUTH, 1, request)
			_, answer, _ := s.receive()
			if sent := carriesVendor(t, answer); sent != test.fragments {
				t.Errorf("the IKE_AUTH answer carries the Vendor ID %v, want %v", sent, test.fragments)
			}
			session := s.accepted(1, 0)
			want := test.fragments && test.announces
			if got := session.Announced(); got != want {
				t.Errorf("the session counts the initiator as announcing %v, want %v", got, want)
			}
		}))
	}
}

type seenPair struct {
	initiator, responder               *Session
	initiatorEvents, responderEvents   *kindRecorder
	initiatorAt, responderAt, dialedAt netip.AddrPort
}

// dialSeenPair dials a responder of this build, through a relay that rewrites both ends' addresses where relayed holds
func dialSeenPair(t *testing.T, relayed bool) *seenPair {
	t.Helper()
	pair := &seenPair{initiatorEvents: &kindRecorder{kind: "ike.seen"}, responderEvents: &kindRecorder{kind: "ike.seen"}}
	h := newResponderHarness(t, nil, pair.responderEvents.record)
	cfg := h.peerConfig()
	cfg.Events = pair.initiatorEvents.record
	loopback := netip.MustParseAddr("127.0.0.1")
	pair.responderAt = netip.AddrPortFrom(loopback, uint16(h.remotePort))
	if relayed {
		cfg.RemotePort = relay(t, h.remotePort, func(bool, *Header, []byte) bool { return true })
	}
	pair.dialedAt = netip.AddrPortFrom(loopback, uint16(cfg.RemotePort))
	ctx, cancel := context.WithTimeout(context.Background(), answerBudget)
	defer cancel()
	initiator, err := InitiateContext(ctx, cfg)
	if err != nil {
		t.Fatalf("the dial ended with %v", err)
	}
	t.Cleanup(func() { initiator.Mux().Close() })
	select {
	case pair.responder = <-h.sessions:
		<-h.identities
	case <-time.After(answerBudget):
		t.Fatal("the responder handed over no session")
	}
	t.Cleanup(func() { pair.responder.Mux().Close() })
	pair.initiator = initiator
	pair.initiatorAt = netip.AddrPortFrom(loopback, uint16(initiator.Mux().LocalAddr().(*net.UDPAddr).Port))
	runSession(t, pair.initiator)
	runSession(t, pair.responder)
	return pair
}

func ask(t *testing.T, s *Session) bool {
	t.Helper()
	return s.AskSeen(t.Context()).Started()
}

func notAsked(t *testing.T, s *Session, why SeenNotAsked) {
	t.Helper()
	if asked := s.AskSeen(t.Context()); asked.Started() || asked.NotAsked != why {
		t.Fatalf("AskSeen started a question %v, not asked %q, want not asked %q", asked.Started(), asked.NotAsked, why)
	}
}

// A completed question can leave the previous observation in place.
func askedSeen(t *testing.T, s *Session) SeenAddress {
	t.Helper()
	asked := s.AskSeen(t.Context())
	if !asked.Started() {
		t.Fatalf("the session asked nothing, for %q", asked.NotAsked)
	}
	select {
	case <-asked.Answered:
	case <-time.After(answerBudget):
		t.Fatal("no answer arrived")
	}
	_, seen := s.SeenState()
	return seen
}

// at the handshake each end uses the NAT_DETECTION_DESTINATION_IP it receives to check whether it is behind a NAT
// both ends support IKE fragmentation and announce that they can report the source address and port they see
// each asks the other and compares the accepted observation with the local address and port where the answer arrived
// on a direct path the two match, while through the relay each peer sees the relay's address and port
func TestPairAsksAndAnswersWhereItsPacketsComeFrom(t *testing.T) {
	for _, relayed := range []bool{false, true} {
		name := map[bool]string{false: "directly", true: "through a relay"}[relayed]
		t.Run(name, bubble.Run(func(t *testing.T) {
			pair := dialSeenPair(t, relayed)
			want := map[bool]NAT{false: NATNone, true: NATBehind}[relayed]
			for _, s := range []*Session{pair.initiator, pair.responder} {
				if !s.Announced() {
					t.Fatal("an end of the pair counts its peer as not announcing")
				}
				if got := s.NAT(); got != want {
					t.Errorf("an end of the pair finds NAT %s at the handshake, want %s", got, want)
				}
			}
			for _, end := range []struct {
				name           string
				s              *Session
				local, appears netip.AddrPort
				events         *kindRecorder
			}{
				{"the initiator", pair.initiator, pair.initiatorAt, pair.initiatorAt, pair.initiatorEvents},
				{"the responder", pair.responder, pair.responderAt, pair.responderAt, pair.responderEvents},
			} {
				if relayed {
					end.appears = pair.dialedAt
				}
				seen := askedSeen(t, end.s)
				if seen.Address != end.appears || seen.Local != end.local {
					t.Errorf("%s was seen at %s from %s, want %s from %s", end.name, seen.Address, seen.Local, end.appears, end.local)
				}
				if got := end.s.NAT(); got != want {
					t.Errorf("%s finds NAT %s after the answer, want %s", end.name, got, want)
				}
				recorded := []map[string]string{{"address": end.appears.String(), "local": end.local.String(), "nat": want.String()}}
				if got := end.events.events(); !slices.EqualFunc(got, recorded, maps.Equal) {
					t.Errorf("%s recorded %v, want %v", end.name, got, recorded)
				}
			}
		}))
	}
}

// The peer reports the question's source. The local comparison uses the answer's destination.
func TestAcceptedObservationComparedWithLocalAddressAndPort(t *testing.T) {
	for name, test := range map[string]struct {
		seen func(local netip.AddrPort) netip.AddrPort
		nat  NAT
	}{
		"local address and port the answer reached": {func(local netip.AddrPort) netip.AddrPort { return local }, NATNone},
		"another port":         {func(local netip.AddrPort) netip.AddrPort { return netip.AddrPortFrom(local.Addr(), local.Port()+1) }, NATBehind},
		"another IPv4 address": {func(netip.AddrPort) netip.AddrPort { return netip.MustParseAddrPort("192.0.2.1:4500") }, NATBehind},
		"IPv6 address":         {func(netip.AddrPort) netip.AddrPort { return netip.MustParseAddrPort("[2001:db8::1]:4500") }, NATBehind},
	} {
		t.Run(name, bubble.Run(func(t *testing.T) {
			p, events := seenPeer(t, true)
			s := p.session
			asked := s.AskSeen(t.Context())
			if !asked.Started() {
				t.Fatalf("the session asked nothing, for %q", asked.NotAsked)
			}
			answered := asked.Answered
			request, inner := p.next("the question", INFORMATIONAL, false)
			select {
			case <-answered:
				t.Fatal("the question's channel closed before its response")
			default:
			}
			if !notified(inner, N_SEEN_ADDRESS, nil) {
				t.Fatalf("the question carries payload types %v, want an empty SEEN_ADDRESS alone", payloadTypes(inner))
			}
			local := addrOf(p.addr)
			answer := test.seen(local)
			p.reply(INFORMATIONAL, request.MessageID, []RawPayload{seenNotify(encodeSeen(answer))})
			synctest.Wait()
			select {
			case <-answered:
			default:
				t.Fatal("the answer closed not the question's channel")
			}
			_, seen := s.SeenState()
			if seen.Address != answer || seen.Local != local || !seen.At.Equal(time.Now()) {
				t.Errorf("the session took %+v, want %s seen from %s now", seen, answer, local)
			}
			if got := s.NAT(); got != test.nat {
				t.Errorf("the session finds NAT %s, want %s", got, test.nat)
			}
			recorded := []map[string]string{{"address": answer.String(), "local": local.String(), "nat": test.nat.String()}}
			if got := events.events(); !slices.EqualFunc(got, recorded, maps.Equal) {
				t.Errorf("the session recorded %v, want %v", got, recorded)
			}
		}))
	}
}

func TestSeenAddressEntry(t *testing.T) {
	v4 := netip.MustParseAddrPort("192.0.2.1:4500")
	v6 := netip.MustParseAddrPort("[2001:db8::abcd:ef01]:4660")
	entry4 := []byte{3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 1, 0x11, 0x94}
	entry6 := []byte{4, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0xab, 0xcd, 0xef, 0x01, 0x12, 0x34}
	for _, tt := range []struct {
		input netip.AddrPort
		entry []byte
		want  netip.AddrPort
	}{
		{v4, entry4, v4},
		{netip.MustParseAddrPort("[::ffff:192.0.2.1]:4500"), entry4, v4},
		{v6, entry6, v6},
	} {
		if got := encodeSeen(tt.input); !bytes.Equal(got, tt.entry) {
			t.Errorf("%s encodes to %x, want %x", tt.input, got, tt.entry)
		}
		if got, err := decodeSeen(tt.entry); err != nil || got != tt.want {
			t.Errorf("%x decodes to %s, %v, want %s, nil", tt.entry, got, err, tt.want)
		}
	}
}

// Warnings for missing or unreadable observations must not produce an ike.seen event.
func TestUnreadableAnswerLeavesWhatWasKnown(t *testing.T) {
	entry := encodeSeen(netip.MustParseAddrPort("192.0.2.1:4500"))
	entry6 := encodeSeen(netip.MustParseAddrPort("[2001:db8::1]:4500"))
	for name, answer := range map[string][]RawPayload{
		"no notification":           nil,
		"entry an octet short":      {seenNotify(entry[:seenEntryLen-1])},
		"entry an octet long":       {seenNotify(append(slices.Clone(entry), 0))},
		"entry of kind 5":           {seenNotify(append([]byte{5}, entry[1:]...))},
		"IPv6 address under kind 3": {seenNotify(append([]byte{seenIPv4}, entry6[1:]...))},
		"IPv4 address under kind 4": {seenNotify(append([]byte{seenIPv6}, entry[1:]...))},
	} {
		t.Run(name, bubble.Run(func(t *testing.T) {
			p, events := seenPeer(t, true)
			s := p.session
			s.seenMu.Lock()
			s.nat = NATBehind
			s.seenMu.Unlock()
			ask(t, s)
			request, _ := p.next("the question", INFORMATIONAL, false)
			p.reply(INFORMATIONAL, request.MessageID, answer)
			synctest.Wait()
			if _, seen := s.SeenState(); seen != (SeenAddress{}) {
				t.Errorf("the session took %+v", seen)
			}
			if got := s.NAT(); got != NATBehind {
				t.Errorf("the session finds NAT %s, want behind as before", got)
			}
			if got := events.events(); len(got) != 0 {
				t.Errorf("the session recorded %v", got)
			}
		}))
	}
}

// after the host's network changes the session knows no NAT, and the answer to a question first sent before the change says nothing of the path now, so it is dropped
// that holds where the answer comes after a retransmission of the question that went after the change, since the count read before the question's first successful send decides
// the answer to a question whose count was read after the change is taken
func TestNetworkChangeDropsTheAnswerToAnEarlierQuestion(t *testing.T) {
	for _, resent := range []bool{false, true} {
		name := map[bool]string{false: "answered before a retransmission", true: "answered after a retransmission that went after the change"}[resent]
		t.Run(name, bubble.Run(func(t *testing.T) {
			p, events := seenPeerWithHub(t, true, &transport.Hub{})
			s := p.session
			s.seenMu.Lock()
			s.nat = NATNone
			s.seenMu.Unlock()
			ask(t, s)
			request, _ := p.next("the question", INFORMATIONAL, false)
			time.Sleep(seenPostSendChangeDelay)
			s.hub.NetworkChanged()
			if got := s.NAT(); got != NATUnknown {
				t.Errorf("the session finds NAT %s after the change, want unknown", got)
			}
			if resent {
				time.Sleep(requestTimeout)
				if again, _ := p.next("the question's retransmission", INFORMATIONAL, false); again.MessageID != request.MessageID {
					t.Fatalf("the session sent Message ID %d, want the question's %d again", again.MessageID, request.MessageID)
				}
			}
			local := addrOf(p.addr)
			p.reply(INFORMATIONAL, request.MessageID, []RawPayload{seenNotify(encodeSeen(local))})
			synctest.Wait()
			if nat, seen := s.SeenState(); nat != NATUnknown || seen != (SeenAddress{}) || len(events.events()) != 0 {
				t.Fatalf("the session finds NAT %s, took %+v and recorded %v after the answer to a question first sent before the change", nat, seen, events.events())
			}
			idleFor(seenAskInterval, s)
			if !ask(t, s) {
				t.Fatal("the session asked nothing a full interval after its last question")
			}
			request, _ = p.next("the question after the change", INFORMATIONAL, false)
			p.reply(INFORMATIONAL, request.MessageID, []RawPayload{seenNotify(encodeSeen(local))})
			synctest.Wait()
			if nat, seen := s.SeenState(); nat != NATNone || seen.Address != local || len(events.events()) != 1 {
				t.Errorf("the session finds NAT %s, took %+v and recorded %v after the answer to a question sent after the change, want none and %s once", nat, seen, events.events(), local)
			}
		}))
	}
}

// answeredQuestion has the session ask and p answer with address, and is when the question went out
func answeredQuestion(t *testing.T, p *collisionPeer, what string, address netip.AddrPort) time.Time {
	t.Helper()
	asked := p.session.AskSeen(t.Context())
	if !asked.Started() {
		t.Fatalf("%s did not start, for %q", what, asked.NotAsked)
	}
	at := time.Now()
	request, inner := p.next(what, INFORMATIONAL, false)
	if !notified(inner, N_SEEN_ADDRESS, nil) {
		t.Fatalf("the session sent %v, want %s", payloadTypes(inner), what)
	}
	p.reply(INFORMATIONAL, request.MessageID, []RawPayload{seenNotify(encodeSeen(address))})
	synctest.Wait()
	if _, seen := p.session.SeenState(); seen.Address != address {
		t.Fatalf("the session took %+v from the answer to %s, want %s", seen, what, address)
	}
	return at
}

// askAtOnce has callers ask s at the same time, each right after change where there is one, and is how many questions started
// each caller whose question does not start has to hear why
func askAtOnce(t *testing.T, s *Session, change func(), why SeenNotAsked) int64 {
	t.Helper()
	const callers = 8
	var started atomic.Int64
	var asking sync.WaitGroup
	for range callers {
		asking.Go(func() {
			if change != nil {
				change()
			}
			switch asked := s.AskSeen(t.Context()); {
			case asked.Started():
				started.Add(1)
			case asked.NotAsked != why:
				t.Errorf("a caller among several was told %q, want %q", asked.NotAsked, why)
			}
		})
	}
	asking.Wait()
	return started.Load()
}

// the interval holds a question back only while the hub's network count is the one read before the last question's first successful send
// after a change the next ask starts one at once, and the interval runs from that question
func TestQuestionAfterANetworkChange(t *testing.T) {
	const boundaryStep = time.Nanosecond
	first, second := netip.MustParseAddrPort("192.0.2.1:4500"), netip.MustParseAddrPort("192.0.2.2:4500")

	t.Run("last question answered before it", bubble.Run(func(t *testing.T) {
		p, _ := seenPeerWithHub(t, true, &transport.Hub{})
		s := p.session
		answeredQuestion(t, p, "the first question", first)
		time.Sleep(time.Second)
		notAsked(t, s, SeenInterval)
		s.hub.NetworkChanged()
		at := answeredQuestion(t, p, "the question after the change", second)
		notAsked(t, s, SeenInterval)
		idleFor(time.Until(at.Add(seenAskInterval))-boundaryStep, s)
		notAsked(t, s, SeenInterval)
		idleFor(boundaryStep, s)
		answeredQuestion(t, p, "the question an interval on", second)
	}))

	// the question sent before the change stays the session's one request until its answer, which is stale
	t.Run("last question outstanding", bubble.Run(func(t *testing.T) {
		p, _ := seenPeerWithHub(t, true, &transport.Hub{})
		s := p.session
		if !ask(t, s) {
			t.Fatal("the session asked nothing")
		}
		request, _ := p.next("the first question", INFORMATIONAL, false)
		time.Sleep(time.Second)
		s.hub.NetworkChanged()
		notAsked(t, s, SeenOutstanding)
		p.reply(INFORMATIONAL, request.MessageID, []RawPayload{seenNotify(encodeSeen(first))})
		synctest.Wait()
		if _, seen := s.SeenState(); seen != (SeenAddress{}) {
			t.Fatalf("the session took %+v from an answer to a question sent before the change", seen)
		}
		answeredQuestion(t, p, "the question after the change", second)
		notAsked(t, s, SeenInterval)
	}))

	// a change has each session check its peer, and that check is the session's one request until its answer
	t.Run("liveness check outstanding", bubble.Run(func(t *testing.T) {
		p, _ := seenPeerWithHub(t, true, &transport.Hub{})
		s := p.session
		answeredQuestion(t, p, "the first question", first)
		s.hub.NetworkChanged()
		s.Probe()
		check, _ := p.next("the liveness check", INFORMATIONAL, false)
		notAsked(t, s, SeenOutstanding)
		p.reply(INFORMATIONAL, check.MessageID, nil)
		synctest.Wait()
		answeredQuestion(t, p, "the question after the check", second)
		notAsked(t, s, SeenInterval)
	}))

	// a change ends the wait of the interval alone, so no question goes while liveness checks are held back
	t.Run("liveness checks held back", bubble.Run(func(t *testing.T) {
		p, _ := seenPeerWithHub(t, true, &transport.Hub{})
		s := p.session
		answeredQuestion(t, p, "the first question", first)
		s.quiet.Store(true)
		s.hub.NetworkChanged()
		notAsked(t, s, SeenHeld)
		s.quiet.Store(false)
		answeredQuestion(t, p, "the question once checks go again", second)
		notAsked(t, s, SeenInterval)
	}))

	answers := func(p *collisionPeer) {
		request, _ := p.next("a question of several callers", INFORMATIONAL, false)
		p.reply(INFORMATIONAL, request.MessageID, []RawPayload{seenNotify(encodeSeen(first))})
		synctest.Wait()
	}
	const repeats = 5

	// callers that ask at the same time share the one question that all changes before it allow
	t.Run("several changes ahead of several callers", bubble.Run(func(t *testing.T) {
		p, _ := seenPeerWithHub(t, true, &transport.Hub{})
		s := p.session
		for range repeats {
			for range 3 {
				s.hub.NetworkChanged()
			}
			if started := askAtOnce(t, s, nil, SeenOutstanding); started != 1 {
				t.Fatalf("%d questions started after several changes, want 1", started)
			}
			answers(p)
			if started := askAtOnce(t, s, nil, SeenInterval); started != 0 {
				t.Fatalf("%d more questions started without another change, want none", started)
			}
		}
	}))

	// changes while a question is outstanding allow one more in all, once it is answered
	t.Run("changes among several callers", bubble.Run(func(t *testing.T) {
		p, _ := seenPeerWithHub(t, true, &transport.Hub{})
		s := p.session
		for range repeats {
			if started := askAtOnce(t, s, s.hub.NetworkChanged, SeenOutstanding); started != 1 {
				t.Fatalf("%d questions started at once, want 1", started)
			}
			s.hub.NetworkChanged()
			answers(p)
			if started := askAtOnce(t, s, nil, SeenOutstanding); started != 1 {
				t.Fatalf("%d questions started after the changes, want 1", started)
			}
			answers(p)
			if started := askAtOnce(t, s, nil, SeenInterval); started != 0 {
				t.Fatalf("%d more questions started without another change, want none", started)
			}
		}
	}))

	// a question the host refused went out on no network, so its retry after the change is the one question of the new network
	t.Run("last question first sent after it", bubble.Run(func(t *testing.T) {
		p, _ := seenPeerWithHub(t, true, &transport.Hub{})
		s := p.session
		good, bad := s.mux.Endpoint(), unsendableMux(t).Endpoint()
		s.mux.AdoptEndpoint(bad)
		if !ask(t, s) {
			t.Fatal("the session asked nothing")
		}
		synctest.Wait()
		if s.sendFailures == 0 {
			t.Fatal("the question's first attempt went out")
		}
		s.hub.NetworkChanged()
		s.mux.AdoptEndpoint(good)
		time.Sleep(requestTimeout)
		request, _ := p.next("the question's retry", INFORMATIONAL, false)
		p.reply(INFORMATIONAL, request.MessageID, []RawPayload{seenNotify(encodeSeen(first))})
		synctest.Wait()
		if _, seen := s.SeenState(); seen.Address != first {
			t.Fatalf("the session took %+v from the answer to the retry, want %s", seen, first)
		}
		notAsked(t, s, SeenInterval)
		s.hub.NetworkChanged()
		answeredQuestion(t, p, "the question after the next change", second)
	}))

	// the interval and the count are the session's and not the IKE SA's, so a rekey neither ends the wait nor keeps it past a change
	t.Run("IKE SA rekeyed between two questions", bubble.Run(func(t *testing.T) {
		pair := dialSeenPair(t, false)
		s := pair.initiator
		askedSeen(t, s)
		synctest.Wait()
		if err := s.RekeyIKE(); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		notAsked(t, s, SeenInterval)
		s.hub.NetworkChanged()
		askedSeen(t, s)
		notAsked(t, s, SeenInterval)
	}))
}

// no question waits behind another request: Run starts none while a request is outstanding and AskSeen reports it not asked, nothing goes once that request is answered, and the next ask goes at once
func TestQuestionAskedWhileARequestIsOutstandingIsDropped(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		p, _ := seenPeer(t, true)
		s := p.session
		s.Probe()
		check, _ := p.next("the liveness check", INFORMATIONAL, false)
		notAsked(t, s, SeenOutstanding)
		synctest.Wait()
		p.reply(INFORMATIONAL, check.MessageID, nil)
		synctest.Wait()
		if !p.silent(seenSilenceWindow) {
			t.Error("a question asked while a request was outstanding went once it was answered")
		}
		if !ask(t, s) {
			t.Fatal("AskSeen started nothing after a question that never went")
		}
		request, inner := p.next("the question", INFORMATIONAL, false)
		if !notified(inner, N_SEEN_ADDRESS, nil) || request.MessageID != check.MessageID+1 {
			t.Errorf("the session sent %v at Message ID %d, want the question at %d", payloadTypes(inner), request.MessageID, check.MessageID+1)
		}
	})(t)
}

// a question asked while liveness checks are held back, as while this end's rekey may run an additional key exchange, is not started and AskSeen reports it not asked, and the next ask once they are not goes at once
func TestQuestionAskedWhileLivenessChecksAreHeldIsDropped(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		p, _ := seenPeer(t, true)
		s := p.session
		s.quiet.Store(true)
		notAsked(t, s, SeenHeld)
		synctest.Wait()
		if !p.silent(seenSilenceWindow) {
			t.Error("a question asked while liveness checks were held went")
		}
		s.quiet.Store(false)
		if !ask(t, s) {
			t.Fatal("AskSeen started nothing after a question that never went")
		}
		if _, inner := p.next("the question", INFORMATIONAL, false); !notified(inner, N_SEEN_ADDRESS, nil) {
			t.Errorf("the session sent %v, want the question", payloadTypes(inner))
		}
	})(t)
}

// the question goes as a liveness check, so a peer that refuses it is told as one that refused a liveness check
// RFC 7296 section 3.10.1: "An implementation receiving a Notify payload with one of these types that it does not recognize in a response MUST assume that the corresponding request has failed entirely."
// so the session takes no answer from a refusal, a readable SEEN_ADDRESS beside the error included, and the question's channel closes all the same
func TestRefusedQuestionIsToldAsARefusedLivenessCheck(t *testing.T) {
	for _, beside := range []bool{false, true} {
		name := map[bool]string{false: "error alone", true: "error beside a readable answer"}[beside]
		t.Run(name, bubble.Run(func(t *testing.T) {
			lines := recordLines(t)
			p, events := seenPeer(t, true)
			s := p.session
			answer := slices.Clone(refusingAnswer.inner)
			if beside {
				answer = append(answer, seenNotify(encodeSeen(addrOf(p.addr))))
			}
			answered := s.AskSeen(t.Context()).Answered
			request, _ := p.next("the question", INFORMATIONAL, false)
			p.reply(INFORMATIONAL, request.MessageID, answer)
			synctest.Wait()
			if !toldRefusal(lines, slog.LevelWarn, "ike the peer refused a liveness check") {
				t.Errorf("the refusal was told %v, want it once as a refused liveness check", lines.said(slog.LevelWarn, "ike the peer refused a liveness check", "err"))
			}
			if nat, seen := s.SeenState(); seen.Address.IsValid() || nat != NATUnknown || len(events.events()) != 0 {
				t.Errorf("the session took %+v and NAT %s from a refusal and recorded %v", seen, nat, events.events())
			}
			select {
			case <-answered:
			default:
				t.Error("the refusal closed not the question's channel")
			}
		}))
	}
}

// A matching authenticated response must close Answered even if the session then ends.
func TestEveryResponseThatEndsAQuestionClosesItsChannel(t *testing.T) {
	for _, test := range []struct {
		name  string
		inner []RawPayload
	}{
		{"INVALID_SYNTAX", []RawPayload{{Type: PayloadN, Body: EncodeNotify(Notify{Type: N_INVALID_SYNTAX})}}},
		{"critical payload of a type nothing assigns", []RawPayload{{Type: PayloadType(250), Critical: true, Body: []byte{1}}}},
		{"SK payload inside SK", []RawPayload{{Type: PayloadSK, Body: []byte{0}}}},
	} {
		t.Run(test.name, bubble.Run(func(t *testing.T) {
			p, _ := seenPeer(t, true)
			asked := p.session.AskSeen(t.Context())
			if !asked.Started() {
				t.Fatalf("the session asked nothing, for %q", asked.NotAsked)
			}
			request, _ := p.next("the question", INFORMATIONAL, false)
			p.reply(INFORMATIONAL, request.MessageID, test.inner)
			synctest.Wait()
			select {
			case <-asked.Answered:
			default:
				t.Errorf("a response of %s left the question's channel open", test.name)
			}
		}))
	}
}

// Run must report the start before a blocked send can consume the caller's deadline
func TestQuestionIsToldStartedBeforeItsFirstSend(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		p, _ := chainPeer(t, time.Now())
		s := newSession(p.session.mux, nil, p.old, RekeyTiming{}, p.session.suites, true, nil)
		s.announced = true
		var failed atomic.Bool
		s.events = func(_, _ identity.Identity, kind string, _ ...slog.Attr) {
			if kind == "ike.send.failed" {
				failed.Store(true)
				time.Sleep(seenRecorderHold)
			}
		}
		p.session = s
		runSession(t, s)
		synctest.Wait()
		s.mux.AdoptEndpoint(unsendableMux(t).Endpoint())
		ctx, cancel := context.WithTimeout(t.Context(), seenStartTimeout)
		defer cancel()
		start := time.Now()
		asked := s.AskSeen(ctx)
		if took := time.Since(start); took != 0 {
			t.Errorf("AskSeen took %s, want Run's word before the question's first send", took)
		}
		if !asked.Started() {
			t.Fatalf("AskSeen read a question whose first send failed here as not asked, for %q", asked.NotAsked)
		}
		select {
		case <-asked.Answered:
			t.Error("the question's channel closed with no response")
		case <-ctx.Done():
		}
		if took := time.Since(start); took != seenStartTimeout {
			t.Errorf("the caller returned after %s, want %s", took, seenStartTimeout)
		}
		synctest.Wait()
		if !failed.Load() {
			t.Error("the question's first send went out, so nothing held Run")
		}
	})(t)
}

// s's Run must be waiting for work, so the next ask it takes orders the hook before every lookup
func stallFirstLookup(s *Session) *atomic.Int32 {
	lookups := &atomic.Int32{}
	s.pathMTU = func() (int, error) {
		if lookups.Add(1) == 1 {
			time.Sleep(seenLookupDelay)
		}
		return 0, errors.New("no path MTU")
	}
	return lookups
}

// Run tells a question it started before it asks the path's MTU, a lookup that may block, since the question fits its family's floor whole and is readied without asking the path
func TestQuestionIsToldStartedBeforeItsPathIsAsked(t *testing.T) {
	const boundaryStep = time.Nanosecond
	bubble.Run(func(t *testing.T) {
		p, _ := seenPeer(t, true)
		s := p.session
		lookups := stallFirstLookup(s)
		ctx, cancel := context.WithTimeout(t.Context(), seenStartTimeout)
		defer cancel()
		start := time.Now()
		asked := s.AskSeen(ctx)
		if took := time.Since(start); took != 0 {
			t.Errorf("AskSeen took %s, want Run's word before the path is asked", took)
		}
		if !asked.Started() {
			t.Fatalf("AskSeen read the question as not asked, for %q", asked.NotAsked)
		}
		select {
		case <-asked.Answered:
			t.Error("the question's channel closed with no response")
		case <-ctx.Done():
		}
		if took := time.Since(start); took != seenStartTimeout {
			t.Errorf("the caller returned after %s, want %s", took, seenStartTimeout)
		}
		request, inner := p.next("the question", INFORMATIONAL, false)
		if !notified(inner, N_SEEN_ADDRESS, nil) {
			t.Errorf("the session sent %v, want the question", payloadTypes(inner))
		}
		sent := time.Now()
		if took := sent.Sub(start); took != seenLookupDelay || lookups.Load() == 0 {
			t.Errorf("the question went out after %s and %d path lookups, want it after %s", took, lookups.Load(), seenLookupDelay)
		}
		p.reply(INFORMATIONAL, request.MessageID, []RawPayload{seenNotify(encodeSeen(addrOf(p.addr)))})
		synctest.Wait()
		select {
		case <-asked.Answered:
		default:
			t.Fatal("the answer closed not the question's channel")
		}
		idleFor(time.Until(sent.Add(seenAskInterval))-boundaryStep, s)
		if again := s.AskSeen(t.Context()); again.Started() || again.NotAsked != SeenInterval {
			t.Fatalf("an ask %s after the question went out started a question %v, not asked %q, want not asked %q", time.Since(sent), again.Started(), again.NotAsked, SeenInterval)
		}
		idleFor(boundaryStep, s)
		if again := s.AskSeen(t.Context()); !again.Started() {
			t.Fatalf("an ask %s after the question went out started nothing, for %q", time.Since(sent), again.NotAsked)
		}
		if _, inner := p.next("the next question", INFORMATIONAL, false); !notified(inner, N_SEEN_ADDRESS, nil) || time.Since(sent) != seenAskInterval {
			t.Errorf("the session sent %v %s after the question went out, want the next question %s after", payloadTypes(inner), time.Since(sent), seenAskInterval)
		}
	})(t)
}

// a network change while the question's first send waits on the path leaves the question's answer standing, since the count is read after that wait
func TestNetworkChangeWhileTheQuestionWaitsOnThePathKeepsItsAnswer(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		p, events := seenPeerWithHub(t, true, &transport.Hub{})
		s := p.session
		stallFirstLookup(s)
		if asked := s.AskSeen(t.Context()); !asked.Started() {
			t.Fatalf("AskSeen read the question as not asked, for %q", asked.NotAsked)
		}
		time.Sleep(seenMidLookupChangeDelay)
		s.hub.NetworkChanged()
		request, _ := p.next("the question", INFORMATIONAL, false)
		p.reply(INFORMATIONAL, request.MessageID, []RawPayload{seenNotify(encodeSeen(addrOf(p.addr)))})
		synctest.Wait()
		if got := s.NAT(); got != NATNone || len(events.events()) != 1 {
			t.Errorf("the session finds NAT %s and recorded %v after the answer, want none and the answer recorded once", got, events.events())
		}
	})(t)
}

// Handoff and cancellation can both be ready. Run must reject an already canceled ask as SeenLate.
func TestAskPastItsDeadlineStartsNothing(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		p, _ := seenPeer(t, true)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		for i := range 64 {
			if asked := p.session.AskSeen(ctx); asked.Started() || asked.NotAsked != SeenLate {
				t.Fatalf("ask %d past its deadline started a question %v, not asked %q, want not asked %q", i+1, asked.Started(), asked.NotAsked, SeenLate)
			}
		}
		synctest.Wait()
		if !p.silent(seenSilenceWindow) {
			t.Error("an ask past its deadline sent a question")
		}
	})(t)
}

// After handoff, AskSeen must wait for Run's reply even if the caller cancels.
func TestAskWaitsForTheWordOfTheRunThatTookIt(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		p, _ := chainPeer(t, time.Now())
		s := newSession(p.session.mux, nil, p.old, RekeyTiming{}, p.session.suites, true, nil)
		s.announced = true
		ctx, cancel := context.WithTimeout(t.Context(), seenAskTimeout)
		defer cancel()
		words := make(chan SeenAsk, 1)
		go func() { words <- s.AskSeen(ctx) }()
		ask := <-s.seenAsks
		deadline, _ := ctx.Deadline()
		if ask.done != ctx.Done() || !ask.deadline.Equal(deadline) {
			t.Errorf("the ask carries Done %v and deadline %s, want its caller's %v and %s", ask.done, ask.deadline, ctx.Done(), deadline)
		}
		if ask.late() {
			t.Error("an ask within its caller's deadline reads as late")
		}
		cancel()
		if !ask.late() {
			t.Error("an ask whose caller's context ended reads as not late")
		}
		synctest.Wait()
		select {
		case word := <-words:
			t.Fatalf("AskSeen returned %+v once its context ended, before the word of the Run that took the ask", word)
		default:
		}
		answered := make(chan struct{})
		ask.reply <- SeenAsk{Answered: answered}
		if word := <-words; word.Answered != answered || word.NotAsked != "" {
			t.Errorf("AskSeen returned the channel %v, not asked %q, want the question Run started with its channel %v", word.Answered, word.NotAsked, (<-chan struct{})(answered))
		}
		closed := make(chan struct{})
		close(closed)
		for _, test := range []struct {
			name string
			ask  seenAsk
			late bool
		}{
			{"no deadline and an open Done", seenAsk{done: make(chan struct{})}, false},
			{"no deadline and no Done", seenAsk{}, false},
			{"a deadline ahead", seenAsk{deadline: time.Now().Add(seenDeadlineOffset)}, false},
			{"a deadline reached", seenAsk{deadline: time.Now()}, true},
			{"a deadline ahead and a closed Done", seenAsk{deadline: time.Now().Add(seenDeadlineOffset), done: closed}, true},
		} {
			if late := test.ask.late(); late != test.late {
				t.Errorf("an ask with %s reads as late %v, want %v", test.name, late, test.late)
			}
		}
	})(t)
}

// unnoticed lets a deadline pass without closing Done.
type unnoticed struct {
	context.Context
	deadline time.Time
}

func (c unnoticed) Deadline() (time.Time, bool) { return c.deadline, true }

// With Done nil and the mux open, Run must detect expiry from the deadline alone.
func TestAskHandedOverPastItsDeadlineStartsNothing(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		p, _ := seenPeer(t, true)
		ctx := unnoticed{Context: context.Background(), deadline: time.Now()}
		time.Sleep(seenDeadlineOffset)
		if asked := p.session.AskSeen(ctx); asked.Started() || asked.NotAsked != SeenLate {
			t.Fatalf("an ask past its deadline started a question %v, not asked %q, want not asked %q", asked.Started(), asked.NotAsked, SeenLate)
		}
		synctest.Wait()
		if !p.silent(seenSilenceWindow) {
			t.Error("an ask past its deadline sent a question")
		}
		if asked := p.session.AskSeen(unnoticed{Context: context.Background(), deadline: time.Now().Add(seenDeadlineOffset)}); !asked.Started() {
			t.Errorf("an ask within its deadline started nothing, for %q", asked.NotAsked)
		}
	})(t)
}

// Run that takes an ask and cannot start the question, here for want of a Message ID, tells the ask the session ended and ends, so the caller never waits on a Run that is gone
func TestAskWhoseQuestionCannotStartReadsEnded(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		p, _ := chainPeer(t, time.Now())
		s := newSession(p.session.mux, nil, p.old, RekeyTiming{}, p.session.suites, true, nil)
		s.announced = true
		s.current.nextLocalMID = maxMessageID
		ran := runSession(t, s)
		synctest.Wait()
		asks := make(chan SeenAsk, 1)
		go func() { asks <- s.AskSeen(t.Context()) }()
		select {
		case asked := <-asks:
			if asked.Started() || asked.NotAsked != SeenEnded {
				t.Errorf("AskSeen started a question %v, not asked %q, want not asked %q", asked.Started(), asked.NotAsked, SeenEnded)
			}
		case <-time.After(seenShutdownTimeout):
			t.Fatal("AskSeen still waits on a Run that could not start the question")
		}
		// Run ends as it fails, not at its next liveness check, which would find the Message IDs spent too
		synctest.Wait()
		select {
		case err := <-ran:
			if !errors.Is(err, errMessageIDExhausted) {
				t.Errorf("Run returned %v, want %v", err, errMessageIDExhausted)
			}
		default:
			t.Fatal("Run went on after it could not start the question")
		}
		select {
		case <-s.mux.Done():
		default:
			t.Error("the session's mux is open after Run ended")
		}
	})(t)
}

// Run that cannot start a question for want of a Message ID closes the mux before it unwinds, so a teardown that finds the session no longer served sends nothing on the spent Message ID space
// Run is held here as it unwinds, once it marked the session no longer served and before its deferred close, by an answer to NextScheduledSend that no one takes yet
func TestTeardownAfterAQuestionCouldNotStartSendsNothing(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		p, _ := chainPeer(t, time.Now())
		s := newSession(p.session.mux, nil, p.old, RekeyTiming{}, p.session.suites, true, nil)
		s.announced = true
		s.current.nextLocalMID = maxMessageID
		ran := runSession(t, s)
		synctest.Wait()
		held := make(chan nextSend)
		s.nextSendMu.Lock()
		s.nextSendAsks = append(s.nextSendAsks, held)
		s.nextSendMu.Unlock()
		if asked := s.AskSeen(t.Context()); asked.Started() || asked.NotAsked != SeenEnded {
			t.Errorf("AskSeen started a question %v, not asked %q, want not asked %q", asked.Started(), asked.NotAsked, SeenEnded)
		}
		synctest.Wait()
		if s.serving.Load() {
			t.Error("the session is still served once Run could not start the question")
		}
		if err := s.DeleteIKE(); err == nil {
			t.Error("the teardown's Delete went out on a spent Message ID space")
		}
		if !p.silent(seenSilenceWindow) {
			t.Error("the teardown sent on a spent Message ID space while Run unwound")
		}
		select {
		case <-held:
		case <-time.After(seenShutdownTimeout):
			t.Fatal("Run did not unwind through its answers to NextScheduledSend")
		}
		select {
		case err := <-ran:
			if !errors.Is(err, errMessageIDExhausted) {
				t.Errorf("Run returned %v, want %v", err, errMessageIDExhausted)
			}
		case <-time.After(seenShutdownTimeout):
			t.Fatal("Run did not end")
		}
	})(t)
}

// With both announcements and a live caller, only the closed mux is ready after Run exits.
func TestAskOfAnEndedSessionReadsEnded(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		p, _ := seenPeer(t, true)
		p.session.mux.Close()
		synctest.Wait()
		ctx, cancel := context.WithTimeout(t.Context(), seenAskTimeout)
		defer cancel()
		if asked := p.session.AskSeen(ctx); asked.Started() || asked.NotAsked != SeenEnded {
			t.Errorf("AskSeen of an ended session started a question %v, not asked %q, want not asked %q", asked.Started(), asked.NotAsked, SeenEnded)
		}
	})(t)
}

// Answered belongs to one question, and closes at a refusal of that question as well
func TestQuestionsChannelIsItsOwn(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		p, events := seenPeer(t, true)
		s := p.session
		first := s.AskSeen(t.Context())
		request, _ := p.next("the first question", INFORMATIONAL, false)
		if overlapping := s.AskSeen(t.Context()); overlapping.Started() || overlapping.NotAsked != SeenOutstanding {
			t.Fatalf("an ask while the first question was out started a question %v, not asked %q, want not asked %q", overlapping.Started(), overlapping.NotAsked, SeenOutstanding)
		}
		p.reply(INFORMATIONAL, request.MessageID, []RawPayload{seenNotify(encodeSeen(addrOf(p.addr)))})
		synctest.Wait()
		select {
		case <-first.Answered:
		default:
			t.Fatal("the first answer closed not the first question's channel")
		}
		idleFor(seenAskInterval, s)
		second := s.AskSeen(t.Context())
		if !second.Started() {
			t.Fatalf("the session asked nothing an interval on, for %q", second.NotAsked)
		}
		select {
		case <-second.Answered:
			t.Fatal("the second question's channel is closed before its response")
		default:
		}
		request, _ = p.next("the second question", INFORMATIONAL, false)
		p.reply(INFORMATIONAL, request.MessageID, slices.Clone(refusingAnswer.inner))
		synctest.Wait()
		select {
		case <-second.Answered:
		default:
			t.Error("the refusal left the second question's channel open")
		}
		if got := events.events(); len(got) != 1 {
			t.Errorf("the session recorded %v, want the first answer alone", got)
		}
	})(t)
}

func TestHandshakeNATBeforeAndAfterNetworkChange(t *testing.T) {
	for _, changed := range []bool{false, true} {
		name := map[bool]string{false: "no change after the handshake", true: "change after the handshake"}[changed]
		t.Run(name, bubble.Run(func(t *testing.T) {
			h := newResponderHarness(t, nil)
			networkChanged := func() {
				h.initiator.NetworkChanged()
				h.responder.cfg.Hub.NetworkChanged()
			}
			networkChanged()
			ctx, cancel := context.WithTimeout(context.Background(), answerBudget)
			defer cancel()
			initiator, err := InitiateContext(ctx, h.peerConfig())
			if err != nil {
				t.Fatalf("the dial ended with %v", err)
			}
			t.Cleanup(func() { initiator.Mux().Close() })
			var responder *Session
			select {
			case responder = <-h.sessions:
				<-h.identities
			case <-time.After(answerBudget):
				t.Fatal("the responder handed over no session")
			}
			t.Cleanup(func() { responder.Mux().Close() })
			if changed {
				networkChanged()
			}
			want := map[bool]NAT{false: NATNone, true: NATUnknown}[changed]
			for name, s := range map[string]*Session{"the end that dialed": initiator, "the end that answered": responder} {
				if got := s.NAT(); got != want {
					t.Errorf("%s reports NAT %v, want %v", name, got, want)
				}
			}
		}))
	}
}

// the responder reads Suites after each end has recorded its network count and before it answers IKE_SA_INIT
func TestNetworkChangeWhileIKESAINITIsOutLeavesNoNATKnown(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		var armed atomic.Bool
		var h *responderHarness
		h = newConfiguredResponderHarness(t, map[identity.Identity]Family{identity.MustParse("testorg/server:1"): IPv4}, nil, func(cfg *ResponderConfig) {
			suites := cfg.Suites
			cfg.Suites = func() Suites {
				if armed.CompareAndSwap(true, false) {
					h.initiator.NetworkChanged()
					h.responder.cfg.Hub.NetworkChanged()
				}
				return suites()
			}
		})
		armed.Store(true)
		ctx, cancel := context.WithTimeout(context.Background(), answerBudget)
		defer cancel()
		initiator, err := InitiateContext(ctx, h.peerConfig())
		if err != nil {
			t.Fatalf("the dial ended with %v", err)
		}
		t.Cleanup(func() { initiator.Mux().Close() })
		var responder *Session
		select {
		case responder = <-h.sessions:
			<-h.identities
		case <-time.After(answerBudget):
			t.Fatal("the responder handed over no session")
		}
		t.Cleanup(func() { responder.Mux().Close() })
		if armed.Load() {
			t.Fatal("the responder read no Suites during the dial, so no change came while IKE_SA_INIT was out")
		}
		for name, s := range map[string]*Session{"the end that dialed": initiator, "the end that answered": responder} {
			if got := s.NAT(); got != NATUnknown {
				t.Errorf("%s reports NAT %v, want unknown", name, got)
			}
		}
	})(t)
}

func TestRunAsksAtMostOnceAnInterval(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		p, _ := seenPeer(t, true)
		s := p.session
		ask(t, s)
		request, _ := p.next("the first question", INFORMATIONAL, false)
		p.reply(INFORMATIONAL, request.MessageID, []RawPayload{seenNotify(encodeSeen(addrOf(p.addr)))})
		synctest.Wait()
		notAsked(t, s, SeenInterval)
		synctest.Wait()
		if !p.silent(seenSilenceWindow) {
			t.Error("Run asked again within the interval")
		}
		idleFor(seenAskInterval, s)
		if !ask(t, s) {
			t.Fatal("the session asked nothing an interval on")
		}
		if _, inner := p.next("the question an interval on", INFORMATIONAL, false); !notified(inner, N_SEEN_ADDRESS, nil) {
			t.Errorf("Run sent %v an interval on, want the question", payloadTypes(inner))
		}
	})(t)
}

// The first successful retry starts the interval. Later retransmissions must not restart it.
func TestQuestionIntervalRunsFromTheFirstSendThatWentOut(t *testing.T) {
	const (
		wantInterval = 30 * time.Second
		boundaryStep = time.Nanosecond
	)
	bubble.Run(func(t *testing.T) {
		p, _ := seenPeer(t, true)
		s := p.session
		good, bad := s.mux.Endpoint(), unsendableMux(t).Endpoint()
		s.mux.AdoptEndpoint(bad)
		if !ask(t, s) {
			t.Fatal("the session asked nothing")
		}
		synctest.Wait()
		if s.sendFailures == 0 {
			t.Fatal("the question's first attempt went out")
		}
		s.mux.AdoptEndpoint(good)
		time.Sleep(requestTimeout)
		request, _ := p.next("the question's retry", INFORMATIONAL, false)
		retried := time.Now()
		if resend, _ := p.next("the question sent again", INFORMATIONAL, false); resend.MessageID != request.MessageID {
			t.Fatalf("the session sent Message ID %d after the retry, want the question's %d again", resend.MessageID, request.MessageID)
		}
		p.reply(INFORMATIONAL, request.MessageID, []RawPayload{seenNotify(encodeSeen(addrOf(p.addr)))})
		synctest.Wait()
		idleFor(wantInterval-time.Since(retried)-boundaryStep, s)
		notAsked(t, s, SeenInterval)
		idleFor(boundaryStep, s)
		if !ask(t, s) {
			t.Fatal("the session asked nothing 30 seconds from the question's retry")
		}
		if _, inner := p.next("the next question", INFORMATIONAL, false); !notified(inner, N_SEEN_ADDRESS, nil) {
			t.Errorf("the session sent %v, want the question", payloadTypes(inner))
		}
	})(t)
}

// RFC 7296 section 2.11: "MUST respond to the address and port from which the request was received."
// An observation names the question's source address and port even if they differ from the session's.
func TestQuestionIsAnsweredWithWhereItCameFrom(t *testing.T) {
	for _, test := range []struct {
		name      string
		announced bool
		question  Notify
		elsewhere bool
		answers   bool
	}{
		{"question", true, Notify{Type: N_SEEN_ADDRESS}, false, true},
		{"question from another address", true, Notify{Type: N_SEEN_ADDRESS}, true, true},
		{"question to a session whose peer did not announce", false, Notify{Type: N_SEEN_ADDRESS}, false, false},
		{"SEEN_ADDRESS that holds data", true, Notify{Type: N_SEEN_ADDRESS, Data: encodeSeen(netip.MustParseAddrPort("192.0.2.1:4500"))}, false, false},
		{"SEEN_ADDRESS that holds an SPI", true, Notify{Type: N_SEEN_ADDRESS, Protocol: ProtoIKE, SPI: []byte{1, 2, 3, 4, 5, 6, 7, 8}}, false, false},
	} {
		t.Run(test.name, bubble.Run(func(t *testing.T) {
			p, _ := seenPeer(t, test.announced)
			if test.elsewhere {
				p.conn = listenPeer(t)
			}
			p.request(INFORMATIONAL, 0, []RawPayload{{Type: PayloadN, Body: EncodeNotify(test.question)}})
			_, inner := p.next("the answer", INFORMATIONAL, true)
			var want []RawPayload
			if test.answers {
				want = []RawPayload{seenNotify(encodeSeen(addrOf(p.conn.LocalAddr().(*net.UDPAddr))))}
			}
			if !samePayloads(inner, want) {
				t.Errorf("the session answered %v, want %v", inner, want)
			}
		}))
	}
}

func TestSeenAnswerRequiresEmptySPI(t *testing.T) {
	t.Run("valid notification follows one with an SPI", bubble.Run(func(t *testing.T) {
		p, _ := chainPeer(t, time.Now())
		s := newSession(p.session.mux, nil, p.old, RekeyTiming{}, p.session.suites, true, nil)
		p.session = s
		s.announced = true
		seen := kindRecorder{kind: "ike.seen"}
		answers := kindRecorder{kind: "ike.answer"}
		s.events = func(local, remote identity.Identity, kind string, attrs ...slog.Attr) {
			seen.record(local, remote, kind, attrs...)
			answers.record(local, remote, kind, attrs...)
		}
		runSession(t, s)
		synctest.Wait()

		reply := func(inner ...RawPayload) {
			t.Helper()
			asked := s.AskSeen(t.Context())
			if !asked.Started() {
				t.Fatalf("the session asked nothing, for %q", asked.NotAsked)
			}
			request, _ := p.next("the question", INFORMATIONAL, false)
			select {
			case <-asked.Answered:
				t.Fatal("Answered was ready before the reply")
			default:
			}
			n := len(answers.events())
			p.reply(INFORMATIONAL, request.MessageID, inner)
			synctest.Wait()
			select {
			case _, ok := <-asked.Answered:
				if ok {
					t.Fatal("Answered received a value instead of closing")
				}
			default:
				t.Fatal("Answered stayed open after the reply")
			}
			id := strconv.FormatUint(uint64(request.MessageID), 10)
			if got := answers.events(); len(got) != n+1 || got[n]["message_id"] != id {
				t.Fatalf("got ike.answer events %v, want one new event for message %s", got, id)
			}
		}

		prior := netip.MustParseAddrPort("192.0.2.1:4500")
		reply(seenNotify(encodeSeen(prior)))
		nat, saved := s.SeenState()
		if saved.Address != prior || nat != NATBehind {
			t.Fatalf("got %+v and NAT %v, want %v behind a NAT", saved, nat, prior)
		}
		if got := seen.events(); len(got) != 1 {
			t.Fatalf("got %d ike.seen events after the first reply, want 1", len(got))
		}

		idleFor(seenAskInterval, s)
		data := encodeSeen(saved.Local)
		withSPI := Notify{Type: N_SEEN_ADDRESS, SPI: []byte{1}, Data: data}
		reply(RawPayload{Type: PayloadN, Body: EncodeNotify(withSPI)}, seenNotify(data))

		if gotNAT, got := s.SeenState(); gotNAT != nat || got != saved {
			t.Errorf("SeenState() = %v, %+v, want %v, %+v", gotNAT, got, nat, saved)
		}
		if got := seen.events(); len(got) != 1 {
			t.Errorf("got %d ike.seen events after the second reply, want 1", len(got))
		}
	}))
}

func TestSeenAnswerAcrossNetworkChange(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		p, events := seenPeerWithHub(t, true, &transport.Hub{})
		s := p.session

		answer := func(what string, address netip.AddrPort, change func()) {
			t.Helper()
			start := time.Now()
			asked := s.AskSeen(t.Context())
			if !asked.Started() {
				t.Fatalf("%s did not start, reason %q", what, asked.NotAsked)
			}
			request, _ := p.next(what, INFORMATIONAL, false)
			synctest.Wait()
			if !time.Now().Equal(start) {
				t.Fatalf("the clock advanced while sending %s", what)
			}
			if change != nil {
				change()
			}
			select {
			case <-asked.Answered:
				t.Fatalf("%s completed before its reply", what)
			default:
			}
			p.reply(INFORMATIONAL, request.MessageID, []RawPayload{seenNotify(encodeSeen(address))})
			synctest.Wait()
			select {
			case <-asked.Answered:
			default:
				t.Fatalf("%s did not complete", what)
			}
		}

		checkUnknown := func(want SeenAddress, wantEvents int) {
			t.Helper()
			if nat, seen := s.SeenState(); nat != NATUnknown || seen != want || s.NAT() != NATUnknown {
				t.Errorf("SeenState() = %v, %+v and NAT() = %v, want unknown and %+v", nat, seen, s.NAT(), want)
			}
			if n := len(events.events()); n != wantEvents {
				t.Errorf("got %d ike.seen events, want %d", n, wantEvents)
			}
		}

		local := addrOf(p.addr)
		reported := netip.MustParseAddrPort("192.0.2.2:4567")
		answer("initial question", reported, nil)
		_, before := s.SeenState()
		if n := len(events.events()); before.Address != reported || before.Local != local || s.NAT() != NATBehind || n != 1 {
			t.Fatalf("initial answer %+v, NAT %v, %d ike.seen events", before, s.NAT(), n)
		}

		idleFor(seenAskInterval, s)
		answer("question before the change", local, s.hub.NetworkChanged)
		checkUnknown(before, 1)

		// no interval passes between the two, since the change ended the one of the stale question
		answer("question after the change", local, nil)
		notAsked(t, s, SeenInterval)
		_, got := s.SeenState()
		if n := len(events.events()); got.Address != local || got.Local != local || s.NAT() != NATNone || n != 2 {
			t.Errorf("after the fresh reply got %+v, NAT %v, %d ike.seen events, want %v, none, 2", got, s.NAT(), n, local)
		}
		s.hub.NetworkChanged()
		checkUnknown(got, 2)
	})(t)
}
