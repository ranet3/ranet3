// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package ike

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"hegel.dev/go/hegel"

	"ranet3.com/pkgs/ranet3/internal/bubble"
	"ranet3.com/pkgs/ranet3/internal/pbt"
	"ranet3.com/pkgs/ranet3/transport"
)

// endpointSteps are the events the endpoint property draws from, each outright
var endpointSteps = []string{
	"a fresh request", "a replayed request", "an answer", "an answer after its request cleared",
	"an answer at another Message ID", "a datagram failing its ICV", "a fragment short of its message",
	"the check of the waiting address", "another send", "a network change", "an observation of no NAT",
}

// doubtSteps take a dialing end from an open doubt to a move by a check, which drawn steps alone do in hardly a case
// both requests come from elsewhere, and the answer from the place checked with the check's COOKIE2
var doubtSteps = []string{
	"a fresh request", "an observation of no NAT", "a fresh request", "the check of the waiting address", "an answer",
}

// doubtCases is the share of cases that begin with some or all of doubtSteps
const doubtCases = 1.0 / 4

const (
	checkedCookie = "its COOKIE2"
	noCookie      = "no COOKIE2"
	otherCookie   = "another COOKIE2"
	failedCheck   = "an error"
)

// followModel is a session as the endpoint property expects it
type followModel struct {
	// follows says whether the end follows its peer, and announced whether the peer copies COOKIE2
	follows, announced bool
	// at is the place the session sends to, and waiting the one that waits for a check or has one out, -1 for none
	at, waiting int
	// changed marks a change of the network since a request named waiting
	changed bool
	// left marks a move with a doubt open, which the move ended
	left bool
	// check is the check outstanding, nil where there is none
	check *modelCheck
	// doubt says whether a doubt of at is open, and askedIn whether it was as the request outstanding, which is no check of waiting, started
	doubt, askedIn bool
	// heard is the place the last request from elsewhere came from
	heard  int
	places []transport.Endpoint
	events []string
}

// modelCheck is a check of place, which moves the session where moves says so and drops its own place as it ends
type modelCheck struct {
	place, sends int
	moves, own   bool
}

func (m *followModel) record(kind string, place int, how string) {
	m.events = append(m.events, fmt.Sprintf("%s %s %s", kind, m.places[place], how))
}

// loses takes the right to move the session from the check
func (m *followModel) loses(how string) {
	if m.check != nil && m.check.moves {
		m.check.moves = false
		m.record("check", m.check.place, how)
	}
}

func (m *followModel) drop() {
	m.waiting = -1
	if m.check != nil {
		m.check.own = false
	}
	m.loses("dropped")
}

// sweep is the look at the network each message taken and each send begins with
func (m *followModel) sweep() {
	if m.waiting >= 0 && (m.changed || !m.follows) {
		m.drop()
	}
}

func (m *followModel) request(from int) {
	m.sweep()
	if from != m.at {
		m.heard = from
	}
	switch {
	case !m.follows:
		if from != m.at && !m.doubt {
			m.doubt = true
			m.record("doubted", m.at, m.places[from].String())
		}
	case from == m.at:
		m.drop()
	case from == m.waiting && m.check != nil && m.check.moves:
	default:
		again := from == m.waiting
		m.waiting, m.changed = from, false
		if m.check != nil {
			m.check.own = false
		}
		if !again {
			m.loses("dropped")
		}
	}
}

func (m *followModel) asks() {
	m.sweep()
	m.askedIn = m.doubt
}

func (m *followModel) starts() {
	m.check = &modelCheck{place: m.waiting, sends: 1, moves: true, own: true}
	m.record("check", m.waiting, "sent")
}

func (m *followModel) sends() {
	m.sweep()
	if m.check != nil {
		if m.check.sends >= candidateSends {
			m.loses("unanswered")
		}
		m.check.sends++
	}
}

// answer is the answer to the request outstanding, and reports whether the session takes it and whether its COOKIE2 ends the IKE SA
func (m *followModel) answer(from int, holds string) (taken, forged bool) {
	m.sweep()
	check := m.check
	if check == nil {
		if m.follows && from == m.at {
			m.waiting = -1
		}
		if m.askedIn {
			m.doubt, m.askedIn = false, false
		}
		return true, false
	}
	forged = m.announced && (holds == noCookie || holds == otherCookie)
	answered := !forged && holds != failedCheck
	if answered && check.moves && from != check.place {
		return false, false
	}
	if answered && check.moves {
		check.moves = false
		m.left = m.left || m.doubt
		m.at, m.doubt = check.place, false
		m.record("moved", check.place, "check")
	}
	m.loses("dropped")
	if check.own {
		m.waiting = -1
	}
	m.check = nil
	return true, forged
}

// requests, replays, answers and stale datagrams from a peer that moves among four places reach dispatch, with checks, sends and network changes between them, and the session sends where the model says
// the model: a fresh request from a new place names it, one from the place the session sends to drops the name, and only an answer from the named place to a check that went nowhere else moves the session
// the dialing end follows only while its NAT is none, which an observation sets and a change of the network takes back, and the answering end always follows
// a session that does not follow opens a doubt at a fresh request from a place it does not send to, and the answer to a request other than such a check that started since ends it, and so does a move once the session follows, and nothing else does either
// a view reads the place the last such request came from while the doubt is open, also once the session follows, and none otherwise
// RFC 7296 section 2.23: "dynamic address update should only be done in response to a new packet"
// and: "A host behind a NAT SHOULD NOT do this type of dynamic address update"
// RFC 4555 section 3.7: "By default, the return routability check SHOULD be done before updating the IPsec SAs"
func TestSessionFollowsItsPeerAsTheModelDoes(t *testing.T) {
	bubble.Run(testSessionFollowsItsPeerAsTheModelDoes)(t)
}

func testSessionFollowsItsPeerAsTheModelDoes(t *testing.T) {
	hub := listenHub(t)
	var places []transport.Endpoint
	for _, spi := range []uint64{0x81, 0x82, 0x83, 0x84} {
		place, _ := observedPeerFrom(t, hub, spi, net.IPv4(127, 0, 0, 1))
		places = append(places, place)
	}
	cases, left := 0, 0
	pbt.Check(t, func(ht *hegel.T) {
		mux, err := hub.NewMuxTo(places[0])
		if err != nil {
			ht.Fatal(err)
		}
		defer mux.Close()
		ctx := testContext()
		if err := mux.RegisterIKE(ctx.spiI); err != nil {
			ht.Fatal(err)
		}
		events := &recorder{}
		dialed, nat := hegel.Draw(ht, hegel.Booleans()), NAT(hegel.Draw(ht, pbt.Spanning(0, 2)))
		// led is how many of doubtSteps the case begins with
		led := 0
		if hegel.Draw(ht, hegel.WeightedBooleans(doubtCases)) {
			led = hegel.Draw(ht, pbt.Spanning(1, len(doubtSteps)))
			dialed, nat = true, hegel.Draw(ht, hegel.SampledFrom([]NAT{NATUnknown, NATBehind}))
		}
		model := &followModel{follows: !dialed || nat == NATNone, announced: hegel.Draw(ht, hegel.Booleans()), waiting: -1, places: places}
		defer func() {
			cases++
			if model.left {
				left++
			}
		}()
		counter := &transport.Hub{}
		counter.NetworkChanged()
		s := seamed(&Session{
			mux: mux, hub: counter, current: ctx, fragments: true, events: events.record,
			dialed: dialed, announced: model.announced,
		})
		observe := func(found NAT) {
			s.seenMu.Lock()
			defer s.seenMu.Unlock()
			s.nat, s.natGen = found, counter.Network()
		}
		observe(nat)
		seal := func(flags uint8, mid uint32, inner ...RawPayload) []byte {
			raw, err := EncryptMessage(ctx.suite, ctx.sker, Header{SPIInitiator: ctx.spiI, SPIResponder: ctx.spiR, ExchangeType: INFORMATIONAL, Flags: flags, MessageID: mid}, nil, inner)
			if err != nil {
				ht.Fatal(err)
			}
			return raw
		}
		var pending *pendingRequest
		ask := func() {
			if pending != nil {
				return
			}
			model.asks()
			if pending, err = s.startRequest(&localRequest{exchange: INFORMATIONAL, context: ctx, dpd: true, result: make(chan requestResult, 1)}); err != nil {
				ht.Fatal(err)
			}
		}

		// the peer's next Message ID, and its last request and answer that came
		nextPeer := uint32(0)
		var lastRequest, lastAnswer []byte
		for step := range led + hegel.Draw(ht, pbt.Spanning(1, 24)) {
			kind := endpointSteps[hegel.Draw(ht, pbt.Spanning(0, len(endpointSteps)-1))]
			from := hegel.Draw(ht, pbt.Spanning(0, len(places)-1))
			if step < led {
				kind, from = doubtSteps[step], hegel.Draw(ht, pbt.Spanning(1, len(places)-1))
			}
			fresh, forged, holds := false, false, ""
			var raw []byte
			switch kind {
			case "a fresh request":
				raw, fresh = seal(0, nextPeer), true
				lastRequest = raw
				nextPeer++
				model.request(from)
			case "a replayed request":
				// before any request came, a request at the Message ID before the window's
				raw = lastRequest
				if raw == nil {
					raw = seal(0, nextPeer-1)
				}
			case "an answer":
				ask()
				holds = hegel.Draw(ht, hegel.SampledFrom([]string{checkedCookie, noCookie, otherCookie, failedCheck}))
				if step < led {
					from, holds = model.check.place, checkedCookie
				}
				var inner []RawPayload
				switch check := pending.check; {
				case holds == checkedCookie && check != nil && check.cookie != nil:
					inner = []RawPayload{cookie2(check.cookie)}
				case holds == otherCookie:
					inner = []RawPayload{cookieOf(1, checkCookieLen)}
				case holds == failedCheck:
					inner = []RawPayload{notifyOf(N_NO_ADDITIONAL_SAS, nil)}
				}
				raw = seal(FlagResponse, pending.msgID, inner...)
				if fresh, forged = model.answer(from, holds); fresh {
					lastAnswer = raw
				}
			case "an answer after its request cleared":
				// before any answer came, an answer at the Message ID this end uses next, which no request of its has
				raw = lastAnswer
				if raw == nil {
					raw = seal(FlagResponse, ctx.nextLocalMID)
				}
			case "an answer at another Message ID":
				ask()
				raw = seal(FlagResponse, pending.msgID+uint32(hegel.Draw(ht, pbt.Spanning(1, 3))))
			case "a datagram failing its ICV":
				if hegel.Draw(ht, hegel.Booleans()) {
					raw = seal(0, nextPeer)
				} else {
					ask()
					raw = seal(FlagResponse, pending.msgID)
				}
				raw[len(raw)-1] ^= 1
			case "a fragment short of its message":
				flags, mid := uint8(0), nextPeer
				if hegel.Draw(ht, hegel.Booleans()) {
					ask()
					flags, mid = FlagResponse, pending.msgID
				}
				total := hegel.Draw(ht, pbt.Spanning(2, 4))
				number := uint16(hegel.Draw(ht, pbt.Spanning(1, total-1)))
				next := PayloadNone
				if number == 1 {
					next = PayloadN
				}
				if raw, err = sealedFragment(ctx.suite, ctx.sker, Header{SPIInitiator: ctx.spiI, SPIResponder: ctx.spiR, ExchangeType: INFORMATIONAL, Flags: flags, MessageID: mid}, nil, next, 0, number, uint16(total), make([]byte, 32)); err != nil {
					ht.Fatal(err)
				}
			case "the check of the waiting address":
				model.sweep()
				s.sweepCandidate(pending)
				if pending != nil || !s.checkDue(time.Now()) {
					break
				}
				if model.waiting < 0 {
					ht.Fatalf("step %d, a check of %s is due with no place waiting", step, s.candidate.endpoint)
				}
				model.starts()
				if pending, err = s.startCheck(); err != nil {
					ht.Fatal(err)
				}
			case "another send":
				ask()
				model.sends()
				s.sendPending(pending)
			case "a network change":
				counter.NetworkChanged()
				model.changed, model.follows = true, !dialed
			case "an observation of no NAT":
				observe(NATNone)
				model.follows = true
			default:
				ht.Fatalf("no step is built for %s", kind)
			}

			what := fmt.Sprintf("step %d (dialed %v, initial NAT %s, announced %v), %s with %q from place %d", step, dialed, nat, model.announced, kind, holds, from)
			if raw != nil {
				if taken := s.dispatch(raw, places[from], &pending); taken != fresh {
					ht.Fatalf("%s was taken as fresh %v, want %v", what, taken, fresh)
				}
			}
			if kind == "an answer" && (pending == nil) != fresh {
				ht.Fatalf("%s left its request outstanding %v", what, pending != nil)
			}
			if got := mux.Endpoint().AddrPort(); got != places[model.at].AddrPort() {
				ht.Fatalf("after %s the session sends to %s, want place %d at %s", what, got, model.at, places[model.at])
			}
			if (s.candidate != nil) != (model.waiting >= 0) || model.waiting >= 0 && !transport.SamePeer(s.candidate.endpoint, places[model.waiting]) {
				ht.Fatalf("after %s %v waits for a check, want place %d", what, s.candidate, model.waiting)
			}
			if (s.doubt != nil) != model.doubt {
				ht.Fatalf("after %s a doubt is open %v, want %v", what, s.doubt != nil, model.doubt)
			}
			if got := endpointEvents(events.recorded(), func(endpoint string) string { return endpoint }); !slices.Equal(got, model.events) {
				ht.Fatalf("after %s the session recorded %q, want %q", what, got, model.events)
			}
			if (s.forged != nil) != forged {
				ht.Fatalf("after %s the IKE SA ends for %v, want an end %v", what, s.forged, forged)
			}
			if forged {
				return
			}
			var told netip.AddrPort
			if model.doubt {
				told = places[model.heard].AddrPort()
			}
			if got := s.OpenDoubt().From; got != told {
				ht.Fatalf("after %s the session tells a doubt from %s, want %s", what, got, told)
			}
		}
	})
	t.Logf("%d of %d cases moved the session with a doubt open", left, cases)
	if !testing.Short() && left == 0 {
		t.Error("no case moved the session with a doubt open, so the property held nothing of that move")
	}
}
