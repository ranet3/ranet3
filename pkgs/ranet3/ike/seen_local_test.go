// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"errors"
	"log/slog"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/internal/bubble"
	"ranet3.com/pkgs/ranet3/transport"
)

type seenWithoutLocalEndpoint struct {
	transport.Endpoint
}

func (seenWithoutLocalEndpoint) Local() netip.Addr { return netip.Addr{} }

func TestSeenWithoutLocal(t *testing.T) {
	local := netip.AddrPortFrom(netip.IPv6Loopback(), 1)
	reported := netip.AddrPortFrom(local.Addr(), 3)
	for _, tc := range []struct {
		nat     NAT
		address netip.AddrPort
		follows bool
	}{
		{NATNone, local, true},
		{NATBehind, netip.AddrPortFrom(local.Addr(), 2), false},
	} {
		t.Run(tc.nat.String(), func(t *testing.T) {
			old := SeenAddress{Address: tc.address, Local: local, At: time.Unix(1, 0)}
			s := &Session{dialed: true, seen: old, seenNext: make(chan struct{})}
			s.nat = tc.nat
			saved, oldNext := s.Seen()
			if got := s.follows(); got != tc.follows {
				t.Fatalf("initial follows() = %t, want %t", got, tc.follows)
			}

			rec := kindRecorder{kind: "ike.seen"}
			var atEvent SeenAddress
			var nextAtEvent <-chan struct{}
			s.events = func(local, remote identity.Identity, kind string, attrs ...slog.Attr) {
				rec.record(local, remote, kind, attrs...)
				atEvent, nextAtEvent = s.Seen()
				if nat := s.NAT(); nat != NATUnknown {
					t.Errorf("NAT during recording = %v, want unknown", nat)
				}
				select {
				case <-oldNext:
					t.Error("old channel closed before recording finished")
				default:
				}
			}

			answer := []RawPayload{seenNotify(encodeSeen(reported))}
			arrived := time.Unix(3, 0)
			s.noteSeen(&pendingRequest{firstOut: time.Unix(2, 0)}, answer, seenWithoutLocalEndpoint{}, arrived)

			nat, got := s.SeenState()
			if nat != NATUnknown || got.Address != reported || got.Local != (netip.AddrPort{}) {
				t.Errorf("SeenState() = %v, %+v, want unknown, %v with no local address", nat, got, reported)
			}
			if got.At != arrived {
				t.Errorf("answer time %v, want %v", got.At, arrived)
			}
			if saved != old {
				t.Errorf("saved answer changed from %+v to %+v", old, saved)
			}
			if s.follows() {
				t.Error("dialed session follows without a local address")
			}

			select {
			case _, ok := <-oldNext:
				if ok {
					t.Error("old channel received a value instead of closing")
				}
			default:
				t.Error("old channel still open")
			}
			current, next := s.Seen()
			if current != got || next == nil || next == oldNext {
				t.Error("Seen() did not return the new answer and a replacement channel")
			}
			select {
			case <-next:
				t.Error("replacement channel already ready")
			default:
			}

			events := rec.events()
			if len(events) != 1 {
				t.Fatalf("got %d ike.seen events, want 1", len(events))
			}
			if atEvent != got || nextAtEvent != next {
				t.Error("new answer and channel were not both visible during recording")
			}
			event := events[0]
			localText, ok := event["local"]
			if !ok || localText != "" || event["address"] != reported.String() || event["nat"] != "unknown" {
				t.Errorf("ike.seen = %v, want address=%v, nat=unknown and an empty local attribute", event, reported)
			}
		})
	}
}

const seenClockStep = time.Nanosecond

func TestSeenInvalidatedSend(t *testing.T) {
	for _, resend := range []bool{false, true} {
		name := map[bool]string{false: "change during send", true: "retransmission after a change"}[resend]
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				local := netip.AddrPortFrom(netip.IPv6Loopback(), 1)
				old := SeenAddress{Address: local, Local: local, At: time.Unix(1, 0)}
				peer, _ := chainPeer(t, time.Now())
				hub := &transport.Hub{}
				s := &Session{mux: peer.session.mux, hub: hub, dialed: true, seen: old, seenNext: make(chan struct{})}
				s.nat = NATNone
				_, next := s.Seen()
				rec := kindRecorder{kind: "ike.seen"}
				s.events = rec.record
				charges := 0
				charge := func(at time.Time) {
					charges++
					s.markAsked(at)
				}
				p := &pendingRequest{localRequest: localRequest{seen: true, wentOut: charge}}
				send := func([]byte) error {
					if !resend {
						time.Sleep(seenClockStep)
						hub.NetworkChanged()
					}
					return nil
				}
				first := time.Now()
				if err := p.beginSend(s, send)(nil); err != nil {
					t.Fatal(err)
				}
				if resend {
					time.Sleep(seenClockStep)
					hub.NetworkChanged()
					time.Sleep(seenClockStep)
					if err := p.beginSend(s, send)(nil); err != nil {
						t.Fatal(err)
					}
				}

				answer := []RawPayload{seenNotify(encodeSeen(netip.AddrPortFrom(local.Addr(), 2)))}
				arrived := time.Now()
				s.noteSeen(p, answer, seenWithoutLocalEndpoint{}, arrived)
				if nat, got := s.SeenState(); nat != NATUnknown || got != old {
					t.Errorf("SeenState() = %v, %+v, want unknown, %+v", nat, got, old)
				}
				if _, current := s.Seen(); current != next {
					t.Error("stale answer replaced the notification channel")
				}
				select {
				case <-next:
					t.Error("stale answer notified the waiter")
				default:
				}
				if got := rec.events(); len(got) != 0 {
					t.Errorf("stale answer recorded %v", got)
				}
				if charges != 1 || p.firstOut != first || s.seenAsked != first {
					t.Errorf("first send at %v, charged %d times at %v, want once at %v", p.firstOut, charges, s.seenAsked, first)
				}
				if !s.askedWithin() {
					t.Error("stale answer cleared the interval")
				}
				time.Sleep(time.Until(first.Add(seenAskInterval)))
				if s.askedWithin() {
					t.Error("interval still charged a full interval after the first send")
				}
			})
		})
	}
}

func TestSeenUnboundQuestion(t *testing.T) {
	local := netip.AddrPortFrom(netip.IPv6Loopback(), 1)
	old := SeenAddress{Address: local, Local: local, At: time.Unix(1, 0)}
	peer, _ := chainPeer(t, time.Now())
	s := &Session{mux: peer.session.mux, dialed: true, seen: old, seenNext: make(chan struct{})}
	s.nat = NATNone
	_, next := s.Seen()
	rec := kindRecorder{kind: "ike.seen"}
	s.events = rec.record
	p := &pendingRequest{localRequest: localRequest{seen: true, wentOut: s.markAsked}}
	answer := []RawPayload{seenNotify(encodeSeen(netip.AddrPortFrom(local.Addr(), 2)))}
	arrived := time.Unix(2, 0)
	s.noteSeen(p, answer, seenWithoutLocalEndpoint{}, arrived)
	if nat, got := s.SeenState(); nat != NATNone || got != old {
		t.Errorf("SeenState() = %v, %+v, want none, %+v", nat, got, old)
	}
	if _, current := s.Seen(); current != next {
		t.Error("answer to an unsent question replaced the notification channel")
	}
	select {
	case <-next:
		t.Error("answer to an unsent question notified the waiter")
	default:
	}
	if got := rec.events(); len(got) != 0 {
		t.Errorf("answer to an unsent question recorded %v", got)
	}
	if !p.firstOut.IsZero() || !s.seenAsked.IsZero() {
		t.Errorf("unsent question went out at %v and charged the interval at %v", p.firstOut, s.seenAsked)
	}
}

func TestAnswerToUnsentQuestion(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		p, events := chainPeer(t, time.Now())
		s := newSession(p.session.mux, nil, p.old, RekeyTiming{}, p.session.suites, true, nil)
		p.session, s.announced = s, true
		seen := kindRecorder{kind: "ike.seen"}
		s.events = func(local, peer identity.Identity, kind string, attrs ...slog.Attr) {
			events.record(local, peer, kind, attrs...)
			seen.record(local, peer, kind, attrs...)
		}
		local := netip.AddrPortFrom(netip.IPv6Loopback(), 1)
		old := SeenAddress{Address: local, Local: local, At: time.Unix(1, 0)}
		s.seenMu.Lock()
		s.seen, s.nat, s.natGen = old, NATNone, s.hub.Network()
		s.seenMu.Unlock()
		_, next := s.Seen()
		runSession(t, s)
		synctest.Wait()

		p.old.localMIDMu.Lock()
		id := p.old.nextLocalMID
		p.old.localMIDMu.Unlock()
		good := s.mux.Endpoint()
		s.mux.AdoptEndpoint(unsendableMux(t).Endpoint())
		question := &localRequest{
			exchange: INFORMATIONAL,
			inner:    []RawPayload{seenNotify(nil)},
			result:   make(chan requestResult, 1),
			dpd:      true,
			seen:     true,
			answered: make(chan struct{}),
			wentOut:  s.markAsked,
			floor:    true,
		}
		s.requests <- question
		time.Sleep(quietPeriod)
		wantAnswer(t, s, Answer{})
		s.mux.AdoptEndpoint(good)
		if s.sendFailures != 1 {
			t.Fatalf("got %d send failures, want one", s.sendFailures)
		}

		answer := seenNotify(encodeSeen(addrOf(p.addr)))
		arrived := time.Now()
		p.reply(INFORMATIONAL, id, []RawPayload{answer})
		wantAnswer(t, s, Answer{FirstOut: time.Time{}, Arrived: arrived})
		wantAnswerEvent(t, events, &Header{ExchangeType: INFORMATIONAL, MessageID: id}, time.Time{})
		select {
		case got := <-question.result:
			if got.err != nil {
				t.Errorf("question failed with %v", got.err)
			} else if len(got.inner) != 1 || got.inner[0].Type != PayloadN || string(got.inner[0].Body) != string(answer.Body) {
				t.Errorf("question returned %+v, want the peer's answer", got.inner)
			}
		default:
			t.Error("the question received no result")
		}
		select {
		case <-question.answered:
		default:
			t.Error("the question was not marked answered")
		}

		if nat, got := s.SeenState(); nat != NATNone || got != old {
			t.Errorf("SeenState() = %v, %+v, want none, %+v", nat, got, old)
		}
		if _, current := s.Seen(); current != next {
			t.Error("answer to an unsent question replaced the notification channel")
		}
		select {
		case <-next:
			t.Error("answer to an unsent question notified the waiter")
		default:
		}
		if got := seen.events(); len(got) != 0 {
			t.Errorf("answer to an unsent question recorded %v", got)
		}
		s.seenMu.Lock()
		asked := s.seenAsked
		s.seenMu.Unlock()
		if !asked.IsZero() {
			t.Errorf("unsent question charged the interval at %v", asked)
		}
	})(t)
}

func TestSeenFirstSuccessfulSend(t *testing.T) {
	for _, retry := range []bool{false, true} {
		name := map[bool]string{false: "first attempt", true: "retry after a change"}[retry]
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				peer, _ := chainPeer(t, time.Now())
				hub := &transport.Hub{}
				s := &Session{mux: peer.session.mux, hub: hub, dialed: true, seenNext: make(chan struct{})}
				_, next := s.Seen()
				rec := kindRecorder{kind: "ike.seen"}
				s.events = rec.record
				p := &pendingRequest{localRequest: localRequest{seen: true, wentOut: s.markAsked}}
				if retry {
					refused := errors.New("send refused")
					fail := func([]byte) error { return refused }
					if err := p.beginSend(s, fail)(nil); err != refused {
						t.Fatalf("failed send returned %v, want %v", err, refused)
					}
					if !p.firstOut.IsZero() || !s.seenAsked.IsZero() {
						t.Fatalf("after failed attempt, first send at %v, charged at %v, want both zero", p.firstOut, s.seenAsked)
					}
				}
				send := func([]byte) error {
					if !p.firstOut.IsZero() || !s.seenAsked.IsZero() {
						t.Error("question charged before the send succeeded")
					}
					return nil
				}
				attempt := p.beginSend(s, send)
				if retry {
					hub.NetworkChanged()
					time.Sleep(seenClockStep)
				}
				first := time.Now()
				if err := attempt(nil); err != nil {
					t.Fatal(err)
				}
				if p.firstOut != first || s.seenAsked != first || !s.askedWithin() {
					t.Fatalf("first send at %v, charged at %v, want both at %v within the interval", p.firstOut, s.seenAsked, first)
				}

				reported := netip.AddrPortFrom(netip.IPv6Loopback(), 2)
				answer := []RawPayload{seenNotify(encodeSeen(reported))}
				time.Sleep(seenClockStep)
				arrived := time.Now()
				time.Sleep(seenClockStep)
				s.noteSeen(p, answer, seenWithoutLocalEndpoint{}, arrived)
				if s.seenAsked != first {
					t.Errorf("answer moved the charge from %v to %v", first, s.seenAsked)
				}
				want := SeenAddress{Address: reported, At: arrived}
				if nat, got := s.SeenState(); nat != NATUnknown || got != want {
					t.Errorf("SeenState() = %v, %+v, want unknown, %+v", nat, got, want)
				}
				select {
				case _, ok := <-next:
					if ok {
						t.Error("notification channel received a value instead of closing")
					}
				default:
					t.Error("answer left the notification channel open")
				}
				if _, current := s.Seen(); current == nil || current == next {
					t.Error("answer did not replace the notification channel")
				}
				if got := rec.events(); len(got) != 1 {
					t.Errorf("got %d ike.seen events, want 1", len(got))
				}
			})
		})
	}
}
