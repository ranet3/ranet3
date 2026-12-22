// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"ranet3.com/pkgs/ranet3/internal/bubble"
	"ranet3.com/pkgs/ranet3/transport"
)

// hybridLists runs an IKE_INTERMEDIATE exchange in every handshake
var hybridLists = Suites{kex: []kexEntry{entry768}}

// the source a mux keeps ends the handshake at the first send refused from it, at either end and whichever message it is, a repeated answer among them
func TestRefusedSourceEndsAHandshakeAtEachOfItsMessages(t *testing.T) {
	near, far := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	for _, exchange := range []ExchangeType{IKE_SA_INIT, IKE_INTERMEDIATE, IKE_AUTH} {
		t.Run("request "+exchangeName(exchange), bubble.Run(func(t *testing.T) {
			m := newMesh(t, []netip.Addr{near}, []netip.Addr{far})
			m.setRule(func(c crossing) error {
				if !c.answer && c.exchange == exchange {
					return transport.ErrSourceRefused
				}
				return nil
			})
			h := serveMesh(t, m, func(*ResponderConfig) {})
			h.lists.Store(&hybridLists)
			cfg := m.peerConfig(h, near, far)
			cfg.Suites = func() Suites { return hybridLists }
			began := time.Now()
			if _, err := InitiateContext(t.Context(), cfg); !errors.Is(err, transport.ErrSourceRefused) || time.Since(began) != 0 {
				t.Errorf("the dial ended with %v after %s, want the refusal of its source at once", err, time.Since(began))
			}
		}))
	}
	for _, test := range []struct {
		name     string
		exchange ExchangeType
		// lost is how many answers of the exchange are lost before the one refused
		lost int
	}{
		{"answer IKE_SA_INIT", IKE_SA_INIT, 0},
		{"answer IKE_INTERMEDIATE", IKE_INTERMEDIATE, 0},
		{"answer IKE_INTERMEDIATE again", IKE_INTERMEDIATE, 1},
		{"answer IKE_AUTH", IKE_AUTH, 0},
	} {
		t.Run(test.name, bubble.Run(func(t *testing.T) {
			m, budget, refused := newMesh(t, []netip.Addr{near}, []netip.Addr{far}), NewBudget(), new(failures)
			seen := 0
			m.setRule(func(c crossing) error {
				if !c.answer || c.exchange != test.exchange {
					return nil
				}
				if seen++; seen <= test.lost {
					return errLost
				}
				return transport.ErrSourceRefused
			})
			h := serveMesh(t, m, func(cfg *ResponderConfig) { cfg.Budget = budget }, refused.record)
			h.lists.Store(&hybridLists)
			cfg := m.peerConfig(h, near, far)
			cfg.Suites = func() Suites { return hybridLists }
			ctx, cancel := context.WithCancel(t.Context())
			dialed := make(chan error, 1)
			go func() {
				_, err := InitiateContext(ctx, cfg)
				dialed <- err
			}()
			// each lost answer is asked for again once the dial's first wait ended
			time.Sleep(time.Duration(test.lost)*requestTimeout + time.Millisecond)
			synctest.Wait()
			if got := budget.held(); got != 0 {
				t.Errorf("%d handshakes are half-open after the refusal, want none", got)
			}
			refused.awaitFailure(t, transport.ErrSourceRefused.Error())
			cancel()
			if err := <-dialed; err == nil {
				t.Error("the dial led to a session")
			}
		}))
	}
}

// a replay of a handshake's own request from another address, toward which the source the mux keeps is refused, ends no handshake
func TestReplayFromElsewhereEndsNoHandshake(t *testing.T) {
	near, stranger, far := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.9"), netip.MustParseAddr("192.0.2.2")
	for _, exchange := range []ExchangeType{IKE_SA_INIT, IKE_INTERMEDIATE} {
		t.Run(exchangeName(exchange), bubble.Run(func(t *testing.T) {
			m := newMesh(t, []netip.Addr{near, stranger}, []netip.Addr{far})
			var requests [][]byte
			m.within(func() {
				m.tap = func(c crossing, message []byte) {
					if c.from == near && c.exchange == exchange {
						requests = append(requests, bytes.Clone(message))
					}
				}
			})
			refused, waiting := 0, true
			m.setRule(func(c crossing) error {
				switch {
				case c.to == stranger:
					refused++
					return transport.ErrSourceRefused
				// the handshake stays where the replayed exchange left it
				case waiting && c.from == near && (c.exchange == IKE_AUTH || exchange == IKE_SA_INIT && c.exchange == IKE_INTERMEDIATE):
					return errLost
				}
				return nil
			})
			h := serveMesh(t, m, func(*ResponderConfig) {})
			h.lists.Store(&hybridLists)
			cfg := m.peerConfig(h, near, far)
			cfg.Suites = func() Suites { return hybridLists }
			dialed := make(chan error, 1)
			go func() {
				session, err := InitiateContext(t.Context(), cfg)
				if err == nil {
					defer session.Mux().Close()
				}
				dialed <- err
			}()
			synctest.Wait()
			var replay [][]byte
			m.within(func() { replay = slices.Clone(requests) })
			for _, raw := range replay {
				if err := m.mux(stranger, far).SendIKE(raw); err != nil {
					t.Fatal(err)
				}
				synctest.Wait()
			}
			m.within(func() {
				if len(replay) == 0 || refused == 0 {
					t.Errorf("%d replays drew %d answers, want one at least", len(replay), refused)
				}
				waiting = false
			})
			if err := <-dialed; err != nil {
				t.Fatalf("the dial ended with %v, want a session", err)
			}
			(<-h.sessions).Mux().Close()
		}))
	}
}

// a session whose send is refused from the source it keeps ends where this host holds the address no more, and otherwise takes the send as lost and goes on
// it asks at a request and at an answer, in the configuration of either end, and never without a hook
func TestSessionEndsOnlyWhereTheHostLostItsSource(t *testing.T) {
	near, far := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	held, lost := func() bool { return true }, func() bool { return false }
	for _, test := range []struct {
		name string
		hook func() bool
		// request says that the end that asks the hook sends the request whose send is refused, and otherwise the answer to one
		request bool
		ends    bool
	}{
		{"request, held", held, true, false},
		{"request, lost", lost, true, true},
		{"request, no hook", nil, true, false},
		{"answer, held", held, false, false},
		{"answer, lost", lost, false, true},
	} {
		for _, dialed := range []bool{true, false} {
			t.Run(test.name+map[bool]string{true: ", dialed", false: ", answered"}[dialed], bubble.Run(func(t *testing.T) {
				m, events, refusing := newMesh(t, []netip.Addr{near}, []netip.Addr{far}), &recorder{}, false
				m.setRule(func(c crossing) error {
					if refusing && (c.from == near) == dialed {
						return transport.ErrSourceRefused
					}
					return nil
				})
				h := serveMesh(t, m, func(cfg *ResponderConfig) {
					if !dialed {
						cfg.SourceHeld, cfg.Events = test.hook, events.record
					}
				})
				cfg := m.peerConfig(h, near, far)
				if dialed {
					cfg.SourceHeld, cfg.Events = test.hook, events.record
				}
				ours, err := InitiateContext(t.Context(), cfg)
				if err != nil {
					t.Fatal(err)
				}
				theirs := <-h.sessions
				if !dialed {
					ours, theirs = theirs, ours
				}
				ours.dpdEvery, theirs.dpdEvery = noDPD, noDPD
				ended := runSession(t, ours)
				runSession(t, theirs)
				synctest.Wait()

				m.within(func() { refusing = true })
				asks := theirs
				if test.request {
					asks = ours
				}
				asks.Probe()
				synctest.Wait()
				if test.ends {
					if err := endedWithin(t, ended, "local"); !errors.Is(err, ErrSourceLost) {
						t.Errorf("the session ended with %v, want %v", err, ErrSourceLost)
					}
					if lines := events.recorded(); !slices.ContainsFunc(lines, func(line string) bool {
						return strings.HasPrefix(line, "ike.sa.closed ") && strings.Contains(line, "reason=source lost")
					}) {
						t.Errorf("the session recorded %q, want its end for the lost source", lines)
					}
					return
				}
				m.within(func() { refusing = false })
				time.Sleep(requestTimeout + time.Second)
				synctest.Wait()
				if len(ended) != 0 {
					t.Fatalf("the session ended with %v", <-ended)
				}
				if recordedKind(events, "ike.send.failed") != 1 {
					t.Errorf("the session recorded %q, want one failed send", events.recorded())
				}
				// the refused message goes at the next attempt of the end that asks, and only a request of the session's own records that its sends work again
				m.mu.Lock()
				went := slices.Clone(m.asked)
				if !dialed {
					went = slices.Clone(m.sent)
				}
				m.mu.Unlock()
				went = slices.DeleteFunc(went, func(c crossing) bool { return c.exchange != INFORMATIONAL })
				if len(went) != 2 || went[1].answer == test.request {
					t.Errorf("the session sent %v, want the refused message and once more the same", went)
				}
				if recovered := recordedKind(events, "ike.send.recovered") == 1; recovered != test.request {
					t.Errorf("the session recorded %q, want the end of the outage %v", events.recorded(), test.request)
				}
			}))
		}
	}
}

// the answer a session keeps goes again where the first was lost, and its source is refused then: the session ends where this host holds the address no more
// otherwise that send is lost, and since a replay draws it too the session tells of no outage, and the peer's next repeat draws the answer
func TestRefusedRepeatOfAnAnswerAsksForItsSource(t *testing.T) {
	near, far := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	for _, held := range []bool{true, false} {
		for _, dialed := range []bool{true, false} {
			t.Run(fmt.Sprintf("held %v, dialed %v", held, dialed), bubble.Run(func(t *testing.T) {
				m, events := newMesh(t, []netip.Addr{near}, []netip.Addr{far}), &recorder{}
				answers := 0
				m.setRule(func(c crossing) error {
					if c.exchange != INFORMATIONAL || !c.answer || (c.from == near) != dialed {
						return nil
					}
					switch answers++; answers {
					case 1:
						return errLost
					case 2:
						return transport.ErrSourceRefused
					}
					return nil
				})
				var asked atomic.Int32
				hook := func() bool {
					asked.Add(1)
					return held
				}
				h := serveMesh(t, m, func(cfg *ResponderConfig) {
					if !dialed {
						cfg.SourceHeld, cfg.Events = hook, events.record
					}
				})
				cfg := m.peerConfig(h, near, far)
				if dialed {
					cfg.SourceHeld, cfg.Events = hook, events.record
				}
				ours, err := InitiateContext(t.Context(), cfg)
				if err != nil {
					t.Fatal(err)
				}
				theirs := <-h.sessions
				if !dialed {
					ours, theirs = theirs, ours
				}
				ours.dpdEvery, theirs.dpdEvery = noDPD, noDPD
				ended, peerEnded := runSession(t, ours), runSession(t, theirs)
				synctest.Wait()
				theirs.Probe()
				time.Sleep(requestTimeout)
				synctest.Wait()
				if got := asked.Load(); got != 1 {
					t.Fatalf("the hook was asked %d times at the refused repeat, want once", got)
				}
				if !held {
					if err := endedWithin(t, ended, "local"); !errors.Is(err, ErrSourceLost) {
						t.Errorf("the session ended with %v, want %v", err, ErrSourceLost)
					}
					return
				}
				time.Sleep(retransmitDelay(requestTimeout, 2))
				synctest.Wait()
				m.within(func() {
					if answers != 3 {
						t.Errorf("the peer's request drew %d answers, want the lost one, the refused one and one more", answers)
					}
				})
				if len(ended)+len(peerEnded) != 0 {
					t.Error("a session ended over one refused answer")
				}
				if failed, recovered := recordedKind(events, "ike.send.failed"), recordedKind(events, "ike.send.recovered"); failed+recovered != 0 {
					t.Errorf("the session recorded %q, want no outage", events.recorded())
				}
			}))
		}
	}
}

// a caller that saw the address go ends the session, which sends nothing more
func TestEndAtLostSourceSendsNothing(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		near, far := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
		m := newMesh(t, []netip.Addr{near}, []netip.Addr{far})
		_, session := m.established(t, near, far, nil)
		session.dpdEvery = noDPD
		ended := runSession(t, session)
		synctest.Wait()
		m.answered(IKE_SA_INIT)
		m.answered(IKE_AUTH)
		session.EndAtLostSource()
		session.EndAtLostSource()
		if err := endedWithin(t, ended, "local"); !errors.Is(err, ErrSourceLost) {
			t.Errorf("the session ended with %v, want %v", err, ErrSourceLost)
		}
		m.within(func() {
			if len(m.sent) != 0 {
				t.Errorf("the session sent %v as it ended, want nothing", m.sent)
			}
		})
	})(t)
}
