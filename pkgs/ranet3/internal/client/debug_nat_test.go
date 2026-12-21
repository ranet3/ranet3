// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"context"
	"net/netip"
	"sync"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/ike"
	"ranet3.com/pkgs/ranet3/internal/bubble"
	"ranet3.com/pkgs/ranet3/internal/kernel"
)

func TestNATAsksTheSessionsItNamesAndAnswersWithTheirAnswers(t *testing.T) {
	alpha, bravo := newLoopbackMesh(t)
	// bravo answers and never dials, so the one session is alpha's and no resolution replaces it between two asks
	quiet := *bravo.cfg
	quiet.Dial.To = nil
	setServingConfig(bravo.client, &quiet)
	network := &fakeNetwork{changes: make(chan kernel.NetworkChange, 1)}
	alpha.client.network = network
	_, stop := run(t, alpha, bravo)
	defer stop()
	waitFor(t, convergeBudget, "one established session at each end", func() bool {
		return len(alpha.client.sessions.paths()) == 1 && len(bravo.client.sessions.paths()) == 1
	})
	c := alpha.client
	for _, refused := range []struct {
		peer string
		all  bool
	}{{"bravo", true}, {"", false}, {"nobody", false}} {
		if _, err := c.DebugNAT(t.Context(), refused.peer, refused.all); err == nil {
			t.Errorf("nat of peer %q with every session %v was accepted", refused.peer, refused.all)
		}
	}
	sessions, err := c.DebugNAT(t.Context(), "", true)
	if err != nil {
		t.Fatal(err)
	}
	if len(sessions) != 1 {
		t.Fatalf("nat of every session answered %d sessions, want the one", len(sessions))
	}
	got := sessions[0]
	if !got.Announced || got.NAT != "none" || got.Seen == nil {
		t.Fatalf("nat answered announced %v, NAT %q and answer %+v, want the peer's answer and no NAT", got.Announced, got.NAT, got.Seen)
	}
	if got.Question == nil || !got.Question.Asked || got.Question.NotAsked != "" {
		t.Errorf("nat answered the question as %+v, want it asked", got.Question)
	}
	if loopback := netip.MustParseAddr("127.0.0.1"); got.Seen.Address != got.Seen.Local || got.Seen.Address.Addr() != loopback {
		t.Errorf("alpha was seen at %s from %s, want both its loopback address and port", got.Seen.Address, got.Seen.Local)
	}
	verbs := recorded(c.events, "control.verb")
	if last := verbs[len(verbs)-1]; last.Peer != got.Path || last.Attrs["verb"] != "nat" {
		t.Errorf("nat was recorded as %+v", last)
	}

	again, err := c.DebugNAT(t.Context(), "", true)
	if err != nil {
		t.Fatal(err)
	}
	if len(again) != 1 || again[0].Seen == nil || again[0].Seen.Address != got.Seen.Address || again[0].Seen.Ago < got.Seen.Ago {
		t.Fatalf("nat asked again within the interval answered %+v, want the answer held", again)
	}
	if question := again[0].Question; question == nil || question.Asked || question.NotAsked != string(ike.SeenInterval) {
		t.Errorf("nat asked again within the interval answered the question as %+v, want not asked for the interval", question)
	}
	verbs = recorded(c.events, "control.verb")
	if last := verbs[len(verbs)-1]; last.Peer != "" || last.Attrs["verb"] != "nat" {
		t.Errorf("nat asked again within the interval was recorded as %+v, want under no session, since Run started no question", last)
	}
	if view := c.Sessions(); len(view) != 1 || view[0].NAT != "none" || view[0].Seen == nil || view[0].Seen.Address != got.Seen.Address {
		t.Errorf("the sessions view reads %+v, want the answer nat gave", view)
	}

	network.changes <- defaultMove()
	waitFor(t, networkChangeBudget, "the move recorded", func() bool { return len(recorded(c.events, "network.changed")) != 0 })
	if view := c.Sessions(); len(view) != 1 || view[0].NAT != "unknown" {
		t.Errorf("the sessions view reads %+v after the host's default moved, want no NAT known", view)
	}
}

func defaultMove() kernel.NetworkChange {
	return kernel.NetworkChange{
		At:     time.Now(),
		Before: kernel.NetworkState{IPv4: kernel.NetworkFamily{Default: kernel.DefaultRoute{Interface: "en0"}}},
		After:  kernel.NetworkState{IPv4: kernel.NetworkFamily{Default: kernel.DefaultRoute{Interface: "en7"}}},
	}
}

// the sweep misses the unpublished session, but NAT reads still see that the hub count changed after the handshake began
func TestNetworkChangeDuringAHandshakeLeavesNoNATKnown(t *testing.T) {
	const networkChangePollInterval = 10 * time.Millisecond
	for _, moved := range []bool{false, true} {
		name := map[bool]string{false: "no move", true: "move between IKE_SA_INIT and the session's publication"}[moved]
		t.Run(name, func(t *testing.T) {
			alpha, bravo := newLoopbackMesh(t)
			// bravo answers and never dials, so the one session is the dial this test watches
			quiet := *bravo.cfg
			quiet.Dial.To = nil
			setServingConfig(bravo.client, &quiet)
			network := &fakeNetwork{changes: make(chan kernel.NetworkChange, 1)}
			alpha.client.network = network
			// the hook runs as the dial decides INITIAL_CONTACT for its IKE_AUTH, past IKE_SA_INIT and before the session is published
			contact := alpha.client.sessions.contact
			swept := make(chan bool, 1)
			var once sync.Once
			alpha.client.sessions.contact = func(sess *ike.Session, peer identity.Identity) bool {
				if moved {
					once.Do(func() {
						network.changes <- defaultMove()
						deadline := time.Now().Add(networkChangeBudget)
						for len(recorded(alpha.client.events, "network.changed")) == 0 && time.Now().Before(deadline) {
							time.Sleep(networkChangePollInterval)
						}
						swept <- len(recorded(alpha.client.events, "network.changed")) != 0
					})
				}
				return contact(sess, peer)
			}
			_, stop := run(t, alpha, bravo)
			defer stop()
			waitFor(t, convergeBudget, "one established session at each end", func() bool {
				return len(alpha.client.sessions.paths()) == 1 && len(bravo.client.sessions.paths()) == 1
			})
			if moved {
				select {
				case ok := <-swept:
					if !ok {
						t.Fatal("the move was not swept while the dial was under way")
					}
				default:
					t.Fatal("the dial completed without a sweep result from the contact hook")
				}
			}
			want := map[bool]string{false: "none", true: "unknown"}[moved]
			if view := alpha.client.Sessions(); len(view) != 1 || view[0].NAT != want {
				t.Errorf("the sessions view reads %+v, want NAT %s", view, want)
			}
		})
	}
}

// The delay models only the handoff to the session. A reply can still be pending.
type fakeAsker struct {
	took     time.Duration
	asked    ike.SeenAsk
	deadline time.Time
}

func (f *fakeAsker) AskSeen(ctx context.Context) ike.SeenAsk {
	f.deadline, _ = ctx.Deadline()
	time.Sleep(f.took)
	return f.asked
}

func TestNATSelectsAsksAndWaitsUnderOneDeadlineOfThreeSeconds(t *testing.T) {
	const (
		selectionDelay = time.Second
		handoffDelay   = time.Second
		wantTotal      = 3 * time.Second
	)
	bubble.Run(func(t *testing.T) {
		start := time.Now()
		slow := &fakeAsker{took: handoffDelay, asked: ike.SeenAsk{Answered: make(chan struct{})}}
		quick := &fakeAsker{asked: ike.SeenAsk{Answered: make(chan struct{})}}
		asks, err := askSeen(t.Context(), func() ([]seenAsker, error) {
			time.Sleep(selectionDelay)
			return []seenAsker{slow, quick}, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if took := time.Since(start); took != wantTotal {
			t.Errorf("the call took %s, want 3s", took)
		}
		for i, f := range []*fakeAsker{slow, quick} {
			if f.deadline.Sub(start) != wantTotal {
				t.Errorf("ask %d came with a deadline %s on, want 3s", i+1, f.deadline.Sub(start))
			}
			if !asks[i].Started() {
				t.Errorf("ask %d reads as not asked, for %q", i+1, asks[i].NotAsked)
			}
		}
	})(t)
}

func TestNATWaitsOnTheQuestionsThatWentAlone(t *testing.T) {
	const answerDelay = time.Second
	bubble.Run(func(t *testing.T) {
		start := time.Now()
		answered := make(chan struct{})
		time.AfterFunc(answerDelay, func() { close(answered) })
		asks, err := askSeen(t.Context(), func() ([]seenAsker, error) {
			return []seenAsker{
				&fakeAsker{asked: ike.SeenAsk{NotAsked: ike.SeenInterval}},
				&fakeAsker{asked: ike.SeenAsk{Answered: answered}},
			}, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if took := time.Since(start); took != answerDelay {
			t.Errorf("the call took %s, want the second the question that went took", took)
		}
		if asks[0].Started() || asks[0].NotAsked != ike.SeenInterval || !asks[1].Started() {
			t.Errorf("the asks read %+v, want the first not asked for the interval and the second asked", asks)
		}
	})(t)
}

func TestNATStopsWaitingWhenTheCallerCancels(t *testing.T) {
	const cancelAfter = time.Second
	bubble.Run(func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		answered := make(chan struct{})
		start := time.Now()
		time.AfterFunc(cancelAfter, cancel)
		asks, err := askSeen(ctx, func() ([]seenAsker, error) {
			return []seenAsker{&fakeAsker{asked: ike.SeenAsk{Answered: answered}}}, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if took := time.Since(start); took != cancelAfter {
			t.Errorf("the call took %s, want %s", took, cancelAfter)
		}
		if len(asks) != 1 || !asks[0].Started() || asks[0].Answered != answered {
			t.Errorf("got asks %+v, want one started ask with answer channel %p", asks, answered)
		}
	})(t)
}

func TestNATWaitsForBothAnswersInEitherOrder(t *testing.T) {
	const (
		early = time.Second
		late  = 2 * time.Second
	)
	for _, tc := range []struct {
		name          string
		first, second time.Duration
	}{
		{"in order", early, late},
		{"in reverse order", late, early},
	} {
		t.Run(tc.name, bubble.Run(func(t *testing.T) {
			first := make(chan struct{})
			second := make(chan struct{})
			start := time.Now()
			time.AfterFunc(tc.first, func() { close(first) })
			time.AfterFunc(tc.second, func() { close(second) })
			asks, err := askSeen(t.Context(), func() ([]seenAsker, error) {
				return []seenAsker{
					&fakeAsker{asked: ike.SeenAsk{Answered: first}},
					&fakeAsker{asked: ike.SeenAsk{Answered: second}},
				}, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			if took := time.Since(start); took != late {
				t.Errorf("the call took %s, want %s", took, late)
			}
			if len(asks) != 2 {
				t.Fatalf("got %d asks, want 2", len(asks))
			}
			for i, want := range []chan struct{}{first, second} {
				if !asks[i].Started() || asks[i].Answered != want {
					t.Errorf("got ask %d %+v, want a started ask with answer channel %p", i+1, asks[i], want)
				}
			}
		}))
	}
}
