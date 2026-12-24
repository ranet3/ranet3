// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package ike

import (
	"testing"
	"time"

	"hegel.dev/go/hegel"

	"ranet3.com/pkgs/ranet3/internal/bubble"
	"ranet3.com/pkgs/ranet3/internal/pbt"
)

// heardCheckSends is every send of a check whose peer is heard meanwhile
const heardCheckSends = maxRetransmits + 1

// a peer behind a NAT gets a new port and still receives at the old one, and the path loses all sends of a check or their answers but the last
// the session stays, keeps its address, and asks no sooner than defaultDPDInterval after the last answer
func TestPeerThatStillReceivesAtItsOldAddressKeepsItsSession(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		h := newResponderHarness(t, nil)
		pbt.Check(t, func(ht *hegel.T) {
			const places = 4
			p := dialMovable(t, h, places)
			defer p.running.Wait()
			defer p.close()
			stored := p.initiator.Mux().Endpoint().AddrPort()
			// losses are the sends of each check that draw no answer, the send itself lost or the answer to it as back says
			var losses [8]int
			var back [8]bool
			for i := range losses {
				losses[i], back[i] = hegel.Draw(ht, pbt.Spanning(0, heardCheckSends-1)), hegel.Draw(ht, hegel.Booleans())
			}
			type check struct {
				id              uint32
				sends           int
				first, answered time.Time
			}
			var checks []*check
			astray := 0
			p.mu.Lock()
			p.firstLives = true
			p.passes = func(dialing bool, place int, header *Header) bool {
				// the dialing end opened the IKE SA, so its requests and the answers to them are the messages whose two flags differ
				if header.IsInitiator() == header.IsResponse() {
					return true
				}
				at := header.MessageID % uint32(len(losses))
				if dialing {
					if place != 0 {
						astray++
					}
					if len(checks) == 0 || checks[len(checks)-1].id != header.MessageID {
						checks = append(checks, &check{id: header.MessageID, first: time.Now()})
					}
					checks[len(checks)-1].sends++
				}
				last := checks[len(checks)-1]
				if last.sends <= losses[at] {
					return dialing && back[at]
				}
				if !dialing {
					last.answered = time.Now()
				}
				return true
			}
			p.mu.Unlock()
			p.chat()
			for range hegel.Draw(ht, pbt.Spanning(1, 8)) {
				p.move(hegel.Draw(ht, pbt.Spanning(1, places-1)))
				p.responder.Probe()
				time.Sleep(time.Duration(hegel.Draw(ht, pbt.Spanning(int64(time.Millisecond), int64(time.Minute)))))
			}
			time.Sleep(longestDoubt)
			select {
			case err := <-p.ended:
				ht.Fatalf("the session ended with %v, though its peer received at %s", err, stored)
			default:
			}
			p.mu.Lock()
			defer p.mu.Unlock()
			if len(checks) == 0 || astray != 0 {
				ht.Fatalf("the session made %d checks and sent %d requests to a new address, want some and none", len(checks), astray)
			}
			for i, c := range checks {
				if c.sends > heardCheckSends {
					ht.Fatalf("check %d went out %d times, want %d at most", i, c.sends, heardCheckSends)
				}
				if i > 0 && c.first.Sub(checks[i-1].answered) < defaultDPDInterval {
					ht.Fatalf("check %d went %s after the answer to the one before it, want %s", i, c.first.Sub(checks[i-1].answered), defaultDPDInterval)
				}
			}
			if got := p.initiator.Mux().Endpoint().AddrPort(); got != stored || len(p.moves.events()) != 0 {
				ht.Fatalf("the session sends to %s after %d moves, want %s and none", got, len(p.moves.events()), stored)
			}
		})
	})(t)
}

// the old address is dead, and whatever the peer asks, rekeys and moves on to, the session ends within longestDoubt of this end's first request in the doubt
// that request goes out as the peer's first one from elsewhere comes, since nothing is outstanding here and no doubt came before
func TestSessionLeavesADeadAddressWhateverItsPeerDoes(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		h := newResponderHarness(t, nil)
		acts := []func(*Session){
			func(s *Session) { s.Probe() },
			func(s *Session) { _ = s.RekeyChild() },
			func(s *Session) { _ = s.RekeyIKE() },
		}
		pbt.Check(t, func(ht *hegel.T) {
			const places = 4
			p := dialMovable(t, h, places)
			defer p.running.Wait()
			defer p.close()
			if hegel.Draw(ht, hegel.Booleans()) {
				p.chat()
			}
			type step struct {
				act, place int
				after      time.Duration
			}
			steps := make([]step, hegel.Draw(ht, pbt.Spanning(1, 24)))
			for i := range steps {
				steps[i] = step{hegel.Draw(ht, pbt.Spanning(0, len(acts)-1)), hegel.Draw(ht, pbt.Spanning(1, places-1)),
					time.Duration(hegel.Draw(ht, pbt.Spanning(int64(time.Millisecond), int64(30*time.Second))))}
			}
			p.running.Go(func() {
				for _, step := range steps {
					p.move(step.place)
					acts[step.act](p.responder)
					if p.responder.Mux().IsClosed() {
						return
					}
					time.Sleep(step.after)
				}
			})
			select {
			case <-p.ended:
			case <-time.After(stuckAfter):
				ht.Fatalf("the session still stands %s after its peer moved, after the steps %+v", stuckAfter, steps)
			}
			if took := time.Since(p.askedAt()); took > longestDoubt {
				ht.Fatalf("the session ended %s after the peer's first request from elsewhere, want within %s, after the steps %+v", took, longestDoubt, steps)
			}
		})
	})(t)
}
