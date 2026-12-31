// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"fmt"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/internal/bubble"
)

// a rekey the schedule starts a margin before the Child SA's lifetime, and one the dataplane asks for by bytes or packets, keep a pair through lost exchanges as one a caller starts does
func TestDueRekeyKeepsAPairThroughLostExchanges(t *testing.T) {
	const lifetime = time.Hour
	for _, start := range []string{"schedule", "dataplane"} {
		for _, failed := range []int{5, 7} {
			t.Run(fmt.Sprintf("start=%s/failed=%d", start, failed), bubble.Run(func(t *testing.T) {
				exchanges := &failedRekey{failed: failed, loss: lostAnswers}
				p := dialOutbound(t, outboundCase{askerIsInitiator: true, delay: outboundDelay, lose: exchanges.drop, seed: func(asker, answerer *Session) {
					for _, s := range []*Session{asker, answerer} {
						s.timing.ChildRekeyInterval, s.timing.RekeyMargin, s.timing.RekeyJitter = lifetime, 0, 0
						s.childEstablished = time.Now().Add(flowSettle + DefaultRekeyMargin - lifetime)
					}
					if start == "schedule" {
						asker.timing.RekeyMargin = DefaultRekeyMargin
					}
				}})
				old := p.asker.Child()
				p.carry(true, true)
				time.Sleep(flowSettle)
				ended := p.watchEnd()
				if start == "dataplane" {
					go func() { _ = p.asker.RekeyChildProactively() }()
				}
				bound := time.Duration(0)
				if failed == 7 {
					bound = roundTrips
				}
				// past the last failed exchange and ahead of the replaced SA's lifetime
				time.Sleep(DefaultRekeyMargin / 2)
				exchanges.happened(t)
				if made := p.asker.Child(); made.LocalSPI == old.LocalSPI {
					t.Error("the asking end still holds the Child SA it was to rekey")
				}
				p.keepsAPair(t, ended(), bound)
			}))
		}
	}
}

// the replaced SA reaches its lifetime ten seconds into a rekey whose exchanges fail, as with the least margin cap.crypto takes
// the lifetime moves no send, so the ends share no Child SA from there to the first send whose answer arrives
func TestChildSAPastItsLifetimeEarlyInALostRekey(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		const lifetime = time.Hour
		exchanges := &failedRekey{failed: 5, loss: lostAnswers}
		p := dialOutbound(t, outboundCase{askerIsInitiator: true, delay: outboundDelay, lose: exchanges.drop, seed: func(asker, answerer *Session) {
			for _, s := range []*Session{asker, answerer} {
				s.timing.ChildRekeyInterval, s.timing.RekeyMargin, s.timing.RekeyJitter = lifetime, 0, 0
				s.childEstablished = time.Now().Add(flowSettle + minRekeyMargin - lifetime)
			}
		}})
		p.carry(true, true)
		time.Sleep(flowSettle)
		ended := p.watchEnd()
		p.rekeyThroughLoss(t)
		exchanges.happened(t)
		if restarts := restarted(t, exchanges.repeats()); restarts != 0 {
			t.Errorf("the request started its schedule over %d times at the lifetime, want none", restarts)
		}
		p.keepsAPair(t, ended(), sixthSend-minRekeyMargin+roundTrips)
	})(t)
}

// the answering end is asked for a rekey of its own as the asking end's exchanges begin to fail, which its session retries, also while the asking end's Delete of the replaced SA is lost
// its rekey goes out once the replaced SA is gone, no more than three SAs stand at an end, the last drain among them, and nothing is lost
func TestThirdChildSAWaitsForTheReplacedOne(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		const poll = 10 * time.Millisecond
		exchanges := &failedRekey{failed: 5, loss: lostAnswers}
		p := dialOutbound(t, outboundCase{askerIsInitiator: true, delay: outboundDelay, lostDeletes: 2, lose: exchanges.drop})
		old := p.answerer.Child()
		p.carry(true, true)
		time.Sleep(flowSettle)
		ended := p.watchEnd()
		began := time.Now()
		rekeyed := make(chan error, 1)
		go func() { rekeyed <- p.asker.RekeyChild() }()
		time.Sleep(requestTimeout / 2)
		second := p.answerer.Child()
		if second.LocalSPI == old.LocalSPI {
			t.Fatal("the answering end installed nothing for the asking end's rekey")
		}
		if err := p.answerer.RekeyChild(); err == nil {
			t.Error("the answering end's rekey went out while the replaced Child SA stood")
		}
		var released, third time.Duration
		most := 0
		for time.Since(began) < 4*time.Minute {
			for _, plane := range []*outboundPlane{p.askerPlane, p.answererPlane} {
				plane.mu.Lock()
				most = max(most, len(plane.in))
				plane.mu.Unlock()
			}
			if released == 0 && p.answerer.retiringChild().LocalSPI == 0 {
				released = time.Since(began)
			}
			if third == 0 && p.answerer.Child().LocalSPI != second.LocalSPI {
				third = time.Since(began)
			}
			time.Sleep(poll)
		}
		select {
		case err := <-rekeyed:
			if err != nil {
				t.Errorf("the asking end's rekey ended with %v", err)
			}
		default:
			t.Fatal("the asking end's rekey did not end")
		}
		exchanges.happened(t)
		t.Logf("the answering end let go of the replaced Child SA %v behind the asking end's first send and held a third one from %v on, with at most %d at an end", released, third, most)
		if third < released || third > released+DefaultRetryFirst+shortGap || most > 3 {
			t.Errorf("a third Child SA stood from %v on with the replaced one gone at %v and %d at an end, want it at most %v later and at most 3", third, released, most, DefaultRetryFirst+shortGap)
		}
		p.keepsAPair(t, ended(), 0)
	})(t)
}

// a peer that never deletes the Child SA it replaced rekeys its IKE SA the default margin before the lifetime, and doubles its retries as this end does
// the delays are drawn so that its last refusal comes just inside the wait for the Delete and the longest delay follows, and the IKE SA is rekeyed before it ends
func TestPeerThatNeverDeletesRekeysItsIKESAInTime(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		const (
			poll     = 10 * time.Millisecond
			lifetime = 3 * time.Hour
			// longDraw is the bound of the draw from the fifth delay, 80 seconds, and drawn what it takes off, so the sixth refusal comes 119 seconds behind the first
			longDraw = 40 * time.Second
			drawn    = 36 * time.Second
		)
		var due time.Time
		p := dialOutbound(t, outboundCase{askerIsInitiator: true, delay: outboundDelay, seed: func(asker, _ *Session) {
			due = time.Now().Add(2 * flowSettle)
			asker.timing.IKERekeyInterval, asker.timing.RekeyMargin, asker.timing.RekeyJitter = lifetime, DefaultRekeyMargin, 0
			asker.current.established = due.Add(DefaultRekeyMargin - lifetime)
			asker.rekeyJitterSource = func(bound time.Duration) (time.Duration, error) {
				if bound == longDraw {
					return drawn, nil
				}
				return 0, nil
			}
		}})
		ended := p.watchEnd()
		old, first := p.asker.Child(), p.asker.currentContext()
		answer, err := p.asker.request(CREATE_CHILD_SA, keepingRequest(p.answerer.Child()))
		if err != nil || findType(answer, PayloadSA) == nil {
			t.Fatalf("the peer's rekey drew %v (%v), want a Child SA", answer, err)
		}
		// the peer takes the new SA and lets go of the old one without a Delete
		made := p.answerer.Child()
		if err := p.asker.replaceChild(ChildSA{EncrID: made.EncrID, EncrKeyBits: made.EncrKeyBits, LocalSPI: made.RemoteSPI, RemoteSPI: made.LocalSPI}, kexEntry{}); err != nil {
			t.Fatal(err)
		}
		if err := p.asker.retireChild(old.RemoteSPI); err != nil {
			t.Fatal(err)
		}
		for p.asker.currentContext() == first && ended() == 0 && time.Since(due) < 2*DefaultRekeyMargin {
			time.Sleep(poll)
		}
		taken := time.Since(due)
		time.Sleep(time.Minute)
		if over := ended(); over != 0 {
			t.Fatalf("row %s ended=%.3f", t.Name(), over.Seconds())
		}
		t.Logf("row %s refused=%.3f", t.Name(), taken.Seconds())
		if taken >= DefaultRekeyMargin {
			t.Errorf("the peer's IKE SA was rekeyed %v past the first try, want it within the margin of %v", taken, DefaultRekeyMargin)
		}
	})(t)
}
