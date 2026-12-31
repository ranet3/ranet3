// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"context"
	"fmt"
	"log/slog"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"ranet3.com/pkgs/ranet3/internal/bubble"
	"ranet3.com/pkgs/ranet3/internal/logtest"
)

const (
	// leftOutWait is how long the answering end waits for the Delete of a replaced Child SA that its lists leave out or whose replacement has another cipher
	leftOutWait = 30 * time.Second
	// sixthSend is when a request goes out again whose first five exchanges failed
	sixthSend = 62 * time.Second
)

// forcedLate is how long after a reload the answering end starts the rekey the lists force, past leftOutWait for a reload 10 seconds into the asking end's
// its Delete of the replaced SA is answered by then, since a rekey that waits on requestMu for that answer holds the bubble's clock still
const forcedLate = 25 * time.Second

// reloadLists is the lists of a node that runs ciphers for ESP and, where hybrid, p384+mlkem1024 alone for the IKE SA
func reloadLists(t *testing.T, hybrid, required bool, ciphers ...string) Suites {
	t.Helper()
	c := Crypto{ESP: ESPSuites{Cipher: ciphers}}
	if hybrid {
		c.IKE.Kex = []string{"p384+mlkem1024"}
	}
	if required {
		c.IKE.PQ.Kex = pqRequired
	}
	return suitesOf(t, c)
}

// reloadedPair is an outboundPair whose ends each read lists the test changes
type reloadedPair struct {
	*outboundPair
	askerLists, answererLists *atomic.Pointer[Suites]
}

// dialReloaded dials two ends under lists, whose IKE SA is then rekeyed to its hybrid where hybrid, and their Child SA under that IKE SA where child
// the exchanges fail from its return on, with the flows running
func dialReloaded(t *testing.T, hybrid, child bool, lists Suites, exchanges *failedRekey, seed func(asker, answerer *Session)) *reloadedPair {
	t.Helper()
	r := &reloadedPair{askerLists: new(atomic.Pointer[Suites]), answererLists: new(atomic.Pointer[Suites])}
	r.askerLists.Store(&lists)
	r.answererLists.Store(&lists)
	var armed atomic.Bool
	r.outboundPair = dialOutbound(t, outboundCase{askerIsInitiator: true, delay: outboundDelay, lose: func(fromAsker bool, h *Header) bool {
		return armed.Load() && exchanges.drop(fromAsker, h)
	}, seed: func(asker, answerer *Session) {
		asker.suites = func() Suites { return *r.askerLists.Load() }
		answerer.suites = func() Suites { return *r.answererLists.Load() }
		asker.timing.RekeyJitter, answerer.timing.RekeyJitter = 0, forcedLate
		answerer.rekeyJitterSource = func(bound time.Duration) (time.Duration, error) { return bound, nil }
		if seed != nil {
			seed(asker, answerer)
		}
	}})
	if hybrid {
		time.Sleep(2 * minPeerIKERekeyInterval)
		if err := r.asker.RekeyIKE(); err != nil {
			t.Fatal(err)
		}
		if got := r.asker.Suite().IKEKex; got != "p384+mlkem1024" {
			t.Fatalf("the IKE SA runs %s, want p384+mlkem1024", got)
		}
	}
	if child {
		time.Sleep(2 * minPeerChildRekeyInterval)
		if err := r.rekeyChild(t); err != nil {
			t.Fatal(err)
		}
		// past the drain of the SA the handshake made
		time.Sleep(2 * defaultDPDInterval)
	}
	r.carry(true, true)
	time.Sleep(flowSettle)
	armed.Store(true)
	return r
}

// reload has the named ends read lists
func (r *reloadedPair) reload(ends string, lists Suites) {
	if ends != "answering" {
		r.askerLists.Store(&lists)
		r.asker.SuitesChanged()
	}
	if ends != "asking" {
		r.answererLists.Store(&lists)
		r.answerer.SuitesChanged()
	}
}

// watchOld notes how long after this call each end's dataplane takes packets on the Child SA both hold now
func (p *outboundPair) watchOld() func() (asking, answering time.Duration) {
	began := time.Now()
	ends := []struct {
		plane *outboundPlane
		spi   uint32
		last  atomic.Int64
	}{{plane: p.askerPlane, spi: p.asker.Child().LocalSPI}, {plane: p.answererPlane, spi: p.answerer.Child().LocalSPI}}
	p.flows.Go(func() {
		tick := time.NewTicker(flowTick)
		defer tick.Stop()
		for {
			for i := range ends {
				end := &ends[i]
				end.plane.mu.Lock()
				if end.plane.in[end.spi] {
					end.last.Store(int64(time.Since(began)))
				}
				end.plane.mu.Unlock()
			}
			select {
			case <-p.stop:
				return
			case <-tick.C:
			}
		}
	})
	return func() (time.Duration, time.Duration) {
		return time.Duration(ends[0].last.Load()), time.Duration(ends[1].last.Load())
	}
}

// wasted is how long each end's packets came to nothing, unsent for want of an outbound SA or dropped at the other end
func (p *outboundPair) wasted() (asking, answering time.Duration) {
	p.halt()
	span := func(f *espFlow) time.Duration { return time.Duration(f.bare.Load()+f.dropped.Load()) * flowTick }
	return span(&p.toAnswerer), span(&p.toAsker)
}

// throughReload rekeys the Child SA through the lost exchanges and has the named ends read lists after a time of it, or right ahead of it where after is 0, then waits out what the reload brings about
func (r *reloadedPair) throughReload(t *testing.T, after time.Duration, ends string, lists Suites) (ended, oldAsking, oldAnswering time.Duration) {
	t.Helper()
	// settled is far past the rekeys the reload forces and their retries
	const settled = 3 * time.Minute
	over, old := r.watchEnd(), r.watchOld()
	if after == 0 {
		r.reload(ends, lists)
		synctest.Wait()
	}
	rekeyed := make(chan error, 1)
	// an asking end that has reloaded started this rekey itself
	go func() { rekeyed <- r.asker.RekeyChild() }()
	if after > 0 {
		time.Sleep(after)
		r.reload(ends, lists)
	}
	select {
	case err := <-rekeyed:
		if err != nil {
			t.Logf("the Child SA rekey ended with %v", err)
		}
	case <-time.After(busyRequestBudget):
		t.Fatal("the Child SA rekey did not end")
	}
	if over() == 0 {
		time.Sleep(settled)
	}
	oldAsking, oldAnswering = old()
	return over(), oldAsking, oldAnswering
}

// a reload leaves the Child SA's cipher out ahead of its rekey or during it, and the answers to the rekey are lost
// the answering end tells by its own lists, or by the cipher of the replacement, that the SA is left out, and lets go of it leftOutWait past the rekey, or at the reload where that comes later, and neither end loses packets for longer than a round trip or two
// an asking end that reloads during its rekey has offered the old cipher, so nothing tells the answering end, and the SA serves until the answer
// an answering end that alone has reloaded ahead of the rekey refuses the old cipher, the one offered, so nothing replaces the SA until its own rekey behind the refused one, and the SA serves until then
func TestReloadLeavesOutTheChildSAOfALostRekey(t *testing.T) {
	// drained is the drain of the replaced SA and the session's next wake behind it
	const drained = childRetireDelay + defaultDPDInterval
	for _, hybrid := range []bool{false, true} {
		for _, ends := range []string{"answering", "asking", "both"} {
			for _, after := range []time.Duration{0, 10 * time.Second, time.Minute} {
				t.Run(fmt.Sprintf("hybrid=%t/ends=%s/after=%v", hybrid, ends, after), bubble.Run(func(t *testing.T) {
					lines := recordLines(t)
					exchanges := &failedRekey{failed: 5, loss: lostAnswers}
					r := dialReloaded(t, hybrid, hybrid, reloadLists(t, hybrid, false, "aes256gcm", "aes128gcm"), exchanges, nil)
					if got := r.asker.Suite().ESP(); got != "aes256gcm" {
						t.Fatalf("the Child SA is of %s, want aes256gcm", got)
					}
					ended, oldAsking, oldAnswering := r.throughReload(t, after, ends, reloadLists(t, hybrid, false, "aes128gcm"))
					if ended != 0 {
						t.Fatalf("row %s ended=%.3f", t.Name(), ended.Seconds())
					}
					exchanges.happened(t)
					asking, answering := r.wasted()
					t.Logf("row %s asking=%.3f answering=%.3f old_asking=%.3f old_answering=%.3f", t.Name(), asking.Seconds(), answering.Seconds(), oldAsking.Seconds(), oldAnswering.Seconds())
					told := ends == "both" || ends == "asking" == (after == 0)
					lost, untilAsking, untilAnswering := 2*roundTrips, max(after, leftOutWait)+4*outboundDelay, max(after, leftOutWait)+drained+4*outboundDelay
					if !told {
						until := sixthSend + DefaultRetryFirst + drained
						lost, untilAsking, untilAnswering = 0, until, until
					}
					if asking > lost || answering > lost {
						t.Errorf("what the asking end sends was lost for %v and what the answering end sends for %v, want at most %v", asking, answering, lost)
					}
					if oldAsking > untilAsking || oldAnswering > untilAnswering {
						t.Errorf("the asking end took packets on the left out SA for %v and the answering end for %v, want at most %v and %v", oldAsking, oldAnswering, untilAsking, untilAnswering)
					}
					if asked, answered := r.asker.Suite().ESP(), r.answerer.Suite().ESP(); asked != "aes128gcm" || answered != "aes128gcm" {
						t.Errorf("the ends run %s and %s behind the reload, want aes128gcm", asked, answered)
					}
					waited := lines.said(slog.LevelWarn, "ike deleting a replaced Child SA the peer never deleted", "after")
					if want := max(after, leftOutWait); told && (len(waited) != 1 || (waited[0].Duration()-want).Abs() > 2*outboundDelay) {
						t.Errorf("the answering end told of its Delete after %v, want one line after %v", waited, want)
					} else if !told && len(waited) != 0 {
						t.Errorf("the answering end told of a Delete after %v, want none ahead of the asking end's", waited)
					}
					if differ := r.holdsOnePair(); differ != "" {
						t.Error(differ)
					}
				}))
			}
		}
	}
}

// a reload leaves the cipher out ten seconds into a rekey whose requests are lost, so the answering end has no replacement, and the Child SA serves until one stands
func TestReloadLeavesOutTheChildSAOfALostRequest(t *testing.T) {
	for _, failed := range []int{5, 6} {
		t.Run(fmt.Sprintf("failed=%d", failed), bubble.Run(func(t *testing.T) {
			exchanges := &failedRekey{failed: failed, loss: lostRequests}
			r := dialReloaded(t, false, false, reloadLists(t, false, false, "aes256gcm", "aes128gcm"), exchanges, nil)
			ended, oldAsking, oldAnswering := r.throughReload(t, 10*time.Second, "asking", reloadLists(t, false, false, "aes128gcm"))
			exchanges.happened(t)
			r.keptThroughout(t, ended, fmt.Sprintf(" old_asking=%.3f old_answering=%.3f", oldAsking.Seconds(), oldAnswering.Seconds()))
		}))
	}
}

// both ends reload ten seconds into the rekeys they began at the same moment, so each refuses the other's, and the first five refusals are lost
// no list takes the Child SA from an end whose rekey is refused, and the retries wait out their delays
func TestRefusedRekeyOfALeftOutChildSAIsTriedAgain(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		tries := countTries(t)
		defer tries.unpark()
		exchanges := &failedRekey{failed: 5, loss: lostAnswers, other: &failedRekey{failed: 5, loss: lostAnswers}}
		// the answering end draws the shortest retry delays and the asking end the longest, so they do not cross again
		r := dialReloaded(t, false, false, reloadLists(t, false, false, "aes256gcm", "aes128gcm"), exchanges, func(asker, _ *Session) { asker.rekeyJitterSource = unjittered })
		over := r.watchEnd()
		for _, end := range []*Session{r.asker, r.answerer} {
			go func() { _ = end.RekeyChild() }()
		}
		time.Sleep(10 * time.Second)
		r.reload("both", reloadLists(t, false, false, "aes128gcm"))
		time.Sleep(3 * time.Minute)
		tries.within(t)
		exchanges.happened(t)
		exchanges.other.happened(t)
		r.keptThroughout(t, over(), "")
	})(t)
}

// the two ends' lists have no cipher in common for a time, and the first five refusals of the asking end's rekey are lost
// the rekey waits out its retry delays, and the retry behind the other end's reload is answered
func TestRekeyRefusedForWantOfACommonCipherIsTriedAgain(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		tries := countTries(t)
		defer tries.unpark()
		exchanges := &failedRekey{failed: 5, loss: lostAnswers}
		r := dialReloaded(t, false, false, reloadLists(t, false, false, "aes256gcm", "aes128gcm"), exchanges, func(asker, _ *Session) { asker.rekeyJitterSource = unjittered })
		over := r.watchEnd()
		r.reload("answering", reloadLists(t, false, false, "aes256gcm"))
		r.reload("asking", reloadLists(t, false, false, "aes128gcm"))
		// between the first retry and the second, which waits twice as long
		time.Sleep(sixthSend + 2*DefaultRetryFirst)
		r.reload("answering", reloadLists(t, false, false, "aes128gcm"))
		time.Sleep(time.Minute)
		tries.within(t)
		exchanges.happened(t)
		r.keptThroughout(t, over(), "")
	})(t)
}

// keptThroughout fails t where the session ended, where an end's packets were lost at all, and where the ends do not hold one Child SA of the cipher both lists hold
func (r *reloadedPair) keptThroughout(t *testing.T, ended time.Duration, more string) {
	t.Helper()
	if ended != 0 {
		t.Fatalf("row %s ended=%.3f", t.Name(), ended.Seconds())
	}
	asking, answering := r.wasted()
	t.Logf("row %s asking=%.3f answering=%.3f%s", t.Name(), asking.Seconds(), answering.Seconds(), more)
	if asking != 0 || answering != 0 {
		t.Errorf("what the asking end sends was lost for %v and what the answering end sends for %v, want no loss", asking, answering)
	}
	if asked, answered := r.asker.Suite().ESP(), r.answerer.Suite().ESP(); asked != "aes128gcm" || answered != "aes128gcm" {
		t.Errorf("the ends run %s and %s behind the reload, want aes128gcm", asked, answered)
	}
	if differ := r.holdsOnePair(); differ != "" {
		t.Error(differ)
	}
}

// mostTries is far past the rekeys the two sessions of these tests start in their three minutes
const mostTries = 20

// countedTries counts the rekeys the sessions' schedules start and parks a session at each past mostTries
// a session that starts them without a pause would hold the bubble's clock still, and parked it leaves the test a count
type countedTries struct {
	lineRecorder
	tries    atomic.Int32
	released chan struct{}
}

// countTries makes a new countedTries the default until the test ends, which unparks it ahead of the sessions' close
func countTries(t *testing.T) *countedTries {
	t.Helper()
	c := &countedTries{released: make(chan struct{})}
	logtest.SetDefault(t, slog.New(c))
	return c
}

func (c *countedTries) unpark() { close(c.released) }

func (c *countedTries) Handle(ctx context.Context, r slog.Record) error {
	if r.Message == "ike scheduled rekey starting" && c.tries.Add(1) > mostTries {
		<-c.released
	}
	return c.lineRecorder.Handle(ctx, r)
}
func (c *countedTries) WithAttrs([]slog.Attr) slog.Handler { return c }
func (c *countedTries) WithGroup(string) slog.Handler      { return c }

func (c *countedTries) within(t *testing.T) {
	t.Helper()
	tries := c.tries.Load()
	t.Logf("the two sessions started %d rekeys by their schedules", tries)
	if tries > mostTries {
		t.Errorf("the two sessions started %d rekeys and were parked there, want at most %d", tries, mostTries)
	}
}

// a reload that takes one cipher more refuses nothing, so the Child SA serves until its rekey is through
func TestReloadThatRefusesNothingKeepsTheChildSAOfALostRekey(t *testing.T) {
	for _, hybrid := range []bool{false, true} {
		for _, after := range []time.Duration{10 * time.Second, time.Minute} {
			t.Run(fmt.Sprintf("hybrid=%t/after=%v", hybrid, after), bubble.Run(func(t *testing.T) {
				exchanges := &failedRekey{failed: 5, loss: lostAnswers}
				r := dialReloaded(t, hybrid, hybrid, reloadLists(t, hybrid, false, "aes256gcm"), exchanges, nil)
				ended, oldAsking, oldAnswering := r.throughReload(t, after, "both", reloadLists(t, hybrid, false, "aes256gcm", "aes128gcm"))
				if ended != 0 {
					t.Fatalf("row %s ended=%.3f", t.Name(), ended.Seconds())
				}
				exchanges.happened(t)
				asking, answering := r.wasted()
				t.Logf("row %s asking=%.3f answering=%.3f old_asking=%.3f old_answering=%.3f", t.Name(), asking.Seconds(), answering.Seconds(), oldAsking.Seconds(), oldAnswering.Seconds())
				if asking != 0 || answering != 0 {
					t.Errorf("what the asking end sends was lost for %v and what the answering end sends for %v, want no loss", asking, answering)
				}
				if differ := r.holdsOnePair(); differ != "" {
					t.Error(differ)
				}
			}))
		}
	}
}

// a reload to cap.crypto ike pq required while the answers to a rekey are lost, with the IKE SA a listed hybrid
// a replaced Child SA a classical IKE SA keyed ends the session of the end that answered the rekey, and one the hybrid keyed is kept
// the end that asked waits on requestMu to delete its IKE SA while the rekey is open, which holds the bubble's clock still, so it has no row
func TestReloadToPQRequiredDuringALostRekey(t *testing.T) {
	for _, row := range []struct {
		// child is whether the hybrid keyed the replaced Child SA too
		child bool
		ends  string
	}{{false, "answering"}, {true, "both"}} {
		for _, after := range []time.Duration{10 * time.Second, time.Minute} {
			t.Run(fmt.Sprintf("child=%t/ends=%s/after=%v", row.child, row.ends, after), bubble.Run(func(t *testing.T) {
				exchanges := &failedRekey{failed: 5, loss: lostAnswers}
				r := dialReloaded(t, true, row.child, reloadLists(t, true, false, "aes256gcm"), exchanges, nil)
				ended, oldAsking, oldAnswering := r.throughReload(t, after, row.ends, reloadLists(t, true, true, "aes256gcm"))
				if ended != 0 {
					t.Logf("row %s ended=%.3f", t.Name(), ended.Seconds())
					if row.child {
						t.Error("the session ended with every SA keyed by the listed hybrid")
					}
					return
				}
				asking, answering := r.wasted()
				t.Logf("row %s asking=%.3f answering=%.3f old_asking=%.3f old_answering=%.3f", t.Name(), asking.Seconds(), answering.Seconds(), oldAsking.Seconds(), oldAnswering.Seconds())
				if !row.child {
					t.Error("the session lives on with the replaced Child SA keyed by a classical IKE SA")
				} else if asking != 0 || answering != 0 {
					t.Errorf("what the asking end sends was lost for %v and what the answering end sends for %v, want no loss", asking, answering)
				}
			}))
		}
	}
}
