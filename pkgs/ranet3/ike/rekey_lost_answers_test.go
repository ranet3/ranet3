// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"ranet3.com/pkgs/ranet3/internal/bubble"
)

const (
	// shortGap is the longest an end's packets may be lost for want of a Child SA both ends hold in a rekey whose exchanges fail, far past the round trips of the relay
	shortGap = time.Second
	// roundTrips is the longest a send of the request and the answer to it take
	roundTrips = 4 * outboundDelay
	// maxFailedExchanges is the most exchanges in a row these tests fail, whose next send comes 158 seconds after the first
	maxFailedExchanges = 8
	// rekeyRestarts is how many times the request of one rekey may start its schedule over
	rekeyRestarts = 1
)

// exchangeLoss names the messages the relay loses of the exchanges that fail
type exchangeLoss string

const (
	lostAnswers exchangeLoss = "answers"
	// lostRepeats is the first exchange's answer and then each repeat of the request
	lostRepeats exchangeLoss = "repeats"
	// lostRequest is the first request and then each answer
	lostRequest exchangeLoss = "first request"
	// lostRequests is each request, so the other end learns nothing of the rekey
	lostRequests exchangeLoss = "requests"
)

// failedRekey loses the first failed CREATE_CHILD_SA exchanges of the end that asks, one message of each
type failedRekey struct {
	failed            int
	loss              exchangeLoss
	requests, answers int
	lost              atomic.Int32
	mu                sync.Mutex
	// sent is when each request came to the relay
	sent []time.Time
	// other loses the exchanges the answering end starts itself, where set
	other *failedRekey
}

// repeats is when each request came to the relay, counted from the first
func (r *failedRekey) repeats() []time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()
	at := make([]time.Duration, len(r.sent))
	for i, sent := range r.sent {
		at[i] = sent.Sub(r.sent[0])
	}
	return at
}

// restarted is how many of sends started the schedule of their request over, and fails t for a send that came later than the schedule has it
func restarted(t *testing.T, sends []time.Duration) (restarts int) {
	t.Helper()
	var times []string
	attempt := 1
	for i, at := range sends {
		times = append(times, fmt.Sprintf("%.3f", at.Seconds()))
		if i == 0 {
			continue
		}
		switch waited, scheduled := at-sends[i-1], retransmitDelay(requestTimeout, attempt); {
		case waited == scheduled:
			attempt++
		case waited < scheduled:
			restarts, attempt = restarts+1, 1
		default:
			t.Errorf("send %d waited %v, want %v", i+1, waited, scheduled)
		}
	}
	t.Logf("row %s sends=%s", t.Name(), strings.Join(times, ","))
	return restarts
}

func (r *failedRekey) drop(fromAsker bool, h *Header) bool {
	if h.ExchangeType != CREATE_CHILD_SA {
		return false
	}
	// a request and the answer to it belong to the end that asked
	if fromAsker == h.IsResponse() {
		return r.other != nil && r.other.drop(!fromAsker, h)
	}
	drop := false
	if fromAsker {
		r.mu.Lock()
		r.sent = append(r.sent, time.Now())
		r.mu.Unlock()
		r.requests++
		drop = r.loss == lostRequest && r.requests == 1 || (r.loss == lostRepeats && r.requests > 1 || r.loss == lostRequests) && r.requests <= r.failed
	} else {
		r.answers++
		switch r.loss {
		case lostAnswers:
			drop = r.answers <= r.failed
		case lostRepeats:
			drop = r.answers == 1
		case lostRequest:
			drop = r.answers < r.failed
		}
	}
	if drop {
		r.lost.Add(1)
	}
	return drop
}

// happened fails t where the relay lost another count of exchanges than the row names
func (r *failedRekey) happened(t *testing.T) {
	t.Helper()
	if lost := int(r.lost.Load()); lost != r.failed {
		t.Errorf("the relay lost %d exchanges, want %d", lost, r.failed)
	}
}

// without is how long the plane had no outbound SA until now
func (p *outboundPlane) without() (total time.Duration) {
	var since time.Time
	for _, move := range p.recorded() {
		switch {
		case move.to == 0:
			since = move.at
		case !since.IsZero():
			total, since = total+move.at.Sub(since), time.Time{}
		}
	}
	if !since.IsZero() {
		total += time.Since(since)
	}
	return total
}

// unopened is how long from sent on Child SAs that to had not installed when the packets landed, a delay after they left
func unopened(from, to *outboundPlane, delay time.Duration) (total time.Duration) {
	moves := from.recorded()
	for i, move := range moves {
		if move.to == 0 {
			continue
		}
		until := time.Now()
		if i+1 < len(moves) {
			until = moves[i+1].at
		}
		if at, ok := to.installedAt(move.to); ok && at.Before(until) {
			until = at
		}
		total += max(0, until.Sub(move.at)-delay)
	}
	return total
}

// watchEnd notes when either end's session ends, and what it returns tells how long after this call that was, 0 while both live
func (p *outboundPair) watchEnd() func() time.Duration {
	began := time.Now()
	var after atomic.Int64
	p.flows.Go(func() {
		select {
		case <-p.asker.Mux().Done():
		case <-p.answerer.Mux().Done():
		case <-p.stop:
			return
		}
		after.Store(int64(time.Since(began)))
	})
	return func() time.Duration {
		synctest.Wait()
		return time.Duration(after.Load())
	}
}

// rekeyThroughLoss runs the asking end's Child SA rekey to its end, however many of its sends fail
func (p *outboundPair) rekeyThroughLoss(t *testing.T) {
	t.Helper()
	ended := make(chan error, 1)
	go func() { ended <- p.asker.RekeyChild() }()
	select {
	case err := <-ended:
		if err != nil {
			t.Errorf("the Child SA rekey ended with %v", err)
		}
	case <-time.After(busyRequestBudget):
		t.Fatal("the Child SA rekey did not end")
	}
}

// holdsOnePair reports how the two ends' Child SAs differ, empty where both hold the same one
func (p *outboundPair) holdsOnePair() string {
	asked, answered := p.asker.Child(), p.answerer.Child()
	if asked.LocalSPI != 0 && asked.LocalSPI == answered.RemoteSPI && asked.RemoteSPI == answered.LocalSPI {
		return ""
	}
	return fmt.Sprintf("the asking end holds %08x/%08x and the answering end %08x/%08x, want one Child SA both hold", asked.LocalSPI, asked.RemoteSPI, answered.LocalSPI, answered.RemoteSPI)
}

// keepsAPair fails t where the session ended, for each end whose packets were lost for longer than bound, and where the ends do not hold one Child SA
// the answering end is never without an outbound SA, and what it sends is lost from its move to the new SA until the asking end installs that
// a bound of 0 holds each packet to have been opened
func (p *outboundPair) keepsAPair(t *testing.T, ended, bound time.Duration) {
	t.Helper()
	if ended != 0 {
		t.Errorf("row %s ended=%.3f", t.Name(), ended.Seconds())
		return
	}
	p.halt()
	var lost [2]time.Duration
	for i, end := range []struct {
		name     string
		from, to *outboundPlane
		flow     *espFlow
	}{{"asking", p.askerPlane, p.answererPlane, &p.toAnswerer}, {"answering", p.answererPlane, p.askerPlane, &p.toAsker}} {
		early := unopened(end.from, end.to, p.delay)
		lost[i] = end.from.without() + early
		if lost[i] > bound {
			t.Errorf("what the %s end sends was lost for %v, want at most %v", end.name, lost[i], bound)
		}
		// a packet dropped at any other time names an SA the other end removed, where only the packets on their way at that moment are to be lost
		if dropped := time.Duration(end.flow.dropped.Load()) * flowTick; dropped > early+p.delay+2*flowTick {
			t.Errorf("the packets of the %s end the other end dropped span %v, and only %v came before their SA was installed", end.name, dropped, early)
		}
	}
	t.Logf("row %s asking=%.3f answering=%.3f", t.Name(), lost[0].Seconds(), lost[1].Seconds())
	if bound == 0 {
		for _, packets := range p.losses() {
			t.Error(packets)
		}
	}
	if differ := p.holdsOnePair(); differ != "" {
		t.Error(differ)
	}
}

// RFC 7296 section 2.8: "When rekeying an SA, the responder continues to send traffic on the old SA until one of those events occurs."
// a Child SA rekey whose exchanges fail in a row loses neither end's packets, whichever end asks and whatever of the exchanges is lost
func TestChildSARekeyKeepsAPairThroughLostExchanges(t *testing.T) {
	for failed := 1; failed <= maxFailedExchanges; failed++ {
		// the wait for the peer's Delete outlasts the send that follows six failures, and the Delete itself brings the send that follows seven
		bound := time.Duration(0)
		switch failed {
		case 7:
			bound = roundTrips
		case 8:
			bound = requestTimeout + roundTrips
		}
		for _, askerIsInitiator := range []bool{true, false} {
			for _, loss := range []exchangeLoss{lostAnswers, lostRepeats, lostRequest} {
				t.Run(fmt.Sprintf("failed=%d/initiator=%t/%s", failed, askerIsInitiator, loss), bubble.Run(func(t *testing.T) {
					exchanges := &failedRekey{failed: failed, loss: loss}
					p := dialOutbound(t, outboundCase{askerIsInitiator: askerIsInitiator, delay: outboundDelay, lose: exchanges.drop})
					p.carry(true, true)
					time.Sleep(flowSettle)
					ended := p.watchEnd()
					p.rekeyThroughLoss(t)
					exchanges.happened(t)
					p.keepsAPair(t, ended(), bound)
				}))
			}
		}
	}
}

// every answer is lost until a moment, however often the request is repeated before it, while the answering end's own requests arrive
func TestChildSARekeyKeepsAPairWhileAnswersFailForATime(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		const until = 94500 * time.Millisecond
		var first time.Time
		p := dialOutbound(t, outboundCase{askerIsInitiator: true, delay: outboundDelay, lose: func(fromAsker bool, h *Header) bool {
			if h.ExchangeType != CREATE_CHILD_SA || fromAsker == h.IsResponse() {
				return false
			}
			if fromAsker && first.IsZero() {
				first = time.Now()
			}
			return !fromAsker && time.Since(first) < until
		}})
		p.carry(true, true)
		time.Sleep(flowSettle)
		ended := p.watchEnd()
		p.rekeyThroughLoss(t)
		p.keepsAPair(t, ended(), roundTrips)
	})(t)
}

// the answering end's Delete of the replaced SA arrives and none of its liveness checks does, so once the asking end has no Child SA it hears nothing more
func TestChildSARekeyKeepsTheSessionWhereNoLivenessCheckArrives(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		exchanges := &failedRekey{failed: 5, loss: lostAnswers}
		var deleteID uint32
		seen := false
		p := dialOutbound(t, outboundCase{askerIsInitiator: true, delay: outboundDelay, lose: func(fromAsker bool, h *Header) bool {
			if h.ExchangeType != INFORMATIONAL || fromAsker || h.IsResponse() {
				return exchanges.drop(fromAsker, h)
			}
			if !seen {
				deleteID, seen = h.MessageID, true
			}
			return h.MessageID != deleteID
		}})
		p.carry(true, true)
		time.Sleep(flowSettle)
		ended := p.watchEnd()
		p.rekeyThroughLoss(t)
		exchanges.happened(t)
		p.keepsAPair(t, ended(), 0)
	})(t)
}

// the answering end's own Delete of the replaced SA comes late or twice, and neither loses an end's packets
// the exchanges fail until long past that Delete, and a row whose Delete the relay did not treat as it names fails
func TestLatePeerDeleteOfTheReplacedChildSA(t *testing.T) {
	for _, row := range []struct {
		name string
		// lostDeletes and lostDeleteAnswers are how many sends of the answering end's Delete, and of the answer to it, the relay loses
		lostDeletes, lostDeleteAnswers int
	}{{"at once", 0, 0}, {"second send", 1, 0}, {"third send", 2, 0}, {"answer lost", 0, 1}} {
		t.Run(row.name, bubble.Run(func(t *testing.T) {
			exchanges := &failedRekey{failed: maxFailedExchanges, loss: lostAnswers}
			var deleteID uint32
			seen := false
			var deletes, answers atomic.Int32
			p := dialOutbound(t, outboundCase{askerIsInitiator: true, delay: outboundDelay, lose: func(fromAsker bool, h *Header) bool {
				if h.ExchangeType != INFORMATIONAL {
					return exchanges.drop(fromAsker, h)
				}
				// ESP flows both ways until the Delete, so no liveness check of the answering end's comes ahead of it
				if !fromAsker && !h.IsResponse() && !seen {
					deleteID, seen = h.MessageID, true
				}
				switch {
				case !seen || h.MessageID != deleteID || fromAsker != h.IsResponse():
					return false
				case fromAsker:
					return int(answers.Add(1)) <= row.lostDeleteAnswers
				}
				return int(deletes.Add(1)) <= row.lostDeletes
			}})
			p.carry(true, true)
			time.Sleep(flowSettle)
			ended := p.watchEnd()
			p.rekeyThroughLoss(t)
			exchanges.happened(t)
			if sent, answered := int(deletes.Load()), int(answers.Load()); sent != row.lostDeletes+row.lostDeleteAnswers+1 || answered != row.lostDeleteAnswers+1 {
				t.Errorf("the answering end sent its Delete %d times and drew %d answers, want %d and %d", sent, answered, row.lostDeletes+row.lostDeleteAnswers+1, row.lostDeleteAnswers+1)
			}
			// the ends share a Child SA again at the second send the Delete brings, and each lost Delete puts that off by its own wait
			p.keepsAPair(t, ended(), time.Duration(1+row.lostDeletes)*requestTimeout+roundTrips)
		}))
	}
}

// both ends rekey the Child SA, at once or the answering end while the asking end's request is open, and the first exchanges of either end fail
// each end's rekey may fail, and its schedule's retry then replaces the SA, which loses neither end's packets
func TestBothEndsRekeyingThroughLostExchangesKeepAPair(t *testing.T) {
	// settled is far past the retry of a rekey this end refused or could not send, and the failed exchanges of that retry
	const settled = 3 * time.Minute
	for _, row := range []struct {
		after  time.Duration
		failed int
	}{{0, 5}, {10 * time.Second, 5}, {40 * time.Second, 5}, {130 * time.Second, 8}} {
		t.Run(fmt.Sprintf("after=%v/failed=%d", row.after, row.failed), bubble.Run(func(t *testing.T) {
			fromAsker, fromAnswerer := &failedRekey{failed: row.failed, loss: lostAnswers}, &failedRekey{failed: 5, loss: lostAnswers}
			fromAsker.other = fromAnswerer
			p := dialOutbound(t, outboundCase{askerIsInitiator: true, delay: outboundDelay, lose: fromAsker.drop})
			p.carry(true, true)
			time.Sleep(flowSettle)
			ended := p.watchEnd()
			var rekeys sync.WaitGroup
			var asked, answered error
			rekeys.Go(func() { asked = p.asker.RekeyChild() })
			time.Sleep(row.after)
			rekeys.Go(func() { answered = p.answerer.RekeyChild() })
			rekeys.Wait()
			t.Logf("the asking end's rekey ended with %v and the answering end's with %v", asked, answered)
			if ended() == 0 {
				time.Sleep(settled)
			}
			if ended() == 0 {
				fromAsker.happened(t)
				fromAnswerer.happened(t)
			}
			bound := roundTrips
			if row.failed == maxFailedExchanges {
				bound += requestTimeout
			}
			p.keepsAPair(t, ended(), bound)
		}))
	}
}

// the replaced SA reaches its lifetime before the answering end's Delete of it would come or the rekey ends, as with a margin shorter than the wait for the peer's Delete
// the lifetime moves no send, and the next one is the first whose answer arrives
func TestReplacedChildSAPastItsLifetimeInALostRekey(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		const left, lifetime = 60 * time.Second, time.Hour
		age := func(s *Session) {
			s.timing.ChildRekeyInterval, s.timing.RekeyMargin, s.timing.RekeyJitter = lifetime, 0, 0
			s.childEstablished = time.Now().Add(flowSettle + left - lifetime)
		}
		exchanges := &failedRekey{failed: 5, loss: lostAnswers}
		p := dialOutbound(t, outboundCase{askerIsInitiator: true, delay: outboundDelay, lose: exchanges.drop, seed: func(asker, answerer *Session) {
			age(asker)
			age(answerer)
		}})
		p.carry(true, true)
		time.Sleep(flowSettle)
		ended := p.watchEnd()
		p.rekeyThroughLoss(t)
		exchanges.happened(t)
		if restarts := restarted(t, exchanges.repeats()); restarts != 0 {
			t.Errorf("the request started its schedule over %d times at the lifetime, want none", restarts)
		}
		p.keepsAPair(t, ended(), sixthSend-left+roundTrips)
	})(t)
}

// keepingRequest is the rekey of a peer that keeps the cipher of child, as one whose lists hold it does
func keepingRequest(child ChildSA) []RawPayload {
	request := childRekeyRequest(child.RemoteSPI)
	request[1].Body = EncodeSA([]Proposal{{
		Number: 1, Protocol: ProtoESP, SPI: binary.BigEndian.AppendUint32(nil, 0x90a0b0c0),
		Transforms: []Transform{wireCipher(child), {Type: TransESN, ID: ESN_NO}},
	}})
	return request
}

// a peer rekeys the Child SA and never deletes the replaced one, and until this end deletes it itself the peer's rekeys of the Child SA and of the IKE SA draw TEMPORARY_FAILURE and this end's own rekey goes nowhere
func TestReplacedChildSAThePeerNeverDeletesFreesTheNextRekey(t *testing.T) {
	const (
		poll = 100 * time.Millisecond
		// ownRetry is the retry delay of this end's own rekey, none of whose multiples falls on the end of the wait
		// a rekey that waits on requestMu for the answer to this end's Delete holds the bubble's clock still
		ownRetry = 4500 * time.Millisecond
	)
	// taken reports whether the answering end answers the peer's request with anything but TEMPORARY_FAILURE
	taken := func(t *testing.T, p *outboundPair, request []RawPayload) bool {
		t.Helper()
		answer, err := p.asker.request(CREATE_CHILD_SA, request)
		if err != nil {
			t.Fatal(err)
		}
		return !notified(answer, N_TEMPORARY_FAILURE, nil)
	}
	for _, row := range []struct {
		name string
		// late is how long past the wait the rekey may still be held back, which for this end's own is the retry delay of the one refused last
		late  time.Duration
		rekey func(t *testing.T, p *outboundPair, sent *atomic.Int32) bool
	}{
		{"peer child", 0, func(t *testing.T, p *outboundPair, _ *atomic.Int32) bool {
			return taken(t, p, keepingRequest(p.answerer.Child()))
		}},
		{"peer ike", 0, func(t *testing.T, p *outboundPair, _ *atomic.Int32) bool { return taken(t, p, ikeRekeyRequest(t)) }},
		{"own child", ownRetry, func(_ *testing.T, p *outboundPair, sent *atomic.Int32) bool {
			// refused before its request or while it waits out the retry delay, and the relay tells of one that went out
			_ = p.answerer.RekeyChild()
			return sent.Load() > 0
		}},
	} {
		t.Run(row.name, bubble.Run(func(t *testing.T) {
			var sent atomic.Int32
			p := dialOutbound(t, outboundCase{askerIsInitiator: true, delay: outboundDelay, seed: func(_, answerer *Session) {
				answerer.timing.RekeyRetryInitial, answerer.timing.RekeyRetryMax = ownRetry, ownRetry
				answerer.rekeyJitterSource = unjittered
			}, watch: func(fromAsker bool, h *Header) {
				if !fromAsker && h.ExchangeType == CREATE_CHILD_SA && !h.IsResponse() {
					sent.Add(1)
				}
			}})
			answer, err := p.asker.request(CREATE_CHILD_SA, keepingRequest(p.answerer.Child()))
			if err != nil || findType(answer, PayloadSA) == nil {
				t.Fatalf("the peer's rekey drew %v (%v), want a Child SA", answer, err)
			}
			began := time.Now()
			for !row.rekey(t, p, &sent) {
				if time.Since(began) > busyRequestBudget {
					t.Fatal("the replaced Child SA still holds every rekey back")
				}
				time.Sleep(poll)
			}
			refused := time.Since(began)
			t.Logf("row %s refused=%.3f", t.Name(), refused.Seconds())
			if least, most := retirementDeadline-poll, retirementDeadline+row.late+2*poll; refused < least || refused > most {
				t.Errorf("the next rekey was held back for %v, want %v to %v", refused, least, most)
			}
		}))
	}
}

// a reload to cap.crypto ike pq required finds a classical Child SA a hybrid one replaced, whose Delete the peer never sends
// within the wait for that Delete the session is refused, and past it and the drain it is kept
func TestPQRequiredJudgesAReplacedChildSAThatAwaitsItsDelete(t *testing.T) {
	for _, row := range []struct {
		after   time.Duration
		refused bool
	}{{10 * time.Second, true}, {60 * time.Second, true}, {200 * time.Second, false}} {
		t.Run(row.after.String(), bubble.Run(func(t *testing.T) {
			mux, _ := lifecycleMuxes(t)
			lists := Suites{}
			hybrid := &ikeContext{suite: SASuite{EncrID: ENCR_AES_GCM_16, EncrKeyBits: 256, PRFID: PRF_HMAC_SHA2_384, DHGroup: DH_ECP_384, Addition: ML_KEM_1024}}
			s := &Session{mux: mux, current: hybrid, childRetireDelay: childRetireDelay, suites: func() Suites { return lists }}
			replaced := ChildSA{EncrID: ENCR_AES_GCM_16, EncrKeyBits: 256, LocalSPI: 41, RemoteSPI: 42}
			if err := s.replaceKeyedChild(replaced, kexEntry{group: DH_CURVE25519}, kexEntry{}, false); err != nil {
				t.Fatal(err)
			}
			if err := s.replaceKeyedChild(ChildSA{EncrID: ENCR_AES_GCM_16, EncrKeyBits: 256, LocalSPI: 43, RemoteSPI: 44}, p384WithMLKEM1024, kexEntry{}, false); err != nil {
				t.Fatal(err)
			}
			for range int(row.after / time.Second) {
				time.Sleep(time.Second)
				if child, overdue := s.overdueRetiring(time.Now()); overdue {
					if err := s.retireChild(child.RemoteSPI); err != nil {
						t.Fatal(err)
					}
				}
				if err := s.expireRetiredChildren(time.Now()); err != nil {
					t.Fatal(err)
				}
			}
			lists = requiredLists(t)
			refused := errors.Is(s.PQUnmet(), ErrPQUnmet)
			t.Logf("row %s refused=%t", t.Name(), refused)
			if refused != row.refused {
				t.Errorf("a reload %v after the rekey refused the session: %t, want %t", row.after, refused, row.refused)
			}
		}))
	}
}

// RFC 7296 section 2.4: "To be a good network citizen, retransmission times MUST increase exponentially to avoid flooding the network and making an existing congestion situation worse."
// each send of a rekey's request waits as long as the schedule has it, but for rekeyRestarts of them, each of which starts the schedule over, and the sends stay within those of one request
func TestLostRekeyKeepsItsRepeatsApart(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		exchanges := &failedRekey{failed: maxFailedExchanges, loss: lostAnswers}
		p := dialOutbound(t, outboundCase{askerIsInitiator: true, delay: outboundDelay, lose: exchanges.drop})
		p.carry(true, true)
		time.Sleep(flowSettle)
		p.rekeyThroughLoss(t)
		exchanges.happened(t)
		sends := exchanges.repeats()
		if restarts := restarted(t, sends); restarts > rekeyRestarts {
			t.Errorf("the request started its schedule over %d times, want at most %d", restarts, rekeyRestarts)
		}
		if len(sends) != maxFailedExchanges+1 || len(sends) > maxRetransmitsWhileBusy {
			t.Errorf("the request went out %d times, want %d, within the %d of one request", len(sends), maxFailedExchanges+1, maxRetransmitsWhileBusy)
		}
	})(t)
}

// RFC 7296 section 2.4: "To be a good network citizen, retransmission times MUST increase exponentially to avoid flooding the network and making an existing congestion situation worse."
// while the answers to the asking end's rekey are lost its peer deletes the Child SA, creates one without REKEY_SA and deletes that one too
// the request starts its schedule over at the first of the two Deletes alone
func TestLostRekeyStartsItsScheduleOverOnce(t *testing.T) {
	const (
		// with the restart at first the eighth send comes 40 seconds behind the first one, and its answer is the first to arrive
		failed = 7
		first  = 10 * time.Second
	)
	bubble.Run(func(t *testing.T) {
		exchanges := &failedRekey{failed: failed, loss: lostAnswers}
		p := dialOutbound(t, outboundCase{askerIsInitiator: true, delay: outboundDelay, lose: exchanges.drop})
		ended := p.watchEnd()
		old := p.answerer.Child()
		peerDeletes := func(spi uint32) {
			t.Helper()
			answer, err := p.answerer.request(INFORMATIONAL, []RawPayload{{Type: PayloadD, Body: EncodeDelete(Delete{Protocol: ProtoESP, SPIs: [][]byte{binary.BigEndian.AppendUint32(nil, spi)}})}})
			if err != nil || findType(answer, PayloadD) == nil {
				t.Fatalf("the peer's Delete of %08x drew %v (%v), want a Delete", spi, answer, err)
			}
		}
		rekeyed := make(chan error, 1)
		go func() { rekeyed <- p.asker.RekeyChild() }()
		time.Sleep(first)
		peerDeletes(old.LocalSPI)
		// the second Delete falls between two sends
		time.Sleep(requestTimeout / 2)
		answer, err := p.answerer.request(CREATE_CHILD_SA, keepingRequest(old)[1:])
		if err != nil || findType(answer, PayloadSA) == nil {
			t.Fatalf("the peer's request without REKEY_SA drew %v (%v), want a Child SA", answer, err)
		}
		peerDeletes(p.asker.Child().RemoteSPI)
		select {
		case err := <-rekeyed:
			if err != nil {
				t.Errorf("the Child SA rekey ended with %v", err)
			}
		case <-time.After(busyRequestBudget):
			t.Fatal("the Child SA rekey did not end")
		}
		if over := ended(); over != 0 {
			t.Fatalf("row %s ended=%.3f", t.Name(), over.Seconds())
		}
		exchanges.happened(t)
		if restarts := restarted(t, exchanges.repeats()); restarts != rekeyRestarts {
			t.Errorf("the request started its schedule over %d times, want %d", restarts, rekeyRestarts)
		}
	})(t)
}
