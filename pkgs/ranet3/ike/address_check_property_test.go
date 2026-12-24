// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package ike

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"hegel.dev/go/hegel"

	"ranet3.com/pkgs/ranet3/internal/bubble"
	"ranet3.com/pkgs/ranet3/internal/pbt"
)

// roamingSteps are the events the schedule property draws from, each outright
var roamingSteps = []string{
	"a request", "a copied request", "a request on the replaced IKE SA",
	"an answer", "an answer with TEMPORARY_FAILURE", "a rekey of the peer's", "the Delete of the replaced IKE SA",
	"a Child SA rekey", "an IKE SA rekey", "a probe", "a change of the network",
}

var (
	roamingPlaces = []string{"home", "away", "far", "farther"}
	// roamingWaits are the times that pass after a step, among them the waits between a request's sends and the ends right before them
	roamingWaits = []time.Duration{0, time.Nanosecond, time.Second, 2*time.Second - time.Nanosecond, 2 * time.Second, 4*time.Second - time.Nanosecond,
		4 * time.Second, checkRetry, 8 * time.Second, 20 * time.Second}
)

const (
	// lastMovingSend is how long after its first send a check goes to more than one address
	lastMovingSend = 6 * time.Second
	// roamingAnswers is how often a step is the answer to the request outstanding, from where that request went, in place of the step drawn
	// a check moves the session only within 6 seconds, in which few of the steps drawn alone would answer it
	roamingAnswers = 0.3
	// roamingCrossings is how often a step with a check out that is not its answer is a crossing of two IKE SA rekeys, which needs one out
	roamingCrossings = 0.2
)

// roamingRequest is a request of the session's as its copies reached the peer's places
type roamingRequest struct {
	sighting
	// check marks a check of place, and lone one that nothing took the right to move from
	check, lone bool
	sends       map[time.Duration][]string
	// done marks one the session took an answer to or whose IKE SA went, which was at ended
	done  bool
	ended time.Duration
}

func (q *roamingRequest) end(at time.Duration) { q.done, q.ended = true, at }

// moves reports whether an answer now from place that reports no error moves the session
func (q *roamingRequest) moves(from string, now time.Duration) bool {
	return q.check && q.lone && now-q.at < lastMovingSend && from == q.place
}

// bounded fails the test where q went out more often or to more places than a request may
// a request goes to at most two places at each scheduled send, a check to one at its first, and at most candidateCopies times beside those
func (q *roamingRequest) bounded(t testing.TB) {
	t.Helper()
	scheduled, copies := 0, 0
	for at, places := range q.sends {
		if !onSchedule(at - q.at) {
			copies += len(places)
			continue
		}
		scheduled++
		alone := 2
		if q.check && at == q.at {
			alone = 1
		}
		copies += max(len(places)-alone, 0)
		if q.check && q.lone && at-q.at < lastMovingSend && slices.ContainsFunc(places, func(place string) bool { return place != q.place }) {
			t.Fatalf("the check %v reached %q while it could move the session", q, places)
		}
	}
	most := maxRetransmitsWhileBusy
	if q.header.ExchangeType == INFORMATIONAL && findType(q.inner, PayloadD) == nil {
		most = maxRetransmits + 1
	}
	if scheduled > most || copies > candidateCopies {
		t.Fatalf("%v went out at %d scheduled times and in %d copies beside them, want %d and %d at most: %v", q, scheduled, copies, most, candidateCopies, q.sends)
	}
}

// onSchedule reports whether a request goes out again d after its first send by RFC 7296 section 2.4's growing waits, 2 seconds doubling to 32
func onSchedule(d time.Duration) bool {
	for wait := requestTimeout; d > 0; wait = min(2*wait, requestTimeout<<(maxRetransmits-1)) {
		d -= wait
	}
	return d == 0
}

// roamingModel is a session and its peer as the schedule property expects them
type roamingModel struct {
	*roaming
	// data is the place the session sends its data to
	data string
	// old is the IKE SA the peer's rekey replaced, nil once the peer deleted it
	old *ikeContext
	// named counts the fresh requests from each place the session did not send to, and checked the checks of it
	named, checked map[string]int
	// went is the session's requests in order
	went []*roamingRequest
	// rekeys joins the rekeys of the session's own, rekeying is one under way and ofIKE one of the IKE SA
	rekeys          sync.WaitGroup
	rekeying, ofIKE atomic.Bool
	// moved counts the moves, and crossed the crossings of a rekey of the peer's with one of the session's that waited behind a check
	moved, crossed int
	// doubted says whether the session has a doubt of data open, before is how many requests it had sent as that opened, and doubts counts them
	doubted        bool
	before, doubts int
}

// outstanding is the session's request the peer can still answer, nil for none
func (m *roamingModel) outstanding() *roamingRequest {
	if len(m.went) == 0 || m.went[len(m.went)-1].done {
		return nil
	}
	return m.went[len(m.went)-1]
}

// requestOf is the session's request s is a send of, nil where s is the first
func (m *roamingModel) requestOf(s sighting) *roamingRequest {
	for _, q := range slices.Backward(m.went) {
		if q.sa == s.sa && q.header.MessageID == s.header.MessageID {
			return q
		}
	}
	return nil
}

// look takes what the session sent since the last look, and holds it to its bounds
func (m *roamingModel) look() {
	m.t.Helper()
	synctest.Wait()
	m.mu.Lock()
	seen := m.requests
	m.requests = nil
	m.mu.Unlock()
	slices.SortStableFunc(seen, func(a, b sighting) int { return cmp.Compare(a.at, b.at) })
	for _, s := range seen {
		// the request that opens a doubt can be the peer's rekey, and the liveness check of data then goes right behind its answer, which the peer took only now
		if s.sa == nil && m.doubted && s.place == m.data && s.header.ExchangeType == INFORMATIONAL && s.header.SPIInitiator == m.sa.spiI && s.header.SPIResponder == m.sa.spiR {
			s.sa = m.sa
		}
		if s.sa == nil {
			m.t.Fatalf("the session sent %v on an IKE SA the peer did not hold yet", s)
		}
		q := m.requestOf(s)
		// the Delete of an IKE SA that comes from a new address has the request outstanding there copied to that address before it ends the request
		if q != nil && q.done && s.at != q.ended {
			m.t.Fatalf("the session sent %v again after it ended at %v", s, q.ended)
		}
		if q == nil {
			// a request on an IKE SA the session replaced ends with that SA, and one on the current IKE SA with its answer alone
			if before := m.outstanding(); before != nil && before.sa == m.sa {
				m.t.Fatalf("the session sent %v while %v was outstanding", s, before)
			}
			q = &roamingRequest{sighting: s, check: len(copiedCookies(s.inner)) != 0, sends: make(map[time.Duration][]string)}
			q.lone = q.check
			m.went = append(m.went, q)
			if q.check {
				m.checked[s.place]++
				if m.checked[s.place] > m.named[s.place] {
					m.t.Fatalf("the session checked %s %d times after %d fresh requests from there", s.place, m.checked[s.place], m.named[s.place])
				}
			}
		}
		q.sends[s.at] = append(q.sends[s.at], s.place)
		q.bounded(m.t)
	}
	if got := m.placeOf(m.s.mux.Endpoint().String()); got != m.data {
		m.t.Fatalf("the session sends its data to %s, want %s", got, m.data)
	}
}

// takesRight has the check outstanding, if there is one, move nothing any more
func (m *roamingModel) takesRight() {
	if q := m.outstanding(); q != nil {
		q.lone = false
	}
}

// fresh sends the peer's next request on sa from a place, and returns the session's answer, nil where none came
func (m *roamingModel) fresh(from string, sa *ikeContext, exchange ExchangeType, inner ...RawPayload) []RawPayload {
	m.t.Helper()
	if from != m.data {
		m.named[from]++
	}
	if q := m.outstanding(); q != nil && sa == m.sa && from != q.place {
		m.takesRight()
	}
	if sa == m.sa && from != m.data && !m.doubted && !m.s.follows() {
		m.doubted, m.before = true, len(m.went)
		m.doubts++
	}
	mid := m.mids[sa]
	m.mids[sa]++
	m.last = m.seal(sa, Header{ExchangeType: exchange, MessageID: mid}, inner)
	m.tell(from, m.last)
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, answer := range m.answers {
		if answer.place == from && answer.sa == sa && answer.header.MessageID == mid {
			return answer.inner
		}
	}
	if sa == m.sa {
		m.t.Fatalf("the peer's request %d from %s drew no answer there", mid, from)
	}
	return nil
}

// answered answers the request outstanding from a place, with refused beside its COOKIE2 where the request is no rekey
func (m *roamingModel) answered(from string, refused ...RawPayload) {
	m.t.Helper()
	q := m.outstanding()
	if q == nil {
		return
	}
	now := time.Since(m.began)
	// no check of a new address starts in a doubt, so each request sent since says with its answer that data reaches the peer
	if len(m.went) > m.before {
		m.doubted = false
	}
	switch {
	case q.header.ExchangeType == INFORMATIONAL:
		if len(refused) == 0 && q.moves(from, now) {
			m.data = from
			m.moved++
		}
		if len(refused) != 0 || !q.check || !q.lone || now-q.at >= lastMovingSend || from == q.place {
			q.end(now)
		}
		m.answer(from, q.sighting, refused...)
	case offerOf(m.t, q.inner)[0].Protocol == ProtoIKE:
		answer, p := answerRekey(m.t, q.inner, 0, nil, nil)
		q.end(now)
		m.hold(q.sa, p, false)
		m.reply(from, q.sighting, answer...)
	default:
		q.end(now)
		m.reply(from, q.sighting, acceptChild(m.t, q.inner)...)
	}
}

// rekey starts a rekey of the session's own where none is under way, as Run does
// a second one would wait on a mutex, which holds the bubble's clock
func (m *roamingModel) rekey(run func() error) {
	if m.rekeying.Swap(true) {
		return
	}
	m.rekeys.Go(func() {
		defer m.rekeying.Store(false)
		_ = run()
	})
}

// rekeyIKE starts a rekey of the IKE SA of the session's own where none is under way
func (m *roamingModel) rekeyIKE() {
	if m.old != nil || m.rekeying.Load() {
		return
	}
	m.ofIKE.Store(true)
	m.rekey(func() error {
		defer m.ofIKE.Store(false)
		return m.s.RekeyIKE()
	})
}

// cross has the peer rekey the IKE SA from a place while a rekey of the session's own waits behind a check there, and delete that IKE SA from other before the session's rekey goes
// the check goes with its IKE SA, the session forgets its own rekey, and other is checked at once on the IKE SA the peer's rekey made
// RFC 7296 section 2.8.2: "the first peer can forget its own rekey attempt."
func (m *roamingModel) cross(from, other string) {
	m.t.Helper()
	q := m.outstanding()
	if q == nil || !q.check || q.sa != m.sa || m.old != nil || m.rekeying.Load() {
		return
	}
	m.rekeyIKE()
	synctest.Wait()
	if !m.s.rekeyRuns() {
		return
	}
	p, request := newPeerRekey(m.t, classicalOffer, drawnOctets(m.t, 32))
	answer := m.fresh(from, m.sa, CREATE_CHILD_SA, request...)
	if findType(answer, PayloadSA) == nil {
		return
	}
	p.read(m.t, answer)
	if other != q.place {
		m.takesRight()
	}
	now := time.Since(m.began)
	q.end(now)
	replaced := m.sa
	m.hold(replaced, p, true)
	m.fresh(other, replaced, INFORMATIONAL, deleteIKEPayloads()...)
	m.look()
	m.crossed++
	if other == m.data || !m.s.follows() {
		return
	}
	if q := m.outstanding(); q == nil || !q.check || q.place != other || q.sa != m.sa || q.at != now {
		m.t.Fatalf("the session sent %v as the peer's Delete from %s ended a crossing, want a check there on the IKE SA the peer made", q, other)
	}
}

func (m *roamingModel) step(kind, from, other string) {
	m.t.Helper()
	switch kind {
	case "a request":
		m.fresh(from, m.sa, INFORMATIONAL)
	case "a copied request":
		// a copy that came from ahead of the request itself, which then comes from other as a repeat
		m.fresh(from, m.sa, INFORMATIONAL)
		m.tell(other, m.last)
	case "a request on the replaced IKE SA":
		if m.old != nil {
			m.fresh(from, m.old, INFORMATIONAL)
		}
	case "an answer":
		m.answered(from)
	case "an answer with TEMPORARY_FAILURE":
		if q := m.outstanding(); q != nil && q.check {
			m.answered(from, notifyOf(N_TEMPORARY_FAILURE, nil))
		}
	case "a rekey of the peer's":
		// one that crosses a rekey of the session's is the step of crossings, or left to their own tests where the session's request is out
		if m.old != nil || m.ofIKE.Load() {
			return
		}
		p, request := newPeerRekey(m.t, classicalOffer, drawnOctets(m.t, 32))
		answer := m.fresh(from, m.sa, CREATE_CHILD_SA, request...)
		if findType(answer, PayloadSA) == nil {
			return
		}
		p.read(m.t, answer)
		m.takesRight()
		m.old = m.sa
		m.hold(m.old, p, true)
	case "the Delete of the replaced IKE SA":
		if m.old == nil {
			return
		}
		// the Delete ends the request the session has out there
		if q := m.outstanding(); q != nil && q.sa == m.old {
			q.end(time.Since(m.began))
		}
		old := m.old
		m.old = nil
		m.fresh(from, old, INFORMATIONAL, deleteIKEPayloads()...)
	case "a Child SA rekey":
		m.rekey(m.s.RekeyChild)
	case "an IKE SA rekey":
		m.rekeyIKE()
	case "a crossing of two IKE SA rekeys":
		m.cross(from, other)
	case "a probe":
		m.s.Probe()
	case "a change of the network":
		m.takesRight()
		m.hub.NetworkChanged()
	default:
		m.t.Fatalf("no step is built for %s", kind)
	}
}

// a peer that moves among four places, with copies of its requests, lost answers, refusals, rekeys of either end and changes of the network drawn beside the times between them, meets a running session
// data goes to a new place only once the peer answered from there a check that went nowhere else, taken before the check's third send with nothing in between that says the peer is elsewhere, and then it does
// each check of a place takes a fresh request from there of its own, and no request goes out more often than its schedule and its copies allow
// an end that dialed follows no more once the network changed, a fresh request from elsewhere then opens a doubt of the place it sends to, and a session that ends with one open says so
// RFC 4555 section 3.7: "By default, the return routability check SHOULD be done before updating the IPsec SAs"
// RFC 7296 section 2.3: "An IKE endpoint MUST wait for a response to each of its messages before sending a subsequent message"
func TestRoamingPeerIsFollowedOnlyWhereItAnsweredACheck(t *testing.T) {
	bubble.Run(testRoamingPeerIsFollowedOnlyWhereItAnsweredACheck)(t)
}

// tellingT fails a case with the steps that led there
type tellingT struct {
	*hegel.T
	steps []string
}

func (t *tellingT) Fatalf(format string, args ...any) {
	t.Helper()
	t.T.Fatalf("%s, after\n%s", fmt.Sprintf(format, args...), strings.Join(t.steps, "\n"))
}

func testRoamingPeerIsFollowedOnlyWhereItAnsweredACheck(t *testing.T) {
	cases, checks, moves, crossings, doubts := 0, 0, 0, 0, 0
	pbt.Check(t, func(drawing *hegel.T) {
		ht := &tellingT{T: drawing}
		dialed := hegel.Draw(drawing, hegel.Booleans())
		ht.steps = append(ht.steps, fmt.Sprintf("dialed %v", dialed))
		m := &roamingModel{roaming: roam(ht, func(s *Session) { s.dialed = dialed }), data: "home", named: make(map[string]int), checked: make(map[string]int)}
		defer m.rekeys.Wait()
		defer m.stop()
		for _, place := range roamingPlaces {
			m.at(place)
		}
		for range hegel.Draw(drawing, pbt.Spanning(1, 24)) {
			kind := roamingSteps[hegel.Draw(drawing, pbt.Spanning(0, len(roamingSteps)-1))]
			from := roamingPlaces[hegel.Draw(drawing, pbt.Spanning(0, len(roamingPlaces)-1))]
			other := roamingPlaces[hegel.Draw(drawing, pbt.Spanning(0, len(roamingPlaces)-1))]
			wait := roamingWaits[hegel.Draw(drawing, pbt.Spanning(0, len(roamingWaits)-1))]
			if q := m.outstanding(); q != nil && hegel.Draw(drawing, hegel.WeightedBooleans(roamingAnswers)) {
				kind, from = "an answer", q.place
			} else if q != nil && q.check && hegel.Draw(drawing, hegel.WeightedBooleans(roamingCrossings)) {
				kind, from = "a crossing of two IKE SA rekeys", q.place
				// a peer that moved sends its Delete from the place under the check as well
				if hegel.Draw(drawing, hegel.Booleans()) {
					other = q.place
				}
			}
			ht.steps = append(ht.steps, fmt.Sprintf("%v: %s from %s, repeated from %s, then %v", time.Since(m.began), kind, from, other, wait))
			m.step(kind, from, other)
			m.look()
			time.Sleep(wait)
			m.look()
			if len(m.ended) != 0 {
				want := "ike: peer unresponsive after "
				if m.doubted {
					want = "ike: peer unresponsive at "
				}
				if err := <-m.ended; err == nil || !strings.HasPrefix(err.Error(), want) {
					ht.Fatalf("the session ended with %v, want %q", err, want)
				}
				break
			}
		}
		cases++
		moves += m.moved
		crossings += m.crossed
		doubts += m.doubts
		for _, n := range m.checked {
			checks += n
		}
	})
	t.Logf("%d cases drew %d checks, %d moves, %d crossings and %d doubts", cases, checks, moves, crossings, doubts)
	if !testing.Short() && (checks == 0 || moves == 0 || crossings == 0 || doubts == 0) {
		t.Error("no case drew a check that moved the session, or none a crossing with a check out, or none a doubt, so the property held nothing of it")
	}
}
