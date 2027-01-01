// SPDX-FileCopyrightText: 2026 Nick Cao
// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: MIT AND FSL-1.1-ALv2

package ike

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"slices"
	"sync"
	"time"

	"ranet3.com/pkgs/ranet3/transport"
)

const maxMessageID = ^uint32(0)

var errMessageIDExhausted = errors.New("ike: Message ID space exhausted")

var errAnsweredInvalidSyntax = errors.New("ike: the peer answered INVALID_SYNTAX, which ends the IKE SA without a Delete")

var errPeerDeletedIKE = errors.New("ike: the peer deleted the IKE SA")

var errInitialContact = errors.New("ike: the peer's INITIAL_CONTACT on a newer IKE SA of this path ended the IKE SA without a Delete")

var errOldDeleteBlocked = errors.New("ike: the old IKE SA cannot be deleted while the peer may hold its abandoned rekey candidate")
var errTerminalDeleteClaimed = errors.New("ike: the IKE SA's Delete was already claimed")

type localRequest struct {
	exchange ExchangeType
	inner    []RawPayload
	context  *ikeContext
	result   chan requestResult
	dpd      bool
	teardown bool
	// Only a matching response to a seen request can refresh the peer observation.
	seen bool
	// answered, where set, closes once Run took the authenticated response that ends the request, whatever it holds, and stays open where the request ends with no response
	answered chan struct{}
	// If set, wentOut receives the attempt's first handoff time and the hub's network count, read after that time and before the send, when a datagram first succeeds locally.
	wentOut func(at time.Time, hubGen uint64)
	// claimed, where set, runs once the request holds its Message ID and before its first send, which may block on the socket, and never where the request does not start
	claimed func()
	// floor marks a request that fits its family's floor whole under every cipher, so claimed runs before any path lookup, which may block
	floor bool
	// lateFrom, where set, is when the peer may have dropped the state the request needs, so a send from then on may reach a peer without it
	lateFrom time.Time
	// check, where set, makes the request the check of the peer's new address
	check *addressCheck
}

func (r *localRequest) handled() {
	if r.answered != nil {
		close(r.answered)
	}
}

type requestResult struct {
	inner []RawPayload
	err   error
	// late reports an answer that came after a send at or past the request's lateFrom
	late bool
}

type pendingRequest struct {
	localRequest
	transmission
	context  *ikeContext
	msgID    uint32
	attempts int
	// sent counts transmissions. attempts drives the backoff and stops
	// growing at maxRetransmits, so it cannot also bound the exchange.
	sent int
	// firstOut is the first attempt of which at least one datagram went out without a local error, as it handed its first datagram to the transport
	firstOut time.Time
	// hubGen is the hub's network count read before the first successful send, which retransmissions keep
	hubGen uint64
	// lastSent marks the latest attempt before retransmit looks up the path or after a probe cuts the request again, even if the send fails locally
	lastSent time.Time
	deadline time.Time
	// reasked marks the send a spent liveness check took for a peer heard after its last send
	reasked bool
	// copies counts the copies sent at once to addresses the peer named meanwhile, which sent leaves out, and lastCopied is when the last went
	copies     int
	lastCopied time.Time
	// doubt is the one open as the request started, which its answer ends
	doubt *doubt
}

type rekeySchedule struct {
	name        string
	sa          string
	interval    time.Duration
	run         func() error
	established func() (time.Time, bool)
	// current is the SA the schedule rekeys
	current  func() any
	timer    *time.Timer
	deadline time.Time
	// counted owns the failure count and deadline
	counted  any
	due      bool
	failures uint
	lastErr  error
	// forced marks a rekey the lists asked for, which runs only while they still leave out its SA
	forced bool
	// waiting belongs to a Child worker until settlement supersedes it or the slot opens
	waiting bool
}

// RFC 7296 section 2.8: "When the lifetime of a Security Association expires, the Security Association MUST NOT be used."
func (r *rekeySchedule) lifetimeEnd() (time.Time, bool) {
	established, ok := r.established()
	return established.Add(r.interval), ok
}

func (r *rekeySchedule) outlived(now time.Time) bool {
	end, ok := r.lifetimeEnd()
	return ok && !now.Before(end)
}

func (r *rekeySchedule) replaced() bool {
	return r.current() != r.counted
}

type scheduledChildRekey struct {
	session *Session
	// run selects no other target until it has received this worker's result
	target uint64
}

func (w *scheduledChildRekey) schedule() (*rekeySchedule, error) {
	s := w.session
	current := func() any { return s.currentChildGeneration() }
	r, err := s.newRekeySchedule("Child SA", "child", s.timing.ChildRekeyInterval, w.run, s.childEstablishedAt, current)
	if err == nil && r == nil {
		r = retryOnly("Child SA", "child", w.run, current)
	}
	return r, err
}

func (w *scheduledChildRekey) selectTarget(schedule *rekeySchedule) bool {
	// a replacement during the suite check must not inherit that check's authorization
	target := w.session.currentChildGeneration()
	child, _, _ := w.session.unlisted()
	if (schedule.forced || schedule.counted != target) && child == "" {
		return false
	}
	w.target = target
	return true
}

func (w *scheduledChildRekey) run() error {
	return w.session.rekeyChild(false, &w.target)
}

func (s *Session) settleScheduledChild(schedule *rekeySchedule, err error) error {
	if err == errScheduledChildReplaced && schedule.waiting && !s.closing.Load() && !s.childRekeying.Load() {
		return s.rearm(schedule)
	}
	return nil
}

func (s *Session) pollChildRekeySlot(schedule, running *rekeySchedule) {
	if schedule.waiting && running == nil && !s.closing.Load() && !s.childRekeying.Load() {
		schedule.waiting, schedule.due = false, true
	}
}

func (s *Session) childEstablishedAt() (time.Time, bool) {
	s.childMu.RLock()
	defer s.childMu.RUnlock()
	return s.childEstablished, s.child.LocalSPI != 0
}

func (s *Session) currentChildGeneration() uint64 {
	s.childMu.RLock()
	defer s.childMu.RUnlock()
	return s.childGeneration
}

func (s *Session) childWithGeneration() (ChildSA, uint64) {
	s.childMu.RLock()
	defer s.childMu.RUnlock()
	return s.child, s.childGeneration
}

func (s *Session) ikeEstablishedAt() (time.Time, bool) { return s.currentContext().established, true }

// an IKE SA past its lifetime is one this end is closing
func (s *Session) ikeExpired(ctx *ikeContext) bool {
	return s.timing.IKERekeyInterval > 0 && !time.Now().Before(ctx.established.Add(s.timing.IKERekeyInterval))
}

// temporaryStreak is a run of TEMPORARY_FAILURE refusals, with the IKE SA and the Child SA generation it began under
type temporaryStreak struct {
	on    *ikeContext
	child uint64
	since time.Time
}

func temporaryRefusal(err error) bool {
	rejected, ok := errors.AsType[*rejectedError](err)
	return ok && rejected.notify.Type == N_TEMPORARY_FAILURE
}

func (t *temporaryStreak) outlasted(on *ikeContext, child uint64, err error, now time.Time) bool {
	if !temporaryRefusal(err) {
		return false
	}
	// RFC 7296 section 2.25: "If a peer continues to receive TEMPORARY_FAILURE on the same IKE SA after several minutes, it SHOULD conclude that the state information is out of sync and close the IKE SA."
	if t.on != on || t.child != child {
		*t = temporaryStreak{on: on, child: child, since: now}
		return false
	}
	return !now.Before(t.since.Add(temporaryFailureSpan))
}

type rekeyScheduleResult struct {
	schedule *rekeySchedule
	err      error
}

func findType(payloads []RawPayload, t PayloadType) *RawPayload {
	for i := range payloads {
		if payloads[i].Type == t {
			return &payloads[i]
		}
	}
	return nil
}

func randomRekeyJitter(max time.Duration) (time.Duration, error) {
	if max == 0 {
		return 0, nil
	}
	limit := new(big.Int).Add(big.NewInt(int64(max)), big.NewInt(1))
	v, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return 0, err
	}
	return time.Duration(v.Int64()), nil
}

func (s *Session) drawRekeyJitter() (time.Duration, error) {
	jitter, err := s.rekeyJitterSource(s.timing.RekeyJitter)
	if err != nil {
		return 0, fmt.Errorf("ike: generate rekey jitter: %w", err)
	}
	if jitter < 0 || jitter > s.timing.RekeyJitter {
		return 0, fmt.Errorf("ike: invalid rekey jitter %s", jitter)
	}
	return jitter, nil
}

// a scheduled rekey counts from its SA's establishment, so the margin is the time it has before the SA's lifetime however late Run starts or settles the last one
func (s *Session) rekeyDue(interval time.Duration, established time.Time) (time.Time, error) {
	jitter, err := s.drawRekeyJitter()
	if err != nil {
		return time.Time{}, err
	}
	lead := interval - s.timing.RekeyMargin - jitter
	if lead <= 0 {
		return time.Time{}, fmt.Errorf("ike: nonpositive rekey delay")
	}
	return established.Add(lead), nil
}

// an SA not yet made counts from now
func (s *Session) scheduledDelay(r *rekeySchedule) (time.Duration, error) {
	from, ok := r.established()
	if !ok {
		from = time.Now()
	}
	due, err := s.rekeyDue(r.interval, from)
	if err != nil {
		return 0, err
	}
	return max(time.Until(due), 0), nil
}

// rekeyRetryDelay backs off exponentially and then spreads the result over the
// upper half of that window. The spread breaks a simultaneous rekey:
// both ends of a collision fail at the same instant and reset the same
// deterministic backoff, so an unjittered retry reproduces the phase
// difference that caused the collision and collides again, forever. RFC 7296
// section 2.8.1 asks for the jitter for that reason.
func (s *Session) rekeyRetryDelay(failures uint) time.Duration {
	delay := s.timing.RekeyRetryInitial
	for failures > 1 {
		if delay >= s.timing.RekeyRetryMax/2 {
			delay = s.timing.RekeyRetryMax
			break
		}
		delay *= 2
		failures--
	}
	// A retry that cannot draw randomness is still better run unjittered.
	jitter, err := s.rekeyJitterSource(delay / 2)
	if err != nil || jitter < 0 || jitter > delay/2 {
		return delay
	}
	return delay - jitter
}

// the SA is read before the delay its establishment gives, so one a rekey installs between the two reads is one the schedule finds replaced
func (s *Session) newRekeySchedule(name, sa string, interval time.Duration, run func() error, established func() (time.Time, bool), current func() any) (*rekeySchedule, error) {
	if interval <= 0 {
		return nil, nil
	}
	schedule := &rekeySchedule{name: name, sa: sa, interval: interval, run: run, established: established, current: current, counted: current()}
	delay, err := s.scheduledDelay(schedule)
	if err != nil {
		return nil, err
	}
	schedule.timer, schedule.deadline = time.NewTimer(delay), time.Now().Add(delay)
	return schedule, nil
}

// retryOnly is a schedule with no interval, which falls due only for a rekey the lists force or to retry a rekey that failed
// an SA with no interval has no lifetime
func retryOnly(name, sa string, run func() error, current func() any) *rekeySchedule {
	timer := time.NewTimer(0)
	timer.Stop()
	return &rekeySchedule{name: name, sa: sa, run: run, timer: timer, counted: current(),
		established: func() (time.Time, bool) { return time.Time{}, false }, current: current}
}

func (r *rekeySchedule) poll() {
	select {
	case <-r.timer.C:
		r.deadline = time.Time{}
		r.due = true
	default:
	}
}

func (r *rekeySchedule) reset(delay time.Duration) {
	r.timer.Reset(delay)
	r.deadline = time.Now().Add(delay)
	r.due, r.waiting = false, false
}

// a forced or retry deadline does not carry over to a replacement
func (s *Session) rearm(schedule *rekeySchedule) error {
	schedule.forced, schedule.failures, schedule.lastErr = false, 0, nil
	counted := schedule.current()
	if schedule.interval == 0 {
		schedule.timer.Stop()
		schedule.deadline = time.Time{}
		schedule.due, schedule.waiting = false, false
		schedule.counted = counted
		return nil
	}
	delay, err := s.scheduledDelay(schedule)
	if err != nil {
		return err
	}
	schedule.reset(delay)
	schedule.counted = counted
	return nil
}

func (s *Session) settleRekey(schedule *rekeySchedule, child uint64, err error) (time.Time, error) {
	if err == nil {
		slog.Info("ike rekey completed", "sa", schedule.name)
		return time.Time{}, s.rearm(schedule)
	}
	schedule.failures, schedule.lastErr = schedule.failures+1, err
	if s.temporary.outlasted(s.currentContext(), child, err, time.Now()) {
		return time.Time{}, &saEnding{reason: "temporary failure", err: fmt.Errorf("ike: the peer answered TEMPORARY_FAILURE for %s: %w", temporaryFailureSpan, err)}
	}
	failures := schedule.failures
	if schedule.sa == "child" {
		_, unsent := errors.AsType[childUnsentError](err)
		failures = s.childRetry.failed(!unsent)
	}
	delay := s.rekeyRetryDelay(failures)
	next := time.Now().Add(delay)
	schedule.reset(delay)
	slog.Warn("ike rekey failed, retrying", "sa", schedule.name, "err", err, "retry_in", delay)
	return next, nil
}

func (s *Session) settleChildRekeys(schedule *rekeySchedule, ended []childOutcome) (bool, error) {
	if s.closing.Load() {
		if len(ended) != 0 {
			s.childRetry.settled(len(ended), time.Time{})
		}
		return false, nil
	}
	generation := s.currentChildGeneration()
	changed := schedule.counted != generation || s.childRestored
	// a local replacement still owes the old SA's Delete while its worker holds the slot
	if changed && !s.childRestored && s.childRekeying.Load() {
		return false, nil
	}
	s.childRestored = false
	if changed {
		if err := s.rearm(schedule); err != nil {
			return false, err
		}
		generation = schedule.counted.(uint64)
	}
	var next time.Time
	for _, outcome := range ended {
		var until time.Time
		switch {
		case outcome.err == nil:
			slog.Info("ike rekey completed", "sa", schedule.name)
		case errors.Is(outcome.err, errChildReplaced):
			// a preflight abort cannot consume an already due attempt
			if schedule.waiting && schedule.deadline.IsZero() {
				schedule.due = true
			}
			continue
		case outcome.rekeyed != generation:
			// a stale failure extends only the session's admission wait
			_, unsent := errors.AsType[childUnsentError](outcome.err)
			until = time.Now().Add(s.rekeyRetryDelay(s.childRetry.failed(!unsent)))
		default:
			var err error
			until, err = s.settleRekey(schedule, generation, outcome.err)
			if err != nil {
				return false, err
			}
		}
		if until.After(next) {
			next = until
		}
	}
	if len(ended) != 0 {
		s.childRetry.settled(len(ended), next)
	}
	return changed || len(ended) != 0, nil
}

// wake is the earlier of deadline and the time the loop wakes for r, its timer's deadline or its SA's lifetime while that is ahead of now
func (r *rekeySchedule) wake(deadline, now time.Time) time.Time {
	if !r.deadline.IsZero() && r.deadline.Before(deadline) {
		deadline = r.deadline
	}
	if lifetime, ok := r.lifetimeEnd(); ok && now.Before(lifetime) && lifetime.Before(deadline) {
		deadline = lifetime
	}
	return deadline
}

func nextDueRekey(schedules []*rekeySchedule, running *rekeySchedule) *rekeySchedule {
	if running != nil {
		return nil
	}
	for _, schedule := range schedules {
		if schedule.due {
			schedule.due = false
			return schedule
		}
	}
	return nil
}

// Run is the sole post-handshake IKE receiver. It dispatches authenticated
// peer requests and correlated local responses while also driving DPD.
func (s *Session) Run(ctx context.Context) error { return s.run(ctx, nil) }

func (s *Session) run(ctx context.Context, ending error) (err error) {
	if ending != nil {
		s.keepReason(ending)
		s.startClosing()
	}
	var rekeys sync.WaitGroup
	defer func() {
		// a view can hold the session past its end
		s.endDoubt()
		_ = s.mux.Close() // unblock pending exchanges before joining them
		rekeys.Wait()
		// a concurrent Close may mark the mux closed before its hook runs
		s.releaseIKESPIs()
	}()
	stop := context.AfterFunc(ctx, func() { _ = s.mux.Close() })
	defer stop()
	s.serveMu.Lock()
	preRunDelete := s.terminalDeleteClaimed.Load()
	if !preRunDelete {
		s.serving.Store(true)
	}
	s.serveMu.Unlock()
	if preRunDelete {
		return errTerminalDeleteClaimed
	}
	defer s.endNextSends()
	lastAuthenticated := time.Now()
	// heard is the latest proof of the peer a spent liveness check reads: authenticated IKE on the current IKE SA at its receipt, and ESP when the session noted it, which can come before a send Run takes it in after
	// RFC 7296 section 2.8: "An IKE SA so created inherits all of the original IKE SA's Child SAs", so the ESP of the session's Child SAs is proof of its current IKE SA
	var heard time.Time
	if s.timing.RekeyRetryInitial == 0 && s.timing.RekeyRetryMax == 0 {
		s.timing.RekeyRetryInitial = DefaultRetryFirst
		s.timing.RekeyRetryMax = DefaultRetryMax
	}
	var pending *pendingRequest
	var ender *pendingRequest
	// RFC 7296 section 2.8: "the Delete payload to delete itself MUST be the last request sent over the old IKE SA."
	deleted := false
	childWork := scheduledChildRekey{session: s}
	childSchedule, err := childWork.schedule()
	if err != nil {
		return err
	}
	defer childSchedule.timer.Stop()
	ikeCurrent := func() any { return s.currentContext() }
	ikeSchedule, err := s.newRekeySchedule("IKE SA", "ike", s.timing.IKERekeyInterval, s.RekeyIKE, s.ikeEstablishedAt, ikeCurrent)
	if err != nil {
		return err
	}
	// a disabled interval still runs the rekeys the lists force
	if ikeSchedule == nil {
		ikeSchedule = retryOnly("IKE SA", "ike", s.RekeyIKE, ikeCurrent)
	}
	defer ikeSchedule.timer.Stop()
	schedules := []*rekeySchedule{childSchedule, ikeSchedule}
	rekeyResult := make(chan rekeyScheduleResult, 1)
	var running *rekeySchedule
	startRekey := func(schedule *rekeySchedule) {
		running = schedule
		schedule.waiting = schedule == childSchedule
		slog.Info("ike scheduled rekey starting", "sa", schedule.name)
		rekeys.Go(func() { rekeyResult <- rekeyScheduleResult{schedule, schedule.run()} })
	}
	// replaced carries how the Delete of an IKE SA the lists in force refuse came out, one whose PRF they left out or one holding an SA pq required refuses
	// the session ends with it, wrapped in replacedFor
	replaced := make(chan error, 1)
	replacing := false
	replacedFor := ErrPRFUnlisted
	// the IKE SA is gone once its Delete is sent, however the session then ends
	// a peer replacing it as well sends a Delete that crosses this end's and closes the session first
	defer func() {
		if replacing && !errors.Is(err, replacedFor) {
			err = fmt.Errorf("%w, and the session ended before its Delete was answered: %v", replacedFor, err)
		}
	}()
	end := func(schedule *rekeySchedule, reason string, err error, noDelete bool) {
		// as in tellClosed, a reason found once the mux has closed did not end the session, which ended for the reason that
		// closed it, so it records nothing and deletes nothing
		if s.mux.IsClosed() {
			return
		}
		ending = err
		s.keepReason(err)
		s.startClosing()
		message := "ike deleting the IKE SA"
		if noDelete {
			message = "ike closing the IKE SA without a Delete"
		} else if s.oldDeleteBlocked.Load() {
			message = "ike closing the IKE SA, candidate Delete unconfirmed"
		}
		slog.Warn(message, "sa", schedule.name, "reason", reason, "err", err)
		s.emit("ike.sa.closed", slog.String("sa", schedule.sa), slog.String("reason", reason), slog.String("err", err.Error()))
	}
	// RFC 7296 section 2.4: "In this case, an IKE endpoint SHOULD send a Delete payload indicating that it has closed the IKE SA unless the other endpoint is no longer responding."
	fail := func(schedule *rekeySchedule, err error) {
		if ending != nil {
			return
		}
		if ended, ok := errors.AsType[*saEnding](err); ok {
			end(schedule, ended.reason, err, ended.noDelete)
			return
		}
		end(schedule, "local failure", err, false)
	}
	resuiteDue := false
	startDueRekey := func() {
		if ending != nil || replacing || s.closing.Load() {
			return
		}
		for schedule := nextDueRekey(schedules, running); schedule != nil; schedule = nextDueRekey(schedules, running) {
			var start bool
			if schedule == childSchedule {
				start = childWork.selectTarget(schedule)
				if start {
					if opens, now := s.childRetry.opens(), time.Now(); now.Before(opens) {
						schedule.reset(opens.Sub(now))
						continue
					}
				}
			} else {
				_, ikeSA, _ := s.unlisted()
				start = (!schedule.forced && !schedule.replaced()) || ikeSA != ""
			}
			if start {
				startRekey(schedule)
				return
			}
			if err := s.rearm(schedule); err != nil {
				end(schedule, "local failure", err, false)
				return
			}
		}
	}
	// RFC 7296 section 2.8.1: "To reduce the probability of this happening, the timing of rekeying requests SHOULD be jittered (delayed by a random amount of time after the need for rekeying is noticed)."
	// two ends reloading the same lists at once would otherwise rekey the SA at once and refuse each other's rekey
	// a schedule backing off from a failed rekey retries on its timer with the lists in force then
	force := func(schedule *rekeySchedule, sa, suite string) error {
		if suite == "" || schedule == running || schedule.due || schedule.forced || schedule.failures > 0 {
			return nil
		}
		delay, err := s.drawRekeyJitter()
		if err != nil {
			return err
		}
		// a forced rekey starts no later than the rekey its schedule holds, which keeps the margin before the SA's lifetime
		if !schedule.deadline.IsZero() {
			delay = min(delay, max(time.Until(schedule.deadline), 0))
		}
		schedule.forced = true
		schedule.reset(delay)
		s.emit("ike.suite.unlisted", slog.String("sa", sa), slog.String("suite", suite), slog.String("action", "rekey"))
		return nil
	}
	resuite := func() (*rekeySchedule, error) {
		if ending != nil || replacing || s.closing.Load() {
			return nil, nil
		}
		// RFC 7296 section 1.4.1: "Deleting an IKE SA implicitly closes any remaining Child SAs negotiated under it."
		// so the IKE SA goes with every SA under it and a new handshake under the lists in force replaces it
		replace := func(why error, sa, suite string) {
			replacing, replacedFor = true, why
			// the IKE SA starts to close at the decision, before the goroutine sending its Delete runs
			// so Run sends no request queued meanwhile but that Delete
			s.startClosing()
			s.emit("ike.suite.unlisted", slog.String("sa", sa), slog.String("suite", suite), slog.String("action", "replace"))
			rekeys.Go(func() { replaced <- s.DeleteIKE() })
		}
		// one read of the lists judges every SA, so the pq check and the unlisted one never see two sides of a reload
		lists := s.lists()
		// a rekey would leave the refused SA's keys in use until it completed
		if sa, suite, _ := s.pqUnmet(lists); sa != "" {
			replace(ErrPQUnmet, sa, suite)
			return nil, nil
		}
		child, ikeSA, prf := s.unlistedBy(lists)
		// a link exchange runs no rekey
		if s.link != nil && ikeSA+child != "" {
			sa := "ike"
			if ikeSA == "" {
				sa = "child"
			}
			replace(errLinkLists, sa, cmp.Or(ikeSA, child))
			return nil, nil
		}
		// no rekey changes the PRF
		if prf {
			replace(ErrPRFUnlisted, "ike", ikeSA)
			return nil, nil
		}
		if err := force(ikeSchedule, "ike", ikeSA); err != nil {
			return ikeSchedule, err
		}
		// RFC 7296 section 2.17: "KEYMAT = prf+(SK_d, Ni | Nr)"
		// a Child SA rekeys once the IKE SA it takes SK_d from holds listed transforms
		// or once that IKE SA's rekey failed
		if ikeSA == "" || ikeSchedule.failures > 0 {
			if err := force(childSchedule, "child", child); err != nil {
				return childSchedule, err
			}
		}
		return nil, nil
	}
	if _, err := resuite(); err != nil {
		return err
	}
	// RFC 7296 section 2.3: "An IKE endpoint MUST wait for a response to each of its messages before sending a subsequent message unless it has received a SET_WINDOW_SIZE Notify message from its peer informing it that the peer is prepared to maintain state for multiple outstanding messages in order to allow greater throughput."
	// section 1.4.1: "To delete an SA, an INFORMATIONAL exchange with one or more Delete payloads is sent listing the SPIs (as they would be expected in the headers of inbound packets) of the SAs to be deleted." and "Similar to ESP and AH SAs, IKE SAs are also deleted by sending an INFORMATIONAL exchange."
	// this end keeps one request outstanding whatever window the peer offers, so the Delete that closes an expired SA waits on the exchange outstanding at its lifetime
	// until then an expired IKE SA carries that exchange, its answers to the peer and its Delete, and starts nothing else
	expired := func() bool { return s.ikeExpired(s.currentContext()) }
	// while this end's rekey may run an additional key exchange, or waits for the peer's, the requests on the IKE SA are the rekey's alone
	// and a closing IKE SA keeps its window for its Delete
	livenessHeld := func() bool { return expired() || deleted || s.quiet.Load() || s.closing.Load() }
	// a check of the peer's new address goes between two rekeys of this end's and never between the exchanges of one
	// amidRekey is set from the start of such an exchange to that of the next queued request, since the rekey may queue its next exchange only after a pass looked
	amidRekey := false
	checkCandidate := func(now time.Time) error {
		if pending != nil || livenessHeld() || amidRekey && s.rekeyRuns() || !s.checkDue(now) {
			return nil
		}
		check, err := s.startCheck()
		if err != nil {
			s.mux.Close()
			if s.endedBy != nil {
				return s.endedBy
			}
			return err
		}
		pending = check
		return nil
	}
	// NoteTraffic only sets an edge and never wakes the loop, so lastAuthenticated is stale until a reader folds it
	foldTraffic := func() {
		if proof := s.trafficSeen.Swap(nil); proof != nil {
			lastAuthenticated = time.Now()
			if noted := s.started.Add(proof.mono); noted.After(heard) {
				heard = noted
			}
			s.noteActiveAt(proof.mono, proof.boot)
		}
	}
	livenessDue := func() time.Time {
		foldTraffic()
		if livenessHeld() {
			return time.Now().Add(s.dpdEvery)
		}
		// what the peer sends from elsewhere says nothing of the address this end sends to
		if s.doubt != nil {
			return s.doubtEnded.Add(s.dpdEvery)
		}
		return lastAuthenticated.Add(s.dpdEvery)
	}
	// an exchange its IKE SA carries past its lifetime has a silent peer's budget whatever traffic the peer keeps up, and so has one outstanding in a doubt
	peerAlive := func(request *pendingRequest) bool {
		foldTraffic()
		return s.doubt == nil && time.Since(lastAuthenticated) < s.dpdEvery && !s.ikeExpired(request.context)
	}
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	// a nil channel ends no session but a link exchange, whose mux closes linkCloseWait later whatever became of its Delete
	var linkOver <-chan time.Time
	if s.link != nil {
		left := time.Until(s.link.began.Add(linkLifetime))
		linkOver = time.After(left)
		defer time.AfterFunc(left+linkCloseWait, func() { _ = s.mux.Close() }).Stop()
	}
	for {
		if ender != nil && pending != ender {
			s.mux.Close()
			return s.endedBy
		}
		// the sweeps and the lifetime and retirement deadlines of a pass take this one reading, so a lifetime a sweep did not reach is one the wait below is offered
		// every other reading in the pass takes time.Now itself, where a stale reading would do no harm
		now := s.clock()
		if err := s.expireChild(now); err != nil {
			fail(childSchedule, err)
		}
		if err := s.expireRetiredChildren(now); err != nil {
			fail(childSchedule, err)
		}
		if child, ok := s.overdueRetiring(now); ok {
			rekeys.Go(func() { s.deleteOverdueChild(child) })
		}
		s.expireRetainedContexts(now)
		// an exchange whose IKE SA has gone is never answered, and while it is pending no later local request starts
		if pending != nil && s.contextRetired(pending.context) {
			s.abandonCheck(pending)
			pending.result <- requestResult{err: fmt.Errorf("ike: the IKE SA carrying this exchange was replaced")}
			pending = nil
			continue
		}
		s.sweepCandidate(pending)
		s.expireChain(now)
		fragmentsExpire, fragmentsHeld := s.expireFragments(now)
		// the slot holder publishes its outcome before releasing the slot
		s.pollChildRekeySlot(childSchedule, running)
		changed, err := s.settleChildRekeys(childSchedule, s.childRetry.unsettled())
		if err != nil {
			fail(childSchedule, err)
		}
		resuiteDue = resuiteDue || changed
		// a check the lists asked for runs here, taken here or by the wait below, which may take a datagram that came after it first
		// so a peer's Delete crossing this end's own finds the IKE SA's replacement under way, and the session ends for a new handshake
		select {
		case <-s.rechecks:
			resuiteDue = true
		default:
		}
		if resuiteDue {
			resuiteDue = false
			if schedule, err := resuite(); err != nil {
				fail(schedule, err)
			}
		}
		select {
		case result := <-rekeyResult:
			running = nil
			// once the candidate Delete went unanswered, even an earlier ending or a replacement must close without an old-SA Delete
			if ended, ok := errors.AsType[*saEnding](result.err); ok {
				earlier := ending != nil || replacing
				if !earlier {
					end(result.schedule, ended.reason, result.err, ended.noDelete)
				}
				if ended.noDelete {
					if earlier {
						slog.Warn("ike closing the IKE SA without a Delete", "sa", result.schedule.name, "reason", ended.reason, "err", result.err)
					}
					s.keepReason(result.err)
					s.mux.Close()
					return s.endedBy
				}
				continue
			}
			var settleErr error
			if result.schedule == childSchedule {
				settleErr = s.settleScheduledChild(childSchedule, result.err)
			} else if ending == nil {
				_, settleErr = s.settleRekey(result.schedule, s.currentChildGeneration(), result.err)
			}
			if settleErr != nil {
				fail(result.schedule, settleErr)
			}
			resuiteDue = true
			continue
		default:
		}
		for _, schedule := range schedules {
			schedule.poll()
			// RFC 7296 section 2.8: "If an SA has expired or is about to expire and rekeying attempts using the mechanisms described here fail, an implementation MUST close the IKE SA and any associated Child SAs and then MAY start new ones."
			// a rekey running at the lifetime may yet replace the SA, so its result decides, and with none running nothing can
			// a Child SA rekey started outside the schedule, as a proactive one is, counts as the scheduled one does
			rekeying := schedule == running || schedule == childSchedule && s.childRekeying.Load()
			spent := schedule == childSchedule && s.currentChildSpent()
			if ending == nil && !rekeying && (spent || schedule.outlived(now)) {
				reason, err := "lifetime", fmt.Errorf("ike: the %s reached its lifetime of %s before a rekey replaced it", schedule.name, schedule.interval)
				if spent {
					reason, err = "sequence space", errors.New("ike: the Child SA ran out of sequence numbers before a rekey replaced it")
				}
				if schedule.lastErr != nil {
					err = fmt.Errorf("%w: %w", err, schedule.lastErr)
				}
				end(schedule, reason, err, false)
			}
		}
		startDueRekey()
		// a session ending once a caller's Delete of the IKE SA has gone out sends no Delete of its own, and the replacement's ends the session through replaced
		// it follows every check that can start the ending in the same pass, a lifetime among them, so an ending started there sends none either
		if ending != nil && deleted && pending == nil && !replacing {
			s.mux.Close()
			return s.endedBy
		}
		// the replacement's Delete ends the IKE SA in place of this one
		if ending != nil && running == nil && pending == nil && ender == nil && !replacing {
			if s.oldDeleteBlocked.Load() {
				s.mux.Close()
				return s.endedBy
			}
			last := &localRequest{exchange: INFORMATIONAL, inner: deleteIKEPayloads(), result: make(chan requestResult, 1), teardown: true}
			// a caller that claimed the Delete may have queued it behind the exchange outstanding as the ending began, and it goes as the last request in place of Run's
			if !s.terminalDeleteClaimed.CompareAndSwap(false, true) {
				if last = s.queuedDelete(); last == nil {
					s.mux.Close()
					return s.endedBy
				}
			}
			started, err := s.startRequest(last)
			if err != nil {
				last.result <- requestResult{err: err}
				s.mux.Close()
				return fmt.Errorf("%w, and its Delete could not be sent: %v", s.endedBy, err)
			}
			deleted = true
			pending, ender = started, started
		}
		// ahead of the requests that wait for the window, each of which would have a budget of its own
		if pending == nil && !deleted && s.doubtSpent() {
			s.mux.Close()
			if s.endedBy != nil {
				return s.endedBy
			}
			return s.unresponsive(0)
		}
		// a check goes ahead of a queued request, except right after one that moved nothing, so a peer that answers every check too late holds back no rekey
		if !s.checkYields {
			if err := checkCandidate(now); err != nil {
				return err
			}
		}
		if pending == nil {
			select {
			case req := <-s.requests:
				var err error
				deletes := deletesIKE(req.inner)
				closingSeen := s.closing.Load()
				switch {
				case deletes && s.oldDeleteBlocked.Load() && (req.context == nil || req.context == s.currentContext()):
					err = errOldDeleteBlocked
				case deleted:
					err = errors.New("ike: the IKE SA's Delete was sent")
				// an expired IKE SA still carries its Delete, which while replacing is the replacement's
				case expired() && !deletes:
					err = errors.New("ike: the IKE SA is past its lifetime")
				// a closing IKE SA takes no request but a Delete of an IKE SA, so a rekey holding requestMu gives it up at its next request
				// unless that request is its Delete of the IKE SA it replaced or of a redundant one, which still goes, section 2.8 making it that SA's last request
				case closingSeen && !deletes:
					err = errors.New("ike: the IKE SA is closing")
				default:
					pending, err = s.startRequest(req)
					deleted = err == nil && deletes && pending.context == s.currentContext()
				}
				if err == nil {
					amidRekey, s.checkYields = req.exchange != INFORMATIONAL, false
				}
				if err != nil {
					if req.exchange == CREATE_CHILD_SA {
						err = childUnsentError{err}
					}
					req.result <- requestResult{err: err}
					if errors.Is(err, errMessageIDExhausted) {
						s.mux.Close()
						if s.endedBy != nil {
							return s.endedBy
						}
						return err
					}
					// the top of the loop ends the session
					if s.doubtSpent() {
						continue
					}
				}
			default:
			}
		}
		if err := checkCandidate(now); err != nil {
			return err
		}

		deadline := livenessDue()
		if pending != nil {
			deadline = pending.deadline
		} else if opens := s.checkOpens; s.candidate != nil && now.Before(opens) && opens.Before(deadline) {
			deadline = opens
		}
		for _, schedule := range schedules {
			deadline = schedule.wake(deadline, now)
		}
		// the sweeps at the top of the loop run only when the loop wakes, so it waits for their deadlines too
		if retire, ok := s.nextRetirement(now); ok && retire.Before(deadline) {
			deadline = retire
		}
		if expiry, ok := s.nextRetainedExpiry(); ok && expiry.Before(deadline) {
			deadline = expiry
		}
		if expiry, ok := s.nextChainExpiry(); ok && expiry.Before(deadline) {
			deadline = expiry
		}
		if fragmentsHeld && fragmentsExpire.Before(deadline) {
			deadline = fragmentsExpire
		}

		// ESP does not wake the select, so no wait outlasts one interval and the readers take its edge in within one
		timer.Reset(min(max(time.Until(deadline), 0), s.dpdEvery))
		// an ask is answered here, between passes, where the deadline is that of the send Run makes next
		s.answerNextSends(pending)
		// a nil channel takes no local request while an exchange is outstanding, the window of one above
		var requests <-chan *localRequest
		if pending == nil {
			requests = s.requests
		}
		// the window of one keeps the IKE SA's Delete behind the request outstanding as the close begins, and that request keeps its schedule
		// RFC 7296 section 2.4: "To be a good network citizen, retransmission times MUST increase exponentially to avoid flooding the network and making an existing congestion situation worse."
		// so the Delete goes once the request is answered or ends, which past internal/client's grace for it leaves the peer the IKE SA until its own liveness check
		select {
		case datagram := <-s.mux.IKE():
			if s.dispatch(datagram.Raw, datagram.Endpoint, &pending) {
				lastAuthenticated = time.Now()
				// a check runs on the current IKE SA, and a message on a replaced one proves nothing of it
				if s.onCurrentContext(datagram.Raw) {
					heard = lastAuthenticated
				}
				// an authenticated exchange proves the peer alive as ESP does, and on a link that carries nothing else it is the only proof
				s.noteActive()
			}
			if forged := s.forged; forged != nil {
				s.forged = nil
				fail(ikeSchedule, forged)
			}
			if s.answeredInvalidSyntax {
				if s.endedBy != nil {
					return s.endedBy
				}
				return errAnsweredInvalidSyntax
			}
			continue
		case <-s.mux.Done():
			err := s.mux.Err()
			if s.endedBy != nil {
				err = s.endedBy
			}
			if pending != nil {
				pending.result <- requestResult{err: err}
			}
			return err
		// the top of the loop takes these two, and the cases wake it for them
		// putting a result back never blocks, since its channel holds one element, this loop is its one reader and its one producer has no other value in flight
		case result := <-rekeyResult:
			rekeyResult <- result
			continue
		// a caller waits for its request's answer before the next one queues, but none waits once the mux is done, so the next one's request may have the one place by then
		// the request that finds no place has no caller left
		case req := <-requests:
			select {
			case s.requests <- req:
			case <-s.mux.Done():
			}
			continue
		// a Child SA rekey that ended is settled at the top of the loop, where the close rule also reads whether one still runs and a scheduled rekey waiting for the slot falls due
		case <-s.childRekeyEnded:
			continue
		case <-s.childSpent:
			continue
		case err := <-s.childFailed:
			fail(childSchedule, err)
			continue
		// answered at the top of the loop
		case <-s.asked:
			continue
		case <-s.probes:
			// a quiet session's rekey or the peer's chain it waits on proves the path, and a liveness check beside them is a request the peer may destroy the IKE SA for
			if pending == nil && livenessHeld() {
				continue
			}
			probed, err := s.probe(pending, pending != nil && peerAlive(pending))
			if err != nil {
				s.mux.Close()
				if s.endedBy != nil {
					return s.endedBy
				}
				return err
			}
			pending = probed
			continue
		// a report is held as a liveness check is, and dropped with a request outstanding, since the session keeps one request of its own outstanding at a time
		// it is dropped too for an SPI a Child SA took or let go of since the hub handed it on
		// the hub hands the session another on ESP after its interval
		case spi := <-s.mux.InvalidSPI():
			if pending != nil || livenessHeld() || s.mux.KnowsSPI(spi) {
				continue
			}
			reported, err := s.startLiveness(invalidSPINotify(spi))
			if err != nil {
				s.mux.Close()
				if s.endedBy != nil {
					return s.endedBy
				}
				return err
			}
			s.invalidSPIReports.Add(1)
			s.emit("ike.notify.invalid_spi", slog.String("spi", fmt.Sprintf("%08x", spi)))
			pending = reported
			continue
		// Questions share the liveness hold and never queue behind an outstanding request.
		// All callers share seenAskInterval measured from the last question's firstOut, and the one question more once the hub's network count is not the one read before that send.
		case ask := <-s.seenAsks:
			if ask.late() {
				ask.reply <- SeenAsk{NotAsked: SeenLate}
				continue
			}
			if held := s.questionHeld(pending != nil, livenessHeld()); held != "" {
				ask.reply <- SeenAsk{NotAsked: held}
				continue
			}
			asked, err := s.startQuestion(func(started SeenAsk) { ask.reply <- started })
			// the ask hears before Run ends, and the mux closes before Run unwinds, as on every other way Run ends on a spent Message ID space
			// endNextSends then marks the session no longer served, and a teardown that finds it so takes the direct Delete onto a closed mux, sending nothing on a spent Message ID
			if err != nil {
				ask.reply <- SeenAsk{NotAsked: SeenEnded}
				s.mux.Close()
				if s.endedBy != nil {
					return s.endedBy
				}
				return err
			}
			pending = asked
			continue
		case <-s.rechecks:
			resuiteDue = true
			continue
		case <-linkOver:
			fail(ikeSchedule, &saEnding{reason: "lifetime", err: errLinkOver})
			continue
		// RFC 7296 section 2.4: "An endpoint MUST conclude that the other endpoint has failed only when repeated attempts to contact it have gone unanswered for a timeout period or when a cryptographically protected INITIAL_CONTACT notification is received on a different IKE SA to the same authenticated identity."
		// the IKE SA ends with its Child SAs and sends no Delete, its end recorded as initial contact
		case <-s.contacted:
			s.tellClosed("initial contact", errInitialContact)
			s.closeFor(errInitialContact)
			continue
		// no Delete could leave from the source that went
		case <-s.sourceLost:
			s.tellClosed("source lost", ErrSourceLost)
			s.closeFor(ErrSourceLost)
			continue
		case err := <-replaced:
			if err != nil {
				return fmt.Errorf("%w, and its Delete failed: %v", replacedFor, err)
			}
			return fmt.Errorf("%w, so the session deleted the IKE SA for a new handshake", replacedFor)
		case <-timer.C:
		}
		if pending != nil && !time.Now().Before(pending.deadline) {
			// RFC 7296 section 2.1: "the initiator MUST retransmit a request until it either receives a corresponding response or deems the IKE SA to have failed."
			if pendingRetransmitsExhausted(pending, peerAlive(pending)) {
				// peerAlive took in the ESP noted since the last pass, so heard is current here
				if !livenessHeld() && pending.reasks(s.currentContext(), heard) {
					pending.reasked = true
					s.sendPending(pending)
					// RFC 7296 section 2.3: "An IKE endpoint MUST keep a copy of (or be able to regenerate exactly) the number of previous responses equal to its declared window size in case its response was lost and the initiator requests its retransmission by retransmitting the request."
					// a peer that took an earlier send answers this one from the answer it kept, and one that took none answers it as a first send, so it waits a first send's wait and an answer later than that or lost ends the check
					pending.deadline = time.Now().Add(s.retransmitAfter)
					continue
				}
				// section 2.1 goes on: "In the latter case, the initiator discards all state associated with the IKE SA and any Child SAs that were negotiated using that IKE SA."
				// section 2.8: "An IKE SA so created inherits all of the original IKE SA's Child SAs", so a retained IKE SA holds none and is deemed failed alone
				if deletesIKE(pending.inner) && s.keepReplaced(pending.context) {
					pending.result <- requestResult{err: errReplacedKept}
					pending = nil
					continue
				}
				if s.retire(pending.context, retiredUnanswered, "") {
					s.abandonCheck(pending)
					pending.result <- requestResult{err: fmt.Errorf("ike: IKE SA %d deemed failed after %d unanswered attempts", pending.context.spiI, pending.sent)}
					pending = nil
					continue
				}
				s.mux.Close()
				if s.endedBy != nil {
					return s.endedBy
				}
				return s.unresponsive(pending.sent)
			}
			// RFC 7296 section 2.1: "A retransmission from the initiator MUST be bitwise identical to the original request."
			// RFC 7383 section 2.5.2: "it MUST start from larger values and refragment the original message"
			// RFC 7296 section 2.4: "an endpoint MUST NOT conclude that the other endpoint has failed based on any routing information (e.g., ICMP messages)"
			// so a send that fails locally ends nothing and only the attempt count above does
			s.sendPending(pending)
			continue
		}
		// RFC 7296 section 2.4 asks for a check only "if no cryptographically protected messages have been received"
		if pending == nil && !time.Now().Before(livenessDue()) {
			started, err := s.startLiveness()
			if err != nil {
				s.mux.Close()
				return err
			}
			pending = started
		}
		continue
	}
}

// startLiveness sends the INFORMATIONAL request of RFC 7296 section 2.4, empty or carrying inner
// section 2.4: "Receipt of a fresh cryptographically protected message on an IKE SA or any of its Child SAs ensures liveness of the IKE SA and all of its Child SAs."
// so a request carrying a notify is a liveness check as well, and its answer is read as one
func (s *Session) startLiveness(inner ...RawPayload) (*pendingRequest, error) {
	pending, err := s.startRequest(&localRequest{exchange: INFORMATIONAL, inner: inner, result: make(chan requestResult, 1), dpd: true})
	if err != nil {
		return nil, fmt.Errorf("ike: start a liveness check: %w", err)
	}
	return pending, nil
}

// NextScheduledSend reports when the request outstanding on the session goes out again, while it has a send left and has gone out fewer than maxRetransmits times
// and when a Delete of an IKE SA other than the current one ends, its sends left or not, since only its end frees the window behind it
// a node leaving the mesh, its Delete waiting behind that request, waits for that send, since until its fifth send goes unanswered the peer has not shown it no longer responds
// RFC 7296 section 2.4: "In this case, an IKE endpoint SHOULD send a Delete payload indicating that it has closed the IKE SA unless the other endpoint is no longer responding."
// Run answers it between passes, where no send is under way, so the send it reports is the one Run makes next and never one already made
// it reports none where Run is not running or has not answered by until
func (s *Session) NextScheduledSend(until time.Time) (time.Time, bool) {
	reply := make(chan nextSend, 1)
	s.nextSendMu.Lock()
	if !s.serving.Load() {
		s.nextSendMu.Unlock()
		return time.Time{}, false
	}
	s.nextSendAsks = append(s.nextSendAsks, reply)
	s.nextSendMu.Unlock()
	select {
	case s.asked <- struct{}{}:
	default:
	}
	timer := time.NewTimer(time.Until(until))
	defer timer.Stop()
	select {
	case next := <-reply:
		return next.at, next.ok
	case <-timer.C:
		return time.Time{}, false
	}
}

// nextSend is NextScheduledSend's answer
type nextSend struct {
	at time.Time
	ok bool
}

// answerNextSends answers the asks of NextScheduledSend with pending's next scheduled send, none where no request is outstanding, it has gone out maxRetransmits times or it has no send left
// a Delete of an IKE SA a rekey replaced, or of a redundant one, is answered with its end, the deadline after its last send, before that send and after it
// a peer that took it deleted that SA and answers no resend, so its unanswered sends show nothing of the peer, and its end frees the window for the session's own Delete
func (s *Session) answerNextSends(pending *pendingRequest) {
	var next nextSend
	switch {
	case pending == nil:
	case deletesIKE(pending.inner) && pending.context != s.currentContext():
		next = nextSend{deleteEnd(pending, s.retransmitAfter), true}
	case pending.sent < maxRetransmits && !pendingRetransmitsExhausted(pending, true):
		next = nextSend{pending.deadline, true}
	}
	s.nextSendMu.Lock()
	defer s.nextSendMu.Unlock()
	for _, reply := range s.nextSendAsks {
		reply <- next
	}
	s.nextSendAsks = nil
}

// deleteEnd is the end of pending, a Delete of an IKE SA, which no cut changes: its deadline, and past it the waits after the sends of teardownRetransmits it has left
func deleteEnd(pending *pendingRequest, first time.Duration) time.Time {
	end := pending.deadline
	for attempt := pending.attempts + 1; attempt <= teardownRetransmits; attempt++ {
		end = end.Add(retransmitDelay(first, attempt))
	}
	return end
}

// endNextSends ends Run's answers, so every ask waiting and every later one is answered none
func (s *Session) endNextSends() {
	s.nextSendMu.Lock()
	defer s.nextSendMu.Unlock()
	s.serving.Store(false)
	for _, reply := range s.nextSendAsks {
		reply <- nextSend{}
	}
	s.nextSendAsks = nil
}

// Probe asks Run to prove the path to the peer now, and never blocks
// probes Run has not acted on yet count as one
func (s *Session) Probe() {
	select {
	case s.probes <- struct{}{}:
	default:
	}
}

// probe starts a liveness check where no request is outstanding
// RFC 7296 section 2.4: "An endpoint should suspect that the other endpoint has failed based on routing information and initiate a request to see whether the other endpoint is alive."
// a request outstanding keeps its schedule, and a probe sends it only cut again, for a path MTU that fell or a step to its family's floor, which starts its backoff over
// RFC 7296 section 2.4: "To be a good network citizen, retransmission times MUST increase exponentially to avoid flooding the network and making an existing congestion situation worse."
// RFC 7383 section 2.5.2: "When starting a new probe, the node MUST reset its retransmission timers so that if it employs exponential back-off the timers will start over."
// no probe counts toward stepDownSends, and one after the backoff's stepDownSends sends under the request's cut steps it down to its family's floor
// every send of a request, a cut's included, counts toward maxRetransmitsWhileBusy, which bounds them all
func (s *Session) probe(pending *pendingRequest, peerAlive bool) (*pendingRequest, error) {
	if pending == nil {
		started, err := s.startLiveness()
		if err != nil {
			return nil, err
		}
		s.emit("ike.probe", slog.String("action", "liveness check"), slog.Uint64("message_id", uint64(started.msgID)))
		return started, nil
	}
	if pendingRetransmitsExhausted(pending, peerAlive) {
		s.emit("ike.probe", slog.String("action", "budget spent"), slog.Uint64("message_id", uint64(pending.msgID)))
		return pending, nil
	}
	// a change of the network that asked for the probe drops the candidate ahead of the cut, which would fit its address too
	s.sweepCandidate(pending)
	// a request the path's threshold leaves as it stands, or that cannot be cut again, is reported and not sent
	threshold, size := s.cutFor(&pending.transmission, 0)
	if size == 0 || s.cut(&pending.transmission, threshold, size) != nil {
		s.emit("ike.probe", slog.String("action", "outstanding"), slog.Uint64("message_id", uint64(pending.msgID)))
		return pending, nil
	}
	pending.lastSent = time.Now()
	stored, err := s.sendOut(pending, func(send func([]byte) error) error { return sendEach(send, pending.datagrams) })
	s.counted(pending, true, true)
	if stored {
		s.noteSend(err)
	}
	s.emit("ike.probe", slog.String("action", "cut again"), slog.Uint64("message_id", uint64(pending.msgID)))
	return pending, nil
}

// request starts a serialized local exchange through Run.
func (s *Session) request(exchange ExchangeType, inner []RawPayload) ([]RawPayload, error) {
	s.requestMu.Lock()
	defer s.requestMu.Unlock()
	return s.requestLocked(exchange, inner)
}

// requestLocked sends a local request while requestMu is held.
func (s *Session) requestLocked(exchange ExchangeType, inner []RawPayload) ([]RawPayload, error) {
	return s.requestOnLocked(s.currentContext(), exchange, inner)
}

func (s *Session) requestOnLocked(context *ikeContext, exchange ExchangeType, inner []RawPayload) ([]RawPayload, error) {
	result := s.awaitLocked(&localRequest{exchange: exchange, inner: inner, context: context, result: make(chan requestResult, 1)})
	return result.inner, result.err
}

// awaitLocked hands req to Run and waits for its answer while requestMu is held
func (s *Session) awaitLocked(req *localRequest) requestResult {
	select {
	case s.requests <- req:
	case <-s.mux.Done():
		err := fmt.Errorf("ike: session closed")
		if req.exchange == CREATE_CHILD_SA {
			err = childUnsentError{err}
		}
		return requestResult{err: err}
	}
	select {
	case result := <-req.result:
		return result
	case <-s.mux.Done():
		// Run may have supplied a specific failure immediately before closing.
		select {
		case result := <-req.result:
			return result
		default:
		}
		return requestResult{err: fmt.Errorf("ike: session closed")}
	}
}

func (s *Session) startRequest(req *localRequest) (*pendingRequest, error) {
	s.stateMu.RLock()
	context := req.context
	if context == nil {
		context = s.current
	}
	retired := context != s.current
	s.stateMu.RUnlock()
	// a peer rekey may replace the context after a local caller queued work, and an SA the peer is deleting takes no new negotiation
	if req.exchange == CREATE_CHILD_SA && retired {
		return nil, fmt.Errorf("ike: IKE SA changed before Child SA exchange started")
	}
	context.localMIDMu.Lock()
	defer context.localMIDMu.Unlock()
	// the last 32-bit value stays unused so the next local ID never wraps
	// RFC 7296 section 2.2: "In the unlikely event that Message IDs grow too large to fit in 32 bits, the IKE SA MUST be closed or rekeyed."
	if context.nextLocalMID == maxMessageID {
		return nil, errMessageIDExhausted
	}
	msgID := context.nextLocalMID
	flags := uint8(0)
	if !context.responder {
		flags = FlagInitiator
	}
	hdr := Header{SPIInitiator: context.spiI, SPIResponder: context.spiR, ExchangeType: req.exchange, Flags: flags, MessageID: msgID}
	seal := s.sealRequest
	if req.floor {
		seal = s.sealFloorRequest
	}
	sent, err := seal(context, hdr, req.inner)
	if err != nil {
		return nil, err
	}
	// the time that counts is the one at which the request takes its Message ID, since readying it asks the path, which can block
	if s.doubtSpent() {
		return nil, s.unresponsive(0)
	}
	// the request owns its Message ID even when this send fails, which spends an attempt as an unanswered one does
	pending := &pendingRequest{localRequest: *req, transmission: *sent, context: context, msgID: msgID}
	// the answer to a check of another address says nothing of the one in doubt
	if s.doubt != nil && req.check == nil {
		pending.doubt = s.doubt
		if s.doubt.asked.IsZero() {
			s.doubt.asked = time.Now()
		}
	}
	context.nextLocalMID++
	if req.claimed != nil {
		req.claimed()
	}
	s.sendPending(pending)
	return pending, nil
}

// late reports whether a send of p, a copy included, went at or past lateFrom
func (p *pendingRequest) late() bool {
	return !p.lateFrom.IsZero() && (!p.lastSent.Before(p.lateFrom) || !p.lastCopied.Before(p.lateFrom))
}

// beginSend stamps one attempt of p, whose datagrams go through send, and network is the hub's count of network changes
func (p *pendingRequest) beginSend(network func() uint64, send func([]byte) error) func([]byte) error {
	var sentAt time.Time
	return func(datagram []byte) error {
		first := p.firstOut.IsZero()
		if sentAt.IsZero() {
			sentAt = time.Now()
		}
		// the count is read after the clock, so a later count that differs means a change after sentAt
		// read before the clock it could miss a change that came before sentAt, and the next question would go early with no change since this one
		// it is read before the send, so a change during the send leaves the answer stale
		hubGen := network()
		err := send(datagram)
		if err == nil && first {
			p.firstOut, p.hubGen = sentAt, hubGen
			if p.wentOut != nil {
				p.wentOut(p.firstOut, p.hubGen)
			}
		}
		return err
	}
}

// sendPending counts one attempt against the budget whether or not it goes out
// a check of the peer's new address loses its right to move the session here, before the first send that goes to the stored address too
func (s *Session) sendPending(pending *pendingRequest) {
	s.sweepCandidate(pending)
	if pending.sent >= candidateSends {
		s.endRight(pending.check, "unanswered")
	}
	pending.lastSent = time.Now()
	var again bool
	stored, err := s.sendOut(pending, func(send func([]byte) error) (err error) {
		again, err = s.retransmit(&pending.transmission, send)
		return err
	})
	s.counted(pending, again, true)
	if stored {
		s.noteSend(err)
	}
}

// counted charges one send of pending and restarts the timer for a scheduled send or a new cut
// RFC 7383 section 2.5.2: "When starting a new probe, the node MUST reset its retransmission timers so that if it employs exponential back-off the timers will start over."
func (s *Session) counted(pending *pendingRequest, again, resetDeadline bool) {
	if again {
		pending.attempts = 0
	}
	pending.sent++
	pending.attempts = min(pending.attempts+1, maxRetransmits)
	if resetDeadline {
		pending.deadline = time.Now().Add(retransmitDelay(s.retransmitAfter, pending.attempts))
	}
}

// endWithoutSource ends the session where err refuses the source its mux keeps and this host holds that address no more
// a link that is down for a moment or a route that is replaced refuses a source this host holds, so a refusal alone ends nothing
func (s *Session) endWithoutSource(err error) {
	if errors.Is(err, transport.ErrSourceRefused) && s.sourceHeld != nil && !s.sourceHeld() {
		s.EndAtLostSource()
	}
}

// noteSend warns at the first failed send of an outage and records when the outage starts and ends
func (s *Session) noteSend(err error) {
	if err == nil {
		if s.sendFailures > 0 {
			slog.Info("ike can send to the peer again", "peer", s.mux.Endpoint(), "failed", s.sendFailures)
			s.emit("ike.send.recovered", slog.Int("failed", s.sendFailures))
			s.sendFailures = 0
		}
		return
	}
	s.endWithoutSource(err)
	s.sendFailures++
	if s.sendFailures > 1 {
		slog.Debug("ike send failed again", "peer", s.mux.Endpoint(), "err", err, "failed", s.sendFailures)
		return
	}
	slog.Warn("ike cannot send to the peer", "peer", s.mux.Endpoint(), "err", err,
		"detail", "the session holds until a request's retransmission budget runs out")
	s.emit("ike.send.failed", slog.String("err", err.Error()))
}

func pendingRetransmitsExhausted(pending *pendingRequest, peerAlive bool) bool {
	// RFC 7296 section 2.1: "If the responder receives a retransmitted request for which it has already forgotten the response, it MUST ignore the request"
	// a peer that took a Delete of an IKE SA has deleted the SA and answers no resend, so every such Delete has the teardown's budget
	if deletesIKE(pending.inner) {
		return pending.sent >= teardownRetransmits
	}
	// a split again starts the backoff over, and the sends of a busy peer's exchange bound one all the same
	if pending.attempts < maxRetransmits {
		return pending.sent >= maxRetransmitsWhileBusy
	}
	if pending.dpd || !peerAlive {
		return true
	}
	// a peer that keeps authenticated traffic flowing gets more room, bounded since this exchange holds the one outstanding request and a peer answering ESP alone would hold it forever
	// RFC 7296 section 2.1: "IKE is a reliable protocol: the initiator MUST retransmit a request until it either receives a corresponding response or deems the IKE SA to have failed."
	return pending.sent >= maxRetransmitsWhileBusy
}

// onCurrentContext reports whether raw, an IKE message dispatch took, came on the session's current IKE SA
func (s *Session) onCurrentContext(raw []byte) bool {
	hdr, err := decodeHeader(raw)
	return err == nil && s.contextForHeader(hdr) == s.currentContext()
}

// reasks reports whether a liveness check whose sends are spent sends once more, having heard the peer after its last send
// RFC 7296 section 2.4: "Receipt of a fresh cryptographically protected message on an IKE SA or any of its Child SAs ensures liveness of the IKE SA and all of its Child SAs."
// a peer heard after the last send has had nothing to answer since, and the one send more stays within the sends that bound every request, on the current IKE SA alone
func (p *pendingRequest) reasks(current *ikeContext, heard time.Time) bool {
	return p.dpd && !p.reasked && p.sent < maxRetransmitsWhileBusy && p.context == current && heard.After(p.lastSent)
}

func retransmitDelay(first time.Duration, attempt int) time.Duration {
	if attempt <= 1 {
		return first
	}
	return first << min(attempt-1, maxRetransmits-1)
}

// dispatch reports whether raw is a fresh authenticated message on an IKE SA other than one keepReplaced kept, which Run takes as the peer alive
// a fresh request from a new address of the peer's has that address checked, and only the answer to the check moves the endpoint there
// an authenticated repeat may draw the kept response but neither refreshes dead peer detection nor has its source checked, and neither does any message on a kept IKE SA, which the session no longer runs on
// a request on a kept IKE SA that dispatch fails ends that SA alone and never the session, while a Child SA a Delete on it names that the dataplane refuses to close fails the session as one named on the current IKE SA does
// a request on a replaced IKE SA that a record held, past retainedContextDeadline from that SA's retention, is taken by requestPastRetention, and neither it nor a repeat on that SA has its source checked or counts as the peer alive
func (s *Session) dispatch(raw []byte, source transport.Endpoint, pending **pendingRequest) bool {
	// a peer's rekey placed here displaces a retained IKE SA under stateMu, whose end is told once the lock is released
	defer s.tellRetired()
	hdr, err := decodeHeader(raw)
	if err != nil || higherVersion(s.budget, s.mux.SendIKETo, hdr, source) {
		return false
	}
	if hdr.MajorVersion != 2 || hdr.Length != uint32(len(raw)) {
		return false
	}
	ctx := s.contextForHeader(hdr)
	if ctx == nil {
		return false
	}
	kept := s.keptContext(ctx)
	var matching *pendingRequest
	if hdr.IsResponse() {
		matching = *pending
		if hdr.IsInitiator() != ctx.responder || matching == nil || matching.context != ctx ||
			hdr.MessageID != matching.msgID || hdr.ExchangeType != matching.exchange {
			return false
		}
	} else if hdr.IsInitiator() != ctx.responder {
		return false
	}
	outer, err := DecodeMessage(raw)
	if err != nil {
		return false
	}
	queue := &ctx.responseFragments
	var nextPeerMID uint32
	if matching == nil {
		s.stateMu.RLock()
		nextPeerMID = ctx.nextPeerMID
		lastPeerResponseID := ctx.lastPeerResponseID
		s.stateMu.RUnlock()
		if hdr.MessageID != nextPeerMID {
			if nextPeerMID == 0 || hdr.MessageID != nextPeerMID-1 || lastPeerResponseID != hdr.MessageID {
				return false
			}
			// past its retention a replaced IKE SA answers the repeat of the rekey its record keeps the answer to, or of the IKE_FOLLOWUP_KE it answered STATE_NOT_FOUND there, and no other
			past := s.pastRetention(ctx)
			if past && !s.servesRepeat(ctx, hdr.MessageID) {
				dropPastRetention(ctx, hdr.MessageID, "a repeat its record does not serve")
				return false
			}
			// a replay can come from any address, so this send says nothing about the path to the peer
			sent, err := s.repeatAnswer(ctx, raw, outer, source, s.moved(source))
			if err != nil {
				s.fragmentLimit(ctx, hdr.MessageID, err)
				return !kept && !past
			}
			if sent {
				s.repeatAnswered(ctx, hdr.MessageID)
			}
			return false
		}
		queue = &ctx.requestFragments
	}
	message, err := s.open(ctx, queue, raw, outer)
	if err != nil {
		s.fragmentLimit(ctx, hdr.MessageID, err)
		return !kept && !s.pastRetention(ctx)
	}
	if message == nil {
		return false
	}
	message.from = source.AddrPort()
	// a request in fragments is read in the window of its last fragment's arrival, which is now
	if matching == nil && s.pastRetention(ctx) {
		s.requestPastRetention(ctx, hdr, outer, message, nextPeerMID, source)
		return false
	}
	outer, innerFirst, plaintext := message.outer, message.innerFirst, message.plaintext
	inner, err := decodeMessagePlaintext(innerFirst, plaintext)
	// RFC 7296 section 2.2: "In the unlikely event that Message IDs grow too large to fit in 32 bits, the IKE SA MUST be closed or rekeyed."
	// a request at the last Message ID leaves no next one to expect, so the IKE SA closes rather than take it
	if matching == nil && nextPeerMID == maxMessageID && err == nil {
		if kept {
			s.endKept(ctx, errMessageIDExhausted, failedMessageID)
			return false
		}
		s.closeFor(errMessageIDExhausted)
		return true
	}
	if matching == nil {
		s.confirm(ctx)
	}
	// a change of the network or a rekey since the last send counts before the message does
	s.sweepCandidate(*pending)
	arrived := time.Now()
	check, outcome := matching.checking(), checkFatal
	if check != nil && err == nil {
		outcome = check.judge(outer.Payloads, inner, source)
	}
	// RFC 4555 section 3.7: "receiving the INFORMATIONAL response does not tell which address is the working one."
	// an answer from elsewhere says nothing of the address the check went to, whose own answer may yet come, so the check stays outstanding
	// a copy of the ignored answer matches again, so it proves no life and is recorded nowhere
	if outcome == checkElsewhere {
		slog.Debug("ike ignored an answer to a check of the peer's new address that came from another", "peer", check.endpoint, "from", source)
		return false
	}
	// RFC 7296 section 2.23: "otherwise, an attacker can revert the addresses with old replayed packets."
	// a request is new at the Message ID the window expects, and an answer is new because it matched the one request outstanding, which the match consumes
	// only an end that follows moves, and an end that stays still answers each request at its source
	switch {
	case kept:
	case matching == nil:
		s.followRequest(ctx, source, *pending)
	default:
		s.followAnswer(source, check)
	}
	// the peer answered a request that went to the address this end keeps, wherever the answer came from
	// a request goes to a candidate too while one waits, and its answer does not tell which of the two addresses it reached (RFC 4555 section 3.7)
	if matching != nil && matching.doubt != nil && matching.doubt == s.doubt {
		s.doubtEnded = arrived
		s.endDoubt()
	}
	if check != nil {
		s.endCheck(check, outcome, inner)
	}
	if matching == nil && ctx == s.currentContext() {
		s.doubtEndpoint(source)
	}
	if matching != nil {
		// the peer that answered on ctx holds it
		ctx.answered = true
		s.emit("ike.answer", slog.String("exchange", exchangeName(matching.exchange)), slog.Uint64("message_id", uint64(matching.msgID)),
			slog.String("first_out", matching.firstOut.Format(time.RFC3339Nano)))
	}
	if err != nil {
		// section 2.21.3's "the IKE SA is deleted" names the IKE SA the message came on, so a retained one ends alone, as when the peer answers INVALID_SYNTAX on it
		// an answer's SA goes before its request ends, since the rekey waiting on that request releases the SA once it ends, and the SA would then not read as retained here
		lives := s.retire(ctx, retiredFailed, failedSyntax)
		if matching != nil {
			matching.handled()
			matching.result <- requestResult{err: fmt.Errorf("ike: malformed authenticated response: %w", err)}
			*pending = nil
		} else if response, _ := s.refuseRequest(ctx, hdr.MessageID, hdr.ExchangeType, err); response != nil {
			s.answer(response, message.form, source)
		}
		if lives {
			return !kept
		}
		// RFC 7296 section 2.21.3: "If a peer parsing a request notices that it is badly formatted (after it has passed the message authentication code checks and window checks) and it returns an INVALID_SYNTAX notification, then this error notification is considered fatal in both peers, meaning that the IKE SA is deleted without needing an explicit Delete payload."
		// section 2.21.3 on a response with errors: "Because sending such error messages as an INFORMATIONAL exchange might lead to further errors that could cause loops, such errors SHOULD NOT be sent."
		// and: "If errors are seen that indicate that the peers do not have the same state, it might be good to delete the IKE SA to clean up state and start over."
		s.closeFor(fmt.Errorf("ike: the peer's message at Message ID %d does not decode: %w", hdr.MessageID, err))
		return true
	}
	if outcome == checkForged {
		matching.handled()
		*pending = nil
		s.closeForged(ctx, matching)
		return true
	}
	if matching != nil {
		if unsupported, found := firstUnsupportedCritical(outer.Payloads, inner); found {
			matching.handled()
			matching.result <- requestResult{err: fmt.Errorf("ike: response marks unsupported payload type %d critical", unsupported)}
			*pending = nil
			return true
		}
		if _, found := findNotify(inner, N_INVALID_SYNTAX); found {
			matching.handled()
			*pending = nil
			s.endAtInvalidSyntax(ctx, matching, inner)
			return true
		}
		// RFC 7296 section 2.4: "Receipt of a fresh cryptographically protected message on an IKE SA or any of its Child SAs ensures liveness of the IKE SA and all of its Child SAs."
		// so a liveness check refused with any other error proves the peer is there and changes nothing, and the IKE SA a refused Delete ends is gone here all the same
		// nothing reads the answers to these two requests of Run's own, so a refusal is told here
		var refused error
		if matching.dpd || matching.teardown {
			if refused = refusal("INFORMATIONAL", inner); refused != nil && matching.dpd {
				slog.Warn("ike the peer refused a liveness check", "err", refused)
			} else if refused != nil {
				slog.Warn("ike the peer refused the Delete that ends the IKE SA", "err", refused)
			}
		}
		// An unrecognized error notification fails the entire request (RFC 7296 section 3.10.1).
		// A matching refusal completes the question without updating the observation.
		if matching.seen && refused == nil {
			s.noteSeen(matching, inner, source, arrived)
		}
		matching.handled()
		matching.result <- requestResult{inner: inner, late: matching.late()}
		*pending = nil
		return true
	}
	response, err := s.handleRequest(ctx, hdr, outer.Payloads, inner, source)
	if err != nil {
		if response != nil {
			s.answer(response, message.form, source)
		}
		if _, refused := errors.AsType[invalidSyntaxSent](err); refused && s.retire(ctx, retiredFailed, failedSyntax) {
			return !kept
		}
		if kept {
			s.endKept(ctx, err, failedRequest)
			return false
		}
		s.closeFor(err)
		return true
	}
	sent, err := s.keepAnswer(ctx, hdr.MessageID, response, message)
	if err != nil {
		err = fmt.Errorf("ike: keep the answer at Message ID %d: %w", hdr.MessageID, err)
		if kept {
			s.endKept(ctx, err, failedAnswer)
			return false
		}
		s.closeFor(err)
		return true
	}
	s.answeredOn(ctx)
	// a failed reply keeps the session, since the peer retransmits and is answered from the reply kept above
	// the record of sends is about the stored address, so a reply that went to another neither ends an outage of sends there nor starts one, and a kept IKE SA's reply, whose peer the session follows nowhere, counts for neither
	err = s.sendTo(sent.datagrams, source)
	if !kept && transport.SamePeer(source, s.mux.Endpoint()) {
		s.noteSend(err)
	}
	return !kept
}

// endKept warns that the kept IKE SA ctx ends for err, a request on it that failed, and removes ctx through retire where the session still holds it, ending nothing else, so the session runs on over its current IKE SA
// dispatch calls it in place of closing the session for a request on a kept IKE SA at the last Message ID, one whose handling fails other than by an INVALID_SYNTAX refusal on an SA the session still holds, and one whose answer it cannot keep
// failure is the kind ike.sa.retired gives the end
func (s *Session) endKept(ctx *ikeContext, err error, failure string) {
	slog.Warn("ike dropping a replaced IKE SA kept after this end's unanswered Delete, since a request on it failed", "spi", ctx.spiI, "err", err)
	s.retire(ctx, retiredFailed, failure)
}

// fragmentLimit ends ctx's IKE SA, alone where it is not the current one, once the peer's fragments of one message at mid passed reassemblyLimit
// RFC 7383 section 5: "If the peer sends so many fragments that the above condition is not met, the receiver can consider this situation to be either an attack or a broken sender implementation. In either case, the receiver SHOULD drop the connection and discard all the received fragments."
func (s *Session) fragmentLimit(ctx *ikeContext, mid uint32, err error) {
	slog.Warn("ike the peer's fragments of one message passed the reassembly limit, which ends the IKE SA", "message_id", mid, "limit", reassemblyLimit)
	if s.retire(ctx, retiredFailed, failedFragments) {
		return
	}
	s.tellClosed("fragment limit", err)
	s.closeFor(err)
}

// tellClosed records that the IKE SA ends without a Delete, for reason and err
// an IKE SA this end is closing has its end told already, and one whose mux has closed ends for the reason that closed it
func (s *Session) tellClosed(reason string, err error) {
	if !s.closing.Load() && !s.mux.IsClosed() {
		s.emit("ike.sa.closed", slog.String("sa", "ike"), slog.String("reason", reason), slog.String("err", err.Error()))
	}
}

// closeFor closes the mux for err, which Run returns unless an earlier reason is kept
// a message Run's goroutine takes once the mux has closed says nothing of why the session ended
func (s *Session) closeFor(err error) {
	if !s.mux.IsClosed() {
		s.keepReason(err)
	}
	s.mux.Close()
}

// keepReason keeps err as why the session ended where no earlier reason is kept
func (s *Session) keepReason(err error) {
	if s.endedBy == nil {
		s.endedBy = err
	}
}

func (s *Session) contextForHeader(hdr *Header) *ikeContext {
	s.stateMu.RLock()
	defer s.stateMu.RUnlock()
	if hdr.SPIInitiator == s.current.spiI && hdr.SPIResponder == s.current.spiR {
		return s.current
	}
	// past its lifetime a retained IKE SA answers no request, and takes only the answer to this end's own Delete on it
	for _, retained := range []*ikeContext{s.old, s.collision} {
		if retained != nil && hdr.SPIInitiator == retained.spiI && hdr.SPIResponder == retained.spiR && (hdr.IsResponse() || !s.ikeExpired(retained)) {
			return retained
		}
	}
	return nil
}

// keptContext reports whether ctx is a replaced IKE SA keepReplaced kept
func (s *Session) keptContext(ctx *ikeContext) bool {
	s.stateMu.RLock()
	defer s.stateMu.RUnlock()
	return ctx.kept
}

// source is where the datagram that carried the request came from, which an answer to a question in it names
func (s *Session) handleRequest(ctx *ikeContext, hdr *Header, cleartext, inner []RawPayload, source transport.Endpoint) (*outbound, error) {
	if response, rejected, err := s.rejectUnsupportedCritical(ctx, hdr, cleartext, inner); rejected {
		return response, err
	}
	if hdr.ExchangeType == INFORMATIONAL {
		copied := copiedCookies(inner)
		// RFC 7296 section 2.21.2: "In an IKE_AUTH exchange, or in the INFORMATIONAL exchange immediately following it (in case an error happened when processing a response to IKE_AUTH), the UNSUPPORTED_CRITICAL_PAYLOAD, INVALID_SYNTAX, and AUTHENTICATION_FAILED notifications are the only ones to cause the IKE SA to be deleted or not created, without a Delete payload."
		if ctx.answeredAuth && hdr.MessageID == ctx.authMID+1 {
			if notify, ok := authFailure(inner); ok {
				response, err := s.response(ctx, hdr.MessageID, INFORMATIONAL, copied)
				if err != nil {
					return nil, err
				}
				// as the initiator does, this end names the algorithm of its own AUTH the refusal may come from
				if notify == N_AUTHENTICATION_FAILED && s.peerKey.Key != nil {
					return response, fmt.Errorf("ike: peer ended the IKE SA with notify type %d, answering this end's AUTH signed under %s", notify, algorithmName(s.authLocal))
				}
				return response, fmt.Errorf("ike: peer ended the IKE SA with notify type %d", notify)
			}
		}
		logInvalidSPIs(inner)
		// RFC 7296 section 1.4.1: "To delete an SA, an INFORMATIONAL exchange with one or more Delete payloads is sent listing the SPIs (as they would be expected in the headers of inbound packets) of the SAs to be deleted."
		// the ESP SPIs of every Delete payload of the message are one set: a replaced SA and its replacement close together wherever each is named
		var remoteSPIs []uint32
		for _, p := range inner {
			if p.Type != PayloadD {
				continue
			}
			d, err := DecodeDelete(p.Body)
			if err != nil {
				return s.refuseRequest(ctx, hdr.MessageID, INFORMATIONAL, err, copied...)
			}
			if d.Protocol == ProtoIKE {
				// RFC 7296 section 1.4.1: "The response to a request that deletes the IKE SA is an empty INFORMATIONAL response."
				// so this answer copies no COOKIE2
				response, err := s.response(ctx, hdr.MessageID, INFORMATIONAL, nil)
				if err != nil {
					return nil, err
				}
				if s.peerDeletedIKE(ctx) {
					return response, nil
				}
				return response, errPeerDeletedIKE
			}
			if d.Protocol != ProtoESP {
				continue
			}
			for _, spi := range d.SPIs {
				remoteSPIs = append(remoteSPIs, binary.BigEndian.Uint32(spi))
			}
		}
		if s.link != nil {
			return s.answerInLink(ctx, hdr.MessageID, inner, source, copied)
		}
		// a message that deletes no Child SA, a liveness check and a question among them, is answered without the Child SA lock an install holds across its dataplane callback
		if len(remoteSPIs) == 0 {
			return s.response(ctx, hdr.MessageID, INFORMATIONAL, append(s.seenAnswer(inner, source), copied...))
		}
		// RFC 7296 section 1.4.1: "Deleting an IKE SA implicitly closes any remaining Child SAs negotiated under it."
		// a Child SA the dataplane refuses to close is left out of the answer, and the IKE SA's Delete that follows it closes every Child SA
		localSPIs, err := s.deleteChildren(remoteSPIs)
		if err != nil {
			s.ChildFailed(fmt.Errorf("ike: close a Child SA the peer deleted: %w", err))
		}
		var responseSPIs [][]byte
		for _, localSPI := range localSPIs {
			spi := make([]byte, 4)
			binary.BigEndian.PutUint32(spi, localSPI)
			responseSPIs = append(responseSPIs, spi)
		}
		var responsePayloads []RawPayload
		if len(responseSPIs) > 0 {
			responsePayloads = []RawPayload{{Type: PayloadD, Body: EncodeDelete(Delete{Protocol: ProtoESP, SPIs: responseSPIs})}}
		}
		return s.response(ctx, hdr.MessageID, INFORMATIONAL, append(responsePayloads, copied...))
	}
	// a link exchange has no key exchange state, and RFC 9370 section 2.2.4 on STATE_NOT_FOUND: "This is an error notification that is not fatal to the IKE SA."
	if hdr.ExchangeType == IKE_FOLLOWUP_KE {
		return s.handleFollowup(ctx, hdr.MessageID, inner)
	}
	if s.link != nil {
		return s.refuseRequest(ctx, hdr.MessageID, hdr.ExchangeType, errLinkRequest)
	}
	if hdr.ExchangeType == CREATE_CHILD_SA {
		if sa := findType(inner, PayloadSA); sa != nil {
			props, err := DecodeSA(sa.Body)
			if err == nil && len(props) > 0 && props[0].Protocol == ProtoIKE {
				return s.handleIKERekey(ctx, hdr.MessageID, inner)
			}
		}
		return s.handleChildRekey(ctx, hdr.MessageID, inner)
	}
	return s.refuseRequest(ctx, hdr.MessageID, hdr.ExchangeType, fmt.Errorf("ike: unsupported exchange type %d", hdr.ExchangeType))
}

// refuseRequest answers a request with INVALID_SYNTAX and copied, the COOKIE2 of an INFORMATIONAL one, and the error it returns, why, ends the IKE SA
// RFC 7296 section 2.21.3: "If a peer parsing a request notices that it is badly formatted (after it has passed the message authentication code checks and window checks) and it returns an INVALID_SYNTAX notification, then this error notification is considered fatal in both peers, meaning that the IKE SA is deleted without needing an explicit Delete payload."
// section 3.10.1 on INVALID_SYNTAX: "To aid debugging, more detailed error information should be written to a console or log."
func (s *Session) refuseRequest(ctx *ikeContext, msgID uint32, exchange ExchangeType, why error, copied ...RawPayload) (*outbound, error) {
	response, err := s.responseNotifyData(ctx, msgID, exchange, N_INVALID_SYNTAX, nil, copied...)
	if err != nil {
		return nil, err
	}
	slog.Warn("ike answered a request with INVALID_SYNTAX and ends the IKE SA", "exchange", exchange, "err", why)
	return response, invalidSyntaxSent{why}
}

// invalidSyntaxSent is why refuseRequest answered INVALID_SYNTAX, which tells dispatch to end the IKE SA the request came on
type invalidSyntaxSent struct{ error }

func (e invalidSyntaxSent) Unwrap() error { return e.error }

// endAtInvalidSyntax deletes ctx, whose peer answered this end's request with INVALID_SYNTAX, with no Delete: a retained IKE SA here, and the current one as Run returns
// RFC 7296 section 2.21.3: "If a peer parsing a request notices that it is badly formatted (after it has passed the message authentication code checks and window checks) and it returns an INVALID_SYNTAX notification, then this error notification is considered fatal in both peers, meaning that the IKE SA is deleted without needing an explicit Delete payload."
// a retained IKE SA is one this end is deleting already, and its request reads the answer as any other refusal
func (s *Session) endAtInvalidSyntax(ctx *ikeContext, request *pendingRequest, answer []RawPayload) {
	slog.Warn("ike the peer answered INVALID_SYNTAX, which ends the IKE SA without a Delete", "exchange", request.exchange, "spi", ctx.spiI)
	if s.retire(ctx, retiredUnanswered, "") {
		request.result <- requestResult{inner: answer}
		return
	}
	request.result <- requestResult{err: errAnsweredInvalidSyntax}
	s.tellClosed("invalid syntax", errAnsweredInvalidSyntax)
	s.answeredInvalidSyntax = true
}

func authFailure(payloads []RawPayload) (NotifyType, bool) {
	return findNotify(payloads, N_UNSUPPORTED_CRITICAL_PAYLOAD, N_INVALID_SYNTAX, N_AUTHENTICATION_FAILED)
}

// findNotify returns the type of the first notify in payloads that is one of types, passing over a notify that does not decode
func findNotify(payloads []RawPayload, types ...NotifyType) (NotifyType, bool) {
	for _, payload := range payloads {
		if payload.Type != PayloadN {
			continue
		}
		if notify, err := DecodeNotify(payload.Body); err == nil && slices.Contains(types, notify.Type) && (notify.Type != N_INITIAL_CONTACT || len(notify.SPI) == 0) {
			return notify.Type, true
		}
	}
	return 0, false
}

// RFC 7296 section 3.2 on the critical bit: "MUST be ignored by the recipient if the recipient understands the payload type code."
// section 3.2: "The reasoning behind not setting the critical bit for payloads defined in this document is that all implementations MUST understand all payload types defined in this document and therefore must ignore the critical bit's value."
// section 4: "If the critical bit is set in an unsupported payload header, all implementations MUST reject the messages containing those payloads."
// the types defined there run from SA to EAP, and this end skips the ones it does not act on: CERT, CERTREQ, V, CP and EAP
// RFC 7383 section 2.5: "The Encrypted Fragment payload is denoted SKF{...}, and its payload type is 53."
// SKF is a type this end reassembles and so understands
func supportedPayloadType(payloadType PayloadType) bool {
	return payloadType >= PayloadSA && payloadType <= PayloadEAP || payloadType == PayloadSKF
}

// RFC 7296 section 2.5: "If the critical flag is set and the payload type is unrecognized, the message MUST be rejected and the response to the IKE request containing that payload MUST include a Notify payload UNSUPPORTED_CRITICAL_PAYLOAD, indicating an unsupported critical payload was included. In that Notify payload, the Notification Data contains the one-octet payload type."
func (s *Session) rejectUnsupportedCritical(ctx *ikeContext, hdr *Header, cleartext, inner []RawPayload) (*outbound, bool, error) {
	unsupported, found := firstUnsupportedCritical(cleartext, inner)
	if !found {
		return nil, false, nil
	}
	var copied []RawPayload
	if hdr.ExchangeType == INFORMATIONAL {
		copied = copiedCookies(inner)
	}
	response, err := s.responseNotifyData(ctx, hdr.MessageID, hdr.ExchangeType, N_UNSUPPORTED_CRITICAL_PAYLOAD, []byte{byte(unsupported)}, copied...)
	return response, true, err
}

func (s *Session) response(ctx *ikeContext, msgID uint32, exchange ExchangeType, inner []RawPayload) (*outbound, error) {
	flags := uint8(FlagResponse)
	if !ctx.responder {
		flags |= FlagInitiator
	}
	hdr := Header{SPIInitiator: ctx.spiI, SPIResponder: ctx.spiR, ExchangeType: exchange, Flags: flags, MessageID: msgID}
	message, err := ctx.seal(ctx.localEncryptionKey(), hdr, inner)
	if err != nil {
		return nil, fmt.Errorf("ike: build response: %w", err)
	}
	return message, nil
}

func (ctx *ikeContext) localEncryptionKey() []byte {
	if ctx.responder {
		return ctx.sker
	}
	return ctx.skei
}

func (ctx *ikeContext) peerEncryptionKey() []byte {
	if ctx.responder {
		return ctx.skei
	}
	return ctx.sker
}

func (s *Session) responseNotify(ctx *ikeContext, msgID uint32, exchange ExchangeType, notifyType NotifyType) (*outbound, error) {
	return s.responseNotifyData(ctx, msgID, exchange, notifyType, nil)
}

func (s *Session) responseNotifyData(ctx *ikeContext, msgID uint32, exchange ExchangeType, notifyType NotifyType, data []byte, copied ...RawPayload) (*outbound, error) {
	return s.response(ctx, msgID, exchange, append([]RawPayload{{Type: PayloadN, Body: EncodeNotify(Notify{Type: notifyType, Data: data})}}, copied...))
}

func (s *Session) responseNotifySA(ctx *ikeContext, msgID uint32, exchange ExchangeType, notifyType NotifyType, protocol ProtocolID, spi []byte) (*outbound, error) {
	return s.response(ctx, msgID, exchange, []RawPayload{{Type: PayloadN, Body: EncodeNotify(Notify{Protocol: protocol, SPI: spi, Type: notifyType})}})
}

// DeleteIKE ends the IKE SA with a Delete and returns the peer's refusal of it, after which the IKE SA is gone here all the same
// RFC 7296 section 1.4.1: "Deleting an IKE SA implicitly closes any remaining Child SAs negotiated under it."
// the caller bounds how long the exchange may take
func (s *Session) DeleteIKE() error {
	s.deleteIKEOnce.Do(func() {
		s.deleteIKEErr = s.deleteIKE()
		if s.deleteIKEErr != nil && s.deleteIKEErr != errTerminalDeleteClaimed {
			_ = s.mux.Close()
		}
	})
	return s.deleteIKEErr
}

func (s *Session) deleteIKE() error {
	// a rekey that lost to the peer's chain holds requestMu until the IKE SA starts to close, so the close starts before the wait for requestMu
	s.startClosing()
	s.requestMu.Lock()
	defer s.requestMu.Unlock()
	s.serveMu.Lock()
	if !s.terminalDeleteClaimed.CompareAndSwap(false, true) {
		s.serveMu.Unlock()
		return errTerminalDeleteClaimed
	}
	payloads := deleteIKEPayloads()
	if s.serving.Load() {
		s.serveMu.Unlock()
		answer, err := s.requestLocked(INFORMATIONAL, payloads)
		if err != nil {
			return err
		}
		if err := refusal("INFORMATIONAL", answer); err != nil {
			slog.Warn("ike the peer refused the Delete that ends the IKE SA", "err", err)
			return err
		}
		return nil
	}
	// before Run serves the session nothing drains the request queue, so a Delete sent through it would never go out
	// a Run starting meanwhile finds the claim and closes the mux, so serveMu stays held until this Delete is out
	defer s.serveMu.Unlock()
	return s.sendUnansweredRequestLocked(payloads)
}

// queuedDelete takes the Delete of the current IKE SA a caller queued, nil where the queue holds none
// a request of any other kind it takes is refused, since the IKE SA is closing
func (s *Session) queuedDelete() *localRequest {
	select {
	case req := <-s.requests:
		if deletesIKE(req.inner) && req.context == s.currentContext() {
			return req
		}
		err := error(errors.New("ike: the IKE SA is closing"))
		if req.exchange == CREATE_CHILD_SA {
			err = childUnsentError{err}
		}
		req.result <- requestResult{err: err}
	default:
	}
	return nil
}

// EndAtInitialContact has Run end the session without a Delete, for a newer IKE SA on its path whose IKE_AUTH carried the peer's INITIAL_CONTACT
// RFC 7296 section 2.4: "the recipient MAY use this information to delete any other IKE SAs it has to the same authenticated identity without waiting for a timeout"
// it never blocks
func (s *Session) EndAtInitialContact() {
	select {
	case s.contacted <- struct{}{}:
	default:
	}
}

// ErrSourceLost ends a session once this host lost the address the session keeps to
var ErrSourceLost = errors.New("ike: this host lost the address the session sends from")

// EndAtLostSource has Run end the session without a Delete, for a caller that saw the interface of the address the session keeps to lose it
// linux sends on from an address another interface took, so no send tells the session of that
// it never blocks
func (s *Session) EndAtLostSource() {
	select {
	case s.sourceLost <- struct{}{}:
	default:
	}
}

// closingSignal is closed once the IKE SA starts to close
func (s *Session) closingSignal() chan struct{} {
	s.closedMu.Lock()
	defer s.closedMu.Unlock()
	if s.closed == nil {
		s.closed = make(chan struct{})
	}
	return s.closed
}

// startClosing marks the IKE SA closing and wakes what waits on closingSignal
func (s *Session) startClosing() {
	s.closing.Store(true)
	closed := s.closingSignal()
	s.closedMu.Lock()
	defer s.closedMu.Unlock()
	select {
	case <-closed:
	default:
		close(closed)
	}
}

// sendUnansweredRequest sends one encrypted request and waits for no response
func (s *Session) sendUnansweredRequest(inner []RawPayload) error {
	s.requestMu.Lock()
	defer s.requestMu.Unlock()
	return s.sendUnansweredRequestLocked(inner)
}

func (s *Session) sendUnansweredRequestLocked(inner []RawPayload) error {
	if deletesIKE(inner) && s.oldDeleteBlocked.Load() {
		return errOldDeleteBlocked
	}
	ctx := s.currentContext()
	ctx.localMIDMu.Lock()
	defer ctx.localMIDMu.Unlock()
	flags := uint8(0)
	if !ctx.responder {
		flags = FlagInitiator
	}
	header := Header{
		SPIInitiator: ctx.spiI,
		SPIResponder: ctx.spiR,
		ExchangeType: INFORMATIONAL,
		Flags:        flags,
		MessageID:    ctx.nextLocalMID,
	}
	sent, err := s.sealRequest(ctx, header, inner)
	if err != nil {
		return fmt.Errorf("ike: build IKE Delete: %w", err)
	}
	ctx.nextLocalMID++
	return s.send(sent.datagrams)
}
