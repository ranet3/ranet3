// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/srv6"
)

var (
	errPassWait  = fmt.Errorf("the wait of %s for the reconciler's pass expired", control.Spelled(control.PassWait))
	errAskedLate = askedLate(control.PassWait)
	errExitLate  = askedLate(control.ExitWait)
	errClearLate = errors.New("the reconciler was still deleting the kill switch when the time this one waits from when it is asked was over, so it started nothing")
	errYielded   = errors.New("a down, a disable of the reconciler or the daemon's stop came first")
	// errReloadPending is specific to leaving the wait for the proposed cap.table without taking the answer.
	errReloadPending = errors.New("the reload is pending")
	// ErrChoiceEnd is in the error of a reload that applied. The next reload without cap.exit tries the end again.
	ErrChoiceEnd = errors.New("the reload is applied, but the saved exit choice did not end")
	// errBackUnjudged joins the refusal when shutdown ends the wait without a restoration answer.
	errBackUnjudged = errors.New("config: this node stopped before the reconciler had judged the cap.table before the reload")
)

func askedLate(wait time.Duration) error {
	return fmt.Errorf("the commands before this one held the node for %s, as long as this one waits from when it is asked, so it started nothing", control.Spelled(wait))
}

// passBudget charges time spent waiting for reloadMu against control.PassWait.
// The caller holds reloadMu until it calls done. A late caller starts nothing.
func (c *Client) passBudget(asked time.Time) (wait context.Context, done func(), late error) {
	end := asked.Add(control.PassWait)
	if !time.Now().Before(end) {
		return nil, func() {}, errAskedLate
	}
	start := c.passes
	if start == nil {
		start = func() (context.Context, context.CancelFunc) {
			return context.WithDeadlineCause(context.Background(), end, errPassWait)
		}
	}
	base, stop := start()
	wait, cut := context.WithCancelCause(base)
	c.waitMu.Lock()
	c.waitCut = func() { cut(errYielded) }
	yield := c.yields > 0
	c.waitMu.Unlock()
	if yield {
		cut(errYielded)
	}
	return wait, func() {
		c.waitMu.Lock()
		c.waitCut = nil
		c.waitMu.Unlock()
		cut(nil)
		stop()
	}, nil
}

// lockAhead interrupts current and new pass waits until it acquires
// reloadMu. Registration gives no priority on the lock.
func (c *Client) lockAhead() {
	c.waitMu.Lock()
	c.yields++
	c.wakeTableWriters()
	if c.waitCut != nil {
		c.waitCut()
	}
	c.waitMu.Unlock()
	c.reloadMu.Lock()
	c.waitMu.Lock()
	c.yields--
	c.waitMu.Unlock()
}

// lockUntil waits for reloadMu until ctx ends and reports whether the caller holds it. It lets go of a lock that comes behind that end.
func (c *Client) lockUntil(ctx context.Context) bool {
	locked := make(chan struct{})
	go func() {
		c.reloadMu.Lock()
		select {
		case locked <- struct{}{}:
		case <-ctx.Done():
			c.reloadMu.Unlock()
		}
	}()
	select {
	case <-locked:
	case <-ctx.Done():
		return false
	}
	if ctx.Err() != nil {
		c.reloadMu.Unlock()
		return false
	}
	return true
}

// yielding reports that a caller of lockAhead waits for reloadMu, which the caller holds.
func (c *Client) yielding() bool {
	c.waitMu.Lock()
	defer c.waitMu.Unlock()
	return c.yields > 0
}

// awaitPass takes an answer that is there as the wait ends. left means that
// none was.
func awaitPass(wait context.Context, answer <-chan error) (left bool, err error) {
	select {
	case err := <-answer:
		return false, err
	case <-wait.Done():
		select {
		case err := <-answer:
			return false, err
		default:
			return true, nil
		}
	}
}

// pendingReload covers one table until the daemon records the outcome or starts restoration.
type pendingReload struct {
	run *reloadRun
	// answer is for the proposed cap.table when refusal is nil and for the previous one otherwise.
	answer <-chan error
	final  bool
	// refusal includes any rollback failures known when restoration went pending.
	refusal error
	// Shutdown can end this record without a restoration result.
	// reloadMu guards stopped, which reports whether stop has been closed.
	stop    chan struct{}
	stopped bool
	// done closes after this worker publishes its status and event. A refusal may already have started a restoration worker.
	done chan struct{}
}

// c.reloadMu is held
func (c *Client) refuseWhilePending(verb string) error {
	if c.pending == nil {
		return nil
	}
	reason := "still waits for the reconciler's decision on its cap.table to be recorded"
	if c.pending.refusal != nil {
		reason = "was refused and still waits for the reconciler's decision on the cap.table before the reload to be recorded"
	}
	return fmt.Errorf("control: the reload of %s asked at %s %s, so this node cannot %s until ranet3 status --long shows how that reload ended",
		c.pending.run.path, stamp(c.pending.run.asked), reason, verb)
}

// reloadRun spans the handover of the proposed cap.table and any restoration of the previous one.
type reloadRun struct {
	path string
	// asked is when the reload was asked
	asked      time.Time
	release    func()
	oldView    *servingState
	cfg        *config.Config
	result     TrustResult
	validation membershipProblems
	device     deviceBefore
	tun        tunPlan
	table      reloadTable
	// retabled says the reconciler took the reload's cap.table, which a later refusal hands back
	retabled bool
	// judged says the reconciler owed the reload's cap.table an answer and accepted it, behind which the antispoof filter
	// lets go of every overlay but its own and Client.tableApart ends
	judged bool
	// border keeps the filter state between the request ahead of the table
	// and the one behind it
	border borderLeg
	// behindStop says what is left of the reload began once the daemon's stop had, so it leaves the dialers to the stop
	behindStop bool
	// handed says that the reload's table went out, and followed and carried are the tun's steering and Client.carries before (refuseAhead)
	handed   bool
	followed *srv6.SteerTable
	carried  string
	// back carries the reconciler's answer to the cap.table before, which a refusal handed back and the reload's wait did not see
	back <-chan error
	// returned says that the reconciler took that table again, or has yet to answer for it
	returned bool
	// wait is the reload's budget for the reconciler's passes, ended once the reload has answered
	wait context.Context
	// applied and stage go into the event of the reload's end
	applied []string
	stage   string
	// tunMTU is the MTU the device reads back after it refused a write, zero where it cannot answer
	tunMTU int
}

// releaseReload requires reloadMu.
func (c *Client) releaseReload(run *reloadRun) {
	if c.pending != nil && c.pending.run == run {
		return
	}
	if release := run.release; release != nil {
		run.release = nil
		release()
	}
}

// emit records how the reload ended, or that it is pending
func (run *reloadRun) emit(bus *events.Bus, err error) {
	attrs := []slog.Attr{slog.String("path", run.path)}
	if len(run.applied) > 0 {
		attrs = append(attrs, slog.String("applied", strings.Join(run.applied, ",")))
	}
	switch {
	case errors.Is(err, errReloadPending):
		attrs = append(attrs, slog.String("state", control.ReloadPending))
	case errors.Is(err, ErrChoiceEnd):
		attrs = append(attrs, slog.String("state", control.ReloadApplied), slog.String("err", err.Error()))
	case err != nil:
		attrs = append(attrs, slog.String("err", err.Error()))
		if run.stage != "" {
			attrs = append(attrs, slog.String("stage", run.stage))
		}
		if run.tunMTU > 0 {
			attrs = append(attrs, slog.Int("tun_mtu", run.tunMTU))
		}
	}
	bus.Emit("daemon.reload", "", attrs...)
}

// refuseTable ends run at a cap.table the reconciler refused with err, and puts the antispoof filter back as the reload
// found it. Where the reconciler could not restore from the refusal, the filter stays inside every overlay. That and a
// filter that does not go back each set Client.tableApart and keep the reload in the status.
// c.reloadMu is held
func (c *Client) refuseTable(run *reloadRun, err error) error {
	switch {
	case errors.Is(err, kernel.ErrUnrestored):
		c.tableApart = true
		c.keepRefused(run, err)
	case run.border.across:
		if borderErr := c.applyBorder(run.border.back); borderErr != nil {
			err = c.stopUnread(errors.Join(err, fmt.Errorf("config: restore after reload failure: %w", borderErr)))
			c.tableApart = true
			c.keepRefused(run, err)
		}
	}
	c.endRefusal(run, !errors.Is(err, kernel.ErrUnrestored))
	c.outdate()
	// The hand-over ended what the last report had settled (refuseAhead), so followExit has to read of the request again.
	c.reread()
	run.stage = "retable"
	run.result.ApplyFailure(run.stage)
	c.refusedTrust(run.result)
	emitTrustEvents(c.events, run.result)
	return err
}

// hold leaves the proposed table pending when the wait ends without taking the answer.
// c.reloadMu is held
func (c *Client) hold(run *reloadRun, answer <-chan error) {
	slog.Info(fmt.Sprintf("reload of %s is pending after its wait for the reconciler ended", run.path))
	c.keep(&pendingReload{run: run, answer: answer})
}

// awaitFinal requires reloadMu. The first and final proposals share one
// worker so a stop already waiting on done also joins the final decision.
func (c *Client) awaitFinal(run *reloadRun, answer <-chan error) error {
	if answer == nil {
		return nil
	}
	left, err := awaitPass(run.wait, answer)
	if left {
		next := &pendingReload{run: run, answer: answer, final: true}
		if held := c.pending; held != nil {
			next.stop, next.done, next.stopped = held.stop, held.done, held.stopped
			c.pending = next
		} else {
			c.keep(next)
		}
		return fmt.Errorf("config: %w, since %w", errReloadPending, context.Cause(run.wait))
	}
	if stopped := unjudgedReload(true, err); stopped != nil {
		c.endRefusal(run, false)
		return stopped
	}
	if err != nil {
		return c.refuseFinal(run, err)
	}
	return nil
}

func unjudgedReload(received bool, answer error) error {
	if received && !errors.Is(answer, kernel.ErrStopping) && !errors.Is(answer, kernel.ErrTableLeft) {
		return nil
	}
	err := errors.New("config: this node stopped before the reconciler had judged the reload's cap.table")
	if answer != nil && answer != kernel.ErrStopping && answer != kernel.ErrTableLeft {
		return errors.Join(err, answer)
	}
	return err
}

// keep requires reloadMu. After receipt the reload stays pending until
// conclude publishes the outcome or hands restoration to another worker
// under reloadMu.
func (c *Client) keep(held *pendingReload) {
	held.stop, held.done = make(chan struct{}), make(chan struct{})
	c.pending = held
	status := &control.ReloadStatus{Path: held.run.path, Since: held.run.asked, State: control.ReloadPending}
	if held.refusal != nil {
		status.State, status.Error = control.ReloadRestoring, held.refusal.Error()
	}
	c.lateReload.Store(status)
	go func() {
		defer close(held.done)
		for current := held; current != nil; {
			judged, err := c.waitPending(current)
			c.reloadMu.Lock()
			current = c.conclude(current, judged, err)
			c.reloadMu.Unlock()
		}
	}()
}

// waitPending runs without reloadMu, including during withdrawal.
func (c *Client) waitPending(held *pendingReload) (judged bool, err error) {
	select {
	case err := <-held.answer:
		return true, err
	case <-held.stop:
	}
	if !c.leaves(held) {
		return true, <-held.answer
	}
	// A ready answer still counts even when shutdown can proceed without it.
	select {
	case err := <-held.answer:
		return true, err
	default:
		return false, nil
	}
}

// conclude requires reloadMu and returns only a successor owned by the same worker.
func (c *Client) conclude(held *pendingReload, judged bool, err error) *pendingReload {
	run := held.run
	defer c.releaseReload(run)
	if held.refusal != nil {
		outcome := held.refusal
		switch {
		case !judged:
			outcome = errors.Join(outcome, errBackUnjudged)
		case err != nil:
			outcome = errors.Join(outcome, fmt.Errorf("config: the cap.table before the reload could not be put back: %w", err))
			c.overtake(run, outcome)
		}
		c.endRefusal(run, judged && err == nil)
		c.events.Emit("daemon.reload", "", slog.String("path", run.path), slog.String("err", outcome.Error()), slog.String("stage", "retable back"))
		c.settle(run, outcome)
		return nil
	}
	stopped := unjudgedReload(judged, err)
	switch {
	case stopped != nil:
		err = stopped
		c.endRefusal(run, false)
	case err != nil && held.final:
		err = c.refuseFinal(run, err)
	case err != nil:
		err = c.refuseTable(run, err)
	default:
		// Shutdown cannot cancel the remaining reload steps after confirmation.
		if c.stopBegun.Load() {
			c.sessions.hurry()
			run.behindStop = true
		}
		if held.final {
			err = c.publishReload(run, true)
		} else {
			run.retabled, run.judged = true, true
			err = c.finish(run)
			if next := c.pending; next != nil && next.final && next.done == held.done {
				return next
			}
		}
	}
	run.emit(c.events, err)
	// A refusal can leave the same reload pending on the previous table.
	if c.pending == held {
		c.settle(run, err)
	}
	return nil
}

// leaves reports whether shutdown can proceed without the answer.
// Restoration stays with the reconciler even if the worker stops waiting.
func (c *Client) leaves(held *pendingReload) bool {
	leave := c.reconcilerNow().Leave
	return held.refusal != nil || leave == nil || leave(held.answer)
}

// endPending requires reloadMu. Release it before waiting so the
// worker can publish the outcome.
func (c *Client) endPending() <-chan struct{} {
	held := c.pending
	if held == nil {
		return nil
	}
	if !held.stopped {
		held.stopped = true
		close(held.stop)
	}
	return held.done
}

// retableBack requires reloadMu and the reload's writer reservation.
// The proposal has not replaced c.requested, and a pending reload excludes
// other writers. The served file alone cannot recover the choice or stamp.
// judged requires an answer accepting the table. If the original wait
// leaves the answer unread, run.back passes its channel to owed.
func (c *Client) retableBack(run *reloadRun) (judged bool, err error) {
	served := run.oldView.cfg
	table := c.requested.table
	switch {
	case served.Cap.Table == nil:
		return false, errors.New("client: cannot restore cap.table because the served configuration lacks it")
	case table == nil:
		return false, errors.New("client: cannot restore cap.table without the previously requested table")
	case table.ExitChange() == 0:
		return false, errors.New("client: cannot restore cap.table with a zero exit change")
	}
	set := c.reconcilerNow().Table
	if set == nil {
		return false, errors.New("client: no reconciler can take the previous cap.table")
	}
	answer, err := set(*table, served.Overlay, served.Routes().Announced())
	if err != nil {
		return false, err
	}
	c.handedAgain()
	if answer == nil {
		run.returned = true
		return false, nil
	}
	left, err := awaitPass(run.wait, answer)
	run.returned = left || err == nil
	if left {
		run.back = answer
	}
	return !left && err == nil, err
}

// owed returns the refusal immediately even when restoration is pending.
// If shutdown has stopped this record, no new worker can take over restoration.
// c.reloadMu is held
func (c *Client) owed(run *reloadRun, refusal error) error {
	if run.back == nil {
		return refusal
	}
	if c.pending != nil && c.pending.stopped {
		c.endRefusal(run, false)
		return errors.Join(refusal, errBackUnjudged)
	}
	c.keep(&pendingReload{run: run, answer: run.back, refusal: refusal})
	return errors.Join(refusal, errors.New("config: the daemon has not recorded a result for restoring the previous cap.table"))
}

// keepRefused has the status show run as refused with err, for a reload whose
// way back failed: the node then serves a file that the reconciler's table,
// the antispoof filter or the tun may not be of. It records nothing where that
// is no end yet: owed shows a way back left pending next, and the worker of a
// pending reload records the end itself.
// c.reloadMu is held
func (c *Client) keepRefused(run *reloadRun, err error) {
	if c.pending != nil || run.back != nil {
		return
	}
	c.lateReload.Store(refusedReload(run, err))
}

func refusedReload(run *reloadRun, err error) *control.ReloadStatus {
	return &control.ReloadStatus{Path: run.path, Since: run.asked, State: control.ReloadRefused, At: time.Now().UTC(), Error: err.Error()}
}

// settle ends the pending reload run with err as its outcome, which the status keeps as Client.lateReload gives
// c.reloadMu is held
func (c *Client) settle(run *reloadRun, err error) {
	c.pending = nil
	late := &control.ReloadStatus{Path: run.path, Since: run.asked, State: control.ReloadApplied, At: time.Now().UTC()}
	switch {
	case errors.Is(err, ErrChoiceEnd):
		late.Error = err.Error()
		slog.Warn("reload that outlasted its wait for the reconciler is applied with an error", "path", run.path, "err", err)
	case err != nil:
		late.State, late.Error = control.ReloadRefused, err.Error()
		slog.Warn("reload that outlasted its wait for the reconciler is refused", "path", run.path, "err", err)
	default:
		slog.Info(fmt.Sprintf("reload of %s that outlasted its wait for the reconciler is applied", run.path))
	}
	c.lateReload.Store(late)
	// steering can have been started meanwhile
	c.capture()
	// What an earlier request owes waited for this reload to end.
	c.publishExit(c.readExit())
}
