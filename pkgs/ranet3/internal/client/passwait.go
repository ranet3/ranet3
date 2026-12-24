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
)

var (
	errPassWait  = fmt.Errorf("the wait of %s for the reconciler's pass expired", control.Spelled(control.PassWait))
	errAskedLate = fmt.Errorf("the commands before this one held the node for %s, as long as this one waits from when it is asked, so it started nothing",
		control.Spelled(control.PassWait))
	errYielded = errors.New("a down, a disable of the reconciler or the daemon's stop came first")
	// errReloadPending is specific to leaving the wait for the proposed cap.table without taking the answer.
	errReloadPending = errors.New("the reload is pending")
	// errBackUnjudged joins the refusal when shutdown ends the wait without a restoration answer.
	errBackUnjudged = errors.New("config: this node stopped before the reconciler had judged the cap.table before the reload")
)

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
	if c.waitCut != nil {
		c.waitCut()
	}
	c.waitMu.Unlock()
	c.reloadMu.Lock()
	c.waitMu.Lock()
	c.yields--
	c.waitMu.Unlock()
}

// awaitPass prefers an answer ready on entry. If cancellation wins later,
// left means the caller took no answer, even if one is now ready.
func awaitPass(wait context.Context, answer <-chan error) (left bool, err error) {
	select {
	case err := <-answer:
		return false, err
	default:
	}
	select {
	case err := <-answer:
		return false, err
	case <-wait.Done():
		return true, nil
	}
}

// pendingReload covers one table until the daemon records the outcome or starts restoration.
type pendingReload struct {
	run *reloadRun
	// answer is for the proposed cap.table when refusal is nil and for the previous one otherwise.
	answer <-chan error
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
	oldView    *servingState
	cfg        *config.Config
	result     TrustResult
	validation membershipProblems
	tun        tunPlan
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
	// back carries the reconciler's answer to the cap.table before, which a refusal handed back and the reload's wait did not see
	back <-chan error
	// wait is the reload's budget for the reconciler's passes, ended once the reload has answered
	wait context.Context
	// applied and stage go into the event of the reload's end
	applied []string
	stage   string
	// tunMTU is the MTU the device reads back after it refused a write, zero where it cannot answer
	tunMTU int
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
		var err error
		judged := true
		select {
		case err = <-held.answer:
		case <-held.stop:
			if c.leaves(held) {
				// A ready answer still counts even when shutdown can proceed without it.
				select {
				case err = <-held.answer:
				default:
					judged = false
				}
			} else {
				// The required answer can still be a refusal.
				err = <-held.answer
			}
		}
		c.reloadMu.Lock()
		defer c.reloadMu.Unlock()
		c.conclude(held, judged, err)
	}()
}

// conclude requires reloadMu.
func (c *Client) conclude(held *pendingReload, judged bool, err error) {
	run := held.run
	unjudged := !judged || errors.Is(err, kernel.ErrStopping) || errors.Is(err, kernel.ErrTableLeft)
	if held.refusal != nil {
		outcome := held.refusal
		switch {
		case !judged:
			outcome = errors.Join(outcome, errBackUnjudged)
		case err != nil:
			outcome = errors.Join(outcome, fmt.Errorf("config: the cap.table before the reload could not be put back: %w", err))
		}
		c.events.Emit("daemon.reload", "", slog.String("path", run.path), slog.String("err", outcome.Error()), slog.String("stage", "retable back"))
		c.settle(run, outcome)
		return
	}
	switch {
	case unjudged:
		answer := err
		err = errors.New("config: this node stopped before the reconciler had judged the reload's cap.table")
		if answer != nil && answer != kernel.ErrStopping && answer != kernel.ErrTableLeft {
			err = errors.Join(err, answer)
		}
	case err != nil:
		err = c.refuseTable(run, err)
	default:
		// Shutdown cannot cancel the remaining reload steps after confirmation.
		if c.stopBegun.Load() {
			c.sessions.hurry()
			run.behindStop = true
		}
		run.retabled, run.judged = true, true
		err = c.finish(run)
	}
	run.emit(c.events, err)
	// A refusal can leave the same reload pending on the previous table.
	if c.pending == held {
		c.settle(run, err)
	}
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

// retableBack requires reloadMu. Restoration shares the original wait
// budget. If the answer is unread, run.back passes the channel to owed.
// judged says the reconciler owed the table an answer and accepted it.
func (c *Client) retableBack(run *reloadRun) (judged bool, err error) {
	answer, err := c.retable(run.cfg, run.oldView.cfg)
	if err != nil || answer == nil {
		return false, err
	}
	left, err := awaitPass(run.wait, answer)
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
	c.lateReload.Store(&control.ReloadStatus{Path: run.path, Since: run.asked, State: control.ReloadRefused, At: time.Now().UTC(), Error: err.Error()})
}

// settle ends the pending reload run with err as its outcome, which the status keeps as Client.lateReload gives
// c.reloadMu is held
func (c *Client) settle(run *reloadRun, err error) {
	c.pending = nil
	late := &control.ReloadStatus{Path: run.path, Since: run.asked, State: control.ReloadApplied, At: time.Now().UTC()}
	if err != nil {
		late.State, late.Error = control.ReloadRefused, err.Error()
		slog.Warn("reload that outlasted its wait for the reconciler is refused", "path", run.path, "err", err)
	} else {
		slog.Info(fmt.Sprintf("reload of %s that outlasted its wait for the reconciler is applied", run.path))
	}
	c.lateReload.Store(late)
}
