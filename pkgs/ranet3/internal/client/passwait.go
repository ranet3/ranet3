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

// This file is the wait a reload, an up and an enable of the reconciler give its passes, and the reload that outlasts it.
// Under a sourced key the reconciler judges a cap.table or an enable in one pass and answers when that pass ends.
// The caller holds reloadMu while it waits, so the wait has one budget for a call, counted from when the call was asked, and
// a down, a disable of the reconciler or the daemon's stop ends it at once.
// A reload left waiting answers that it is pending and lets go of the lock, and its remaining steps run when the answer comes.
// Until then the node refuses every reload, up and enable of the reconciler that would change it, and takes down and disable as ever.

var (
	errPassWait = fmt.Errorf("the reconciler's pass did not end within %s", control.Spelled(control.PassWait))
	// errAskedLate is the answer of a reload, an up and an enable of the reconciler that got reloadMu once its wait had ended
	errAskedLate = fmt.Errorf("the commands before this one held the node for %s, as long as this one waits from when it is asked, so it started nothing",
		control.Spelled(control.PassWait))
	errYielded = errors.New("a down, a disable of the reconciler or the daemon's stop came first")
	// errReloadPending is reloadFrom's answer where the reconciler has yet to judge the cap.table the reload handed
	errReloadPending = errors.New("the reload is pending")
)

// passBudget starts the wait one reload, up or enable gives the reconciler's passes
// it ends control.PassWait after asked, when the verb was asked and so before it waited for reloadMu, and at once where a verb
// takes reloadMu through lockAhead
// late is errAskedLate where that end came before the verb held reloadMu, and the verb then starts nothing
// the caller holds reloadMu and calls done before it lets go of it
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

// lockAhead takes reloadMu for down, for a disable of the reconciler and for the daemon's stop, which never wait behind a pass
// it ends the wait the holder of reloadMu is in, or is about to start, before it asks for the lock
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

// awaitPass waits until wait ends for the reconciler's answer to a cap.table it judges
// left says wait ended first, and answer then carries the answer later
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

// pendingReload is a reload that has answered while the reconciler still owes it an answer
type pendingReload struct {
	run *reloadRun
	// answer carries what the reconciler owes: its judgment of the reload's cap.table, or of the table before where refusal is set
	answer <-chan error
	// refusal ended a reload whose table before the reconciler has yet to take back, and is nil for a reload it has yet to judge
	refusal error
	// stop is closed by the daemon's stop, which ends the reload without the answer, and stopped says it is
	// reloadMu guards stopped
	stop    chan struct{}
	stopped bool
	// done is closed once the reload has ended and its status and event are out
	done chan struct{}
}

// refuseWhilePending is the answer a reload, an up and an enable of the reconciler get while a reload is pending, and nil otherwise
// c.reloadMu is held
func (c *Client) refuseWhilePending(verb string) error {
	if c.pending == nil {
		return nil
	}
	return fmt.Errorf("control: the reload of %s asked at %s still waits for the reconciler to judge its cap.table, so this node cannot %s until ranet3 status shows how that reload ended",
		c.pending.run.path, stamp(c.pending.run.asked), verb)
}

// reloadRun is one reload from the handover of its cap.table to its end, which a pass that outlasts the reload's wait
// leaves to a goroutine of its own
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

// refuseTable ends run at a cap.table the reconciler refused
func (c *Client) refuseTable(run *reloadRun) {
	run.stage = "retable"
	run.result.ApplyFailure(run.stage)
	c.refusedTrust(run.result)
	emitTrustEvents(c.events, run.result)
}

// hold leaves run pending on answer, the reconciler's answer to the cap.table run handed
// c.reloadMu is held
func (c *Client) hold(run *reloadRun, answer <-chan error) {
	slog.Info(fmt.Sprintf("reload of %s is pending: the reconciler has not judged its cap.table, and the rest of the reload runs once it has", run.path))
	c.keep(&pendingReload{run: run, answer: answer})
}

// keep records held as the pending reload, and a goroutine of its own ends it with the reconciler's answer, or without it
// once the daemon's stop has begun
// c.reloadMu is held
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
			// an answer that came beside the stop keeps its say
			select {
			case err = <-held.answer:
			default:
				judged = false
			}
		}
		c.reloadMu.Lock()
		defer c.reloadMu.Unlock()
		c.conclude(held, judged, err)
	}()
}

// conclude ends the pending reload held with err, the reconciler's answer, or with none where judged is false
// c.reloadMu is held
func (c *Client) conclude(held *pendingReload, judged bool, err error) {
	run := held.run
	unjudged := !judged || errors.Is(err, kernel.ErrStopping)
	if held.refusal != nil {
		outcome := held.refusal
		switch {
		case !judged:
			outcome = errors.Join(outcome, errors.New("config: this node stopped before the reconciler had judged the cap.table before the reload"))
		case err != nil:
			outcome = errors.Join(outcome, fmt.Errorf("config: the cap.table before the reload could not be put back: %w", err))
		}
		c.events.Emit("daemon.reload", "", slog.String("path", run.path), slog.String("err", outcome.Error()), slog.String("stage", "retable back"))
		c.settle(run, outcome)
		return
	}
	switch {
	case unjudged:
		err = errors.New("config: this node stopped before the reconciler had judged the reload's cap.table")
	case err != nil:
		c.refuseTable(run)
	case c.stopBegun.Load():
		err = errors.New("config: this node stopped before the rest of the reload ran")
	default:
		run.retabled = true
		err = c.finish(run)
	}
	run.emit(c.events, err)
	// a reload refused past its table may wait on for the table before, as a pending reload of its own
	if c.pending == held {
		c.settle(run, err)
	}
}

// endPending has the reload still pending as the daemon's stop begins end without the reconciler's answer
// it returns the channel closed once that reload's status and its event are out, nil where no reload is pending
// none goes pending after it: a reload is refused from here on, and one that ends runs none of its later steps
// c.reloadMu is held, and the stop has begun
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

// retableBack hands the reconciler the cap.table before the reload, which a refusal past the reload's own table does, and
// waits for its answer while the reload's wait lasts
// past it run.back carries the answer still owed, and owed then keeps the reload pending
// c.reloadMu is held
func (c *Client) retableBack(run *reloadRun) error {
	answer, err := c.retable(run.cfg, run.oldView.cfg)
	if err != nil || answer == nil {
		return err
	}
	left, err := awaitPass(run.wait, answer)
	if left {
		run.back = answer
	}
	return err
}

// owed is the answer of a reload that refusal ended past its cap.table, with every failure of its rollback in refusal
// where the reconciler still owes its answer to the table before, the reload stays pending until that answer has come, with
// refusal as its outcome so far, and the answer says so
// c.reloadMu is held
func (c *Client) owed(run *reloadRun, refusal error) error {
	if run.back == nil {
		return refusal
	}
	c.keep(&pendingReload{run: run, answer: run.back, refusal: refusal})
	return errors.Join(refusal, errors.New("config: the reconciler has not yet judged the cap.table before the reload, and ranet3 status shows when it has"))
}

// settle ends the pending reload run with err as its outcome, which the status keeps until the next reload starts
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
