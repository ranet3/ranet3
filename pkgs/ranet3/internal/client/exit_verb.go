// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"time"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/exitchoice"
)

// UseExit saves choice and moves the node to it, or with nil ends the saved
// one and moves the node to cap.exit default.
func (c *Client) UseExit(ctx context.Context, choice *control.ExitChoice) (control.Result, error) {
	return c.chooseExit(ctx, "exit use", (*exitchoice.Choice)(choice), time.Now())
}

// ClearExit moves the node to no exit chosen, which outranks the file's default.
func (c *Client) ClearExit(ctx context.Context) (control.Result, error) {
	return c.chooseExit(ctx, "exit clear", &exitchoice.Choice{Kind: "clear"}, time.Now())
}

func (c *Client) chooseExit(ctx context.Context, verb string, choice *exitchoice.Choice, asked time.Time) (result control.Result, err error) {
	defer func() {
		attrs := []slog.Attr{slog.String("exit", choiceText(choice))}
		if exit := result.Exit; exit != nil {
			attrs = append(attrs, slog.String("state", exit.State), slog.String("record", exit.Record))
		}
		c.noteVerb(ctx, verb, "", control.Result{}, err, attrs...)
	}()
	end := asked.Add(control.ExitWait)
	record, err := c.handExit(ctx, choice, end)
	if err != nil {
		return control.Result{}, err
	}
	state, seen, err := c.awaitExit(ctx, choice, end)
	if err != nil {
		return control.Result{}, fmt.Errorf("%w: %s", err, leftForTheStart(choice, record))
	}
	lines := control.ExitText(c.requestedStatus(seen, c.Routes()))
	if state == control.ExitReplaced {
		lines = slices.Insert(lines, 0, "A later change replaced this one.")
	}
	return control.Result{
		Detail: strings.Join(lines, " "),
		Exit:   &control.ExitResult{State: state, Record: record},
	}, nil
}

// leftForTheStart names the exit of the next start after a stop ahead of the change
func leftForTheStart(choice *exitchoice.Choice, record string) string {
	if choice != nil {
		return "the choice is " + record + ", and the next start takes it"
	}
	if record == "ended" {
		record = "removed"
	}
	return "the saved choice is " + record + ", and the next start takes the file's default"
}

func choiceText(choice *exitchoice.Choice) string {
	switch {
	case choice == nil:
		return "default"
	case choice.Kind == "path":
		return choice.Name
	case choice.Kind == "list":
		text := make([]string, len(choice.SIDs))
		for i, sid := range choice.SIDs {
			text[i] = sid.String()
		}
		return strings.Join(text, ",")
	}
	return choice.Kind
}

// handExit saves the choice and hands the reconciler its table. The table is
// checked before the record is written, so only a stop can keep a saved choice
// from the reconciler.
func (c *Client) handExit(ctx context.Context, choice *exitchoice.Choice, end time.Time) (record string, err error) {
	release, err := c.admitTable(ctx, end, "change its exit", "change its exit", errExitLate)
	if err != nil {
		if errors.Is(err, errExitLate) || errors.Is(err, errClearLate) || errors.Is(err, errYielded) || ctx.Err() != nil {
			err = fmt.Errorf("control: the exit was not changed: %w", err)
		}
		return "", err
	}
	defer c.reloadMu.Unlock()
	defer release()

	refused := func(err error) (string, error) {
		return "", fmt.Errorf("control: the exit was not changed: %w", err)
	}
	if c.yielding() {
		return refused(errYielded)
	}
	cfg, r := c.config(), c.reconcilerNow()
	if err := c.refuseExit(cfg, r); err != nil {
		return "", err
	}
	var asked exitchoice.Choice
	if choice != nil {
		asked = *choice
	}
	if err := cfg.CheckExitRequest(cfg.Cap.Exit, asked, choice == nil); err != nil {
		names := slices.Sorted(maps.Keys(cfg.Cap.Exit.Paths))
		if asked.Kind == "path" && len(names) > 0 && !slices.Contains(names, asked.Name) {
			err = fmt.Errorf("%w, cap.exit paths names %s", err, strings.Join(names, ", "))
		}
		return refused(err)
	}
	change, err := c.issueExit()
	if err != nil {
		return refused(err)
	}
	selected, err := prepareExit(cfg, choice, nil, change)
	if err != nil {
		return refused(err)
	}
	offer, err := r.PrepareFinal(*selected.table, cfg.Overlay, cfg.Routes().Announced())
	if err != nil {
		return refused(err)
	}
	// The tun can keep its exit until a report settles the table, so it takes the smaller MTU of the two.
	tun, err := c.planMove(cfg, cfg, selected, c.tunBudget, true)
	if err != nil {
		return refused(err)
	}
	run := &reloadRun{tun: tun, table: reloadTable{selected: selected}}
	c.refuseAhead(run)
	defer c.noteExit()
	back := func() error {
		err := c.restoreDevice(run)
		c.endRefusal(run, true)
		return err
	}
	if mtuErr, restoreErr := c.moveDevice(run); mtuErr != nil {
		return refused(mtuLeft(mtuErr, cmp.Or(restoreErr, back())))
	}
	// Until the reconciler has the table the node runs the exit of the old record.
	chosen := c.record
	if record, err = chosen.choose(choice, time.Now().UTC(), exitchoice.Save, exitchoice.End); err != nil {
		return refused(mtuLeft(err, back()))
	}
	chosen.note(record, choice)
	if _, err := offer(); err != nil {
		return "", mtuLeft(fmt.Errorf("control: the reconciler did not take the exit: %w: %s", err, leftForTheStart(choice, record)), back())
	}
	if tun.tables {
		c.sessions.relink(cfg.Link.SessionMTU(), true, tun.steering)
	}
	c.handedAgain()
	c.steeringPending, c.tunBudget = true, tun.to
	c.tunWaits.Store(waitingGrowth(tun))
	c.record = chosen
	c.acceptExit(selected)
	warnForwardedUnderExit(selected.table.Mode(), hostForwarding, c.events)
	return record, nil
}

// mtuLeft adds to err why the device did not take its MTU back, in the one line a refused command prints.
func mtuLeft(err, backErr error) error {
	if backErr == nil {
		return err
	}
	return fmt.Errorf("%w, and the tun's mtu did not come back: %w", err, backErr)
}

// endsChoice is the way from a saved choice to the file's default under
// cap.table.sourced, where no command takes one
const endsChoice = "take cap.exit out of the file and run ranet3 reload, which ends that choice, then write the block with the default to take and run it again"

// refuseExit requires reloadMu and refuses a node that has no exit to change.
func (c *Client) refuseExit(cfg *config.Config, r Reconciler) error {
	if cfg.Cap.Exit == nil {
		switch anExit := cfg.AnExit() != ""; {
		case anExit && forwardedFollowsTheMode:
			return errors.New("control: this node is an exit itself, so its own traffic leaves by its own uplink, and macOS refuses cap.exit on an exit")
		case anExit:
			return errors.New(`control: this node is an exit itself and writes no cap.exit, so its own traffic leaves by its own uplink: write the block with the paths to choose from and fallback = "uplink"`)
		}
		return errors.New("control: this node writes no cap.exit, so it cannot choose an exit: write the block with the paths to choose from")
	}
	if sourcedNow(cfg, c.requested, r) {
		way := "write cap.exit default and run ranet3 reload"
		if c.record.saved != nil || c.record.readErr != nil {
			way = "the saved choice outranks cap.exit default, so " + endsChoice
		}
		return errors.New("control: cap.table.sourced is in force, under which no command changes the exit: " + way)
	}
	if c.record.dir == "" {
		return errors.New("control: this daemon keeps no state directory, so an exit choice could not outlive it")
	}
	if r.PrepareFinal == nil || r.Reports == nil {
		return errors.New("control: this node runs no reconciler to take an exit")
	}
	return nil
}

// sourcedNow reports a node under cap.table.sourced, by its file, by the table
// asked for or by the one the reconciler still runs.
func sourcedNow(cfg *config.Config, requested exitSelection, r Reconciler) bool {
	return cfg.Cap.Table != nil && cfg.Cap.Table.Sourced != nil || requested.table != nil && requested.table.Sourced != nil ||
		r.Status != nil && r.Status().Sourced != nil
}

// follows reports whether v still asks for choice, or with nil for the file's
// default, and takes an exit or none for it.
func (v *exitView) follows(choice *exitchoice.Choice) bool {
	saved, state := v.record.saved, v.requested.resolution.State
	if state == "off" || state == "held" {
		return false
	}
	if choice == nil {
		return saved == nil && state != "none"
	}
	return saved != nil && saved.Kind == choice.Kind && saved.Name == choice.Name && slices.Equal(saved.SIDs, choice.SIDs)
}

// awaitExit returns the reading that tells state. It does not take reloadMu,
// which a reload can hold past end. A reload that keeps choice hands over a table
// of its own, and the wait goes on for that.
func (c *Client) awaitExit(ctx context.Context, choice *exitchoice.Choice, end time.Time) (state string, seen exitReading, err error) {
	timer := time.NewTimer(time.Until(end))
	defer timer.Stop()
	for over := false; ; {
		seen = c.seeExit()
		report := seen.report
		if !seen.view.follows(choice) {
			return control.ExitReplaced, seen, nil
		}
		select {
		case <-seen.finished:
			return "", seen, errors.New("control: this node is stopping and did not take the exit")
		default:
		}
		switch {
		case seen.inPlace():
			return control.ExitApplied, seen, nil
		// The tun does not follow a stopped reconciler that left something in place.
		case seen.stopped != "" && report.Stopped && !report.Outdated && report.Change == seen.view.change() && (seen.steered() || report.OtherError != ""):
			return control.ExitSaved, seen, nil
		case over:
			return control.ExitWaits, seen, nil
		}
		select {
		case <-seen.view.superseded:
		case <-seen.turned:
		case <-seen.finished:
		case <-ctx.Done():
			over = true
		case <-timer.C:
			over = true
		}
	}
}
