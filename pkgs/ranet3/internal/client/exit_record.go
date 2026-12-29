// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"time"

	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/exitchoice"
)

type exitRecord struct {
	dir     string
	saved   *exitchoice.Choice
	at      time.Time
	readErr error
	// outcome is how the last write or removal ended where it may not hold, and cause why
	outcome, cause string
}

func prepareStartup(cfg *config.Config, dir string) (exitSelection, exitRecord, error) {
	record := exitRecord{dir: dir}
	if dir != "" {
		record.saved, record.at, record.readErr = exitchoice.Load(dir)
		if errors.Is(record.readErr, os.ErrNotExist) {
			// New makes a directory that is missing. A read ahead of it has to come to
			// the same exit.
			record.readErr = nil
		}
	}
	selected, err := prepareExit(cfg, record.saved, record.readErr, initialExitChange(cfg))
	if err != nil {
		return exitSelection{}, exitRecord{}, err
	}
	return selected, record, nil
}

// StartAsksForSwitch reports whether a start on cfg with the choice saved in
// dir asks for the kill switch, for a caller that has to know it ahead of New.
// It writes nothing, and New reads the choice again.
func StartAsksForSwitch(cfg *config.Config, dir string) (bool, error) {
	selected, _, err := prepareStartup(cfg, dir)
	if err != nil || selected.table == nil {
		return false, err
	}
	mode := selected.table.Mode()
	return mode != nil && mode.Refuses(), nil
}

// holds reports a saved choice or a record that could not be read.
func (r *exitRecord) holds() bool { return r.saved != nil || r.readErr != nil }

// noteEnd logs that a reload ended what the record held ahead of it. One that failed at that answers with the error.
func (r *exitRecord) noteEnd(held bool) {
	if held && !r.holds() {
		slog.Info("a reload ended the saved exit choice")
	}
}

// owesEnd reports a record read at the start whose end nothing has tried yet, which a node without cap.exit owes.
func (r *exitRecord) owesEnd() bool {
	return r.dir != "" && r.outcome == "" && r.holds()
}

func (r *exitRecord) finishStart(selected exitSelection, end func(string) (bool, error)) {
	if !selected.off() || !r.owesEnd() {
		return
	}
	if _, err := r.settleEnd(false, end); err != nil {
		slog.Error("cannot end exit choice", "err", err)
		return
	}
	slog.Info("a start without cap.exit ended the saved exit choice")
}

// owesChoiceEnd reports a choice saved before a start on a file without
// cap.exit, which that start still has to end. The caller holds reloadMu.
func (c *Client) owesChoiceEnd() bool { return c.requested.off() && c.record.owesEnd() }

// endChoice ends that choice once the start stands: behind the first pass that
// failed at nothing on a node with a reconciler, stopped or not, and at once on
// one without. A start that is refused or stopped ahead of that keeps it for the
// next one. The caller holds reloadMu.
func (c *Client) endChoice(read exitRead) {
	switch {
	case !c.owesChoiceEnd(), c.stopBegun.Load(), c.ctx.Err() != nil:
		return
	case c.exitReported(c.config()) && !read.passed():
		return
	}
	c.record.finishStart(c.requested, exitchoice.End)
	c.noteExit()
}

// passed reports a pass on the change read asks for that failed at nothing.
// settles alone lets an error through that leaves the exit itself in. What
// another run left fails no pass, since none deletes it. A withdrawal is no such
// pass, however clean, since somebody whose passes fail can stop the reconciler
// ahead of going back to the file before.
func (r exitRead) passed() bool {
	return r.settles && (r.report.SwitchError == "" || r.report.Foreign) && r.report.OtherError == ""
}

func (r *exitRecord) beforeBlock(old, next *config.Config, end func(string) (bool, error)) error {
	if old.Cap.Exit != nil || next.Cap.Exit == nil {
		return nil
	}
	if _, err := r.settleEnd(true, end); err != nil {
		return fmt.Errorf("reload refused (%w)", err)
	}
	return nil
}

func (r *exitRecord) afterFile(old, next *config.Config, end func(string) (bool, error)) (string, error) {
	if next.Cap.Exit != nil {
		return "", nil
	}
	return r.settleEnd(old.Cap.Exit == nil, end)
}

// choose saves choice, or ends the saved one where choice is nil. An error
// leaves the record as it was.
func (r *exitRecord) choose(choice *exitchoice.Choice, at time.Time, save func(string, exitchoice.Choice, time.Time) (bool, error), end func(string) (bool, error)) (string, error) {
	if choice == nil {
		removed, err := end(r.dir)
		if !removed {
			return "", fmt.Errorf("the saved choice is %s: %w", notRemoved, err)
		}
		*r = exitRecord{dir: r.dir}
		if err != nil {
			r.outcome, r.cause = durabilityUnknown, err.Error()
			return r.outcome, nil
		}
		return "ended", nil
	}
	written, err := save(r.dir, *choice, at)
	if !written {
		return "", fmt.Errorf("the choice is not saved: %w", err)
	}
	*r = exitRecord{dir: r.dir, saved: choice, at: at}
	if err != nil {
		r.outcome, r.cause = savedUnknown, err.Error()
		return r.outcome, nil
	}
	return "saved", nil
}

// note logs how choose ended for choice, and why it may not hold.
func (r *exitRecord) note(outcome string, choice *exitchoice.Choice) {
	said := "control: the exit choice is " + outcome
	if r.cause == "" {
		slog.Info(said, "exit", choiceText(choice))
		return
	}
	slog.Warn(said, "exit", choiceText(choice), "err", r.cause)
}

func (r *exitRecord) settleEnd(retryOnly bool, end func(string) (bool, error)) (string, error) {
	// A directory sync can still be due after the record is gone.
	if r.dir == "" || (retryOnly && !r.owesEnd() && r.outcome != notRemoved && r.outcome != durabilityUnknown) {
		return "", nil
	}

	removed, err := end(r.dir)
	if removed {
		*r = exitRecord{dir: r.dir}
	}
	if err == nil {
		return "ended", nil
	}
	if removed {
		r.outcome = durabilityUnknown
	} else {
		r.outcome = notRemoved
	}
	r.cause = err.Error()
	return r.outcome, fmt.Errorf("exit choice %s: %w", r.outcome, err)
}
