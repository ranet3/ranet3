// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"fmt"
	"log/slog"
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
	}
	selected, err := prepareExit(cfg, record.saved, record.readErr, initialExitChange(cfg))
	if err != nil {
		return exitSelection{}, exitRecord{}, err
	}
	return selected, record, nil
}

func (r *exitRecord) finishStart(selected exitSelection, end func(string) (bool, error)) {
	if selected.resolution.State != "off" || (r.saved == nil && r.readErr == nil) {
		return
	}
	if _, err := r.settleEnd(false, end); err != nil {
		slog.Error("cannot end exit choice", "err", err)
	}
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
	if r.dir == "" || (retryOnly && r.outcome != notRemoved && r.outcome != durabilityUnknown) {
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
