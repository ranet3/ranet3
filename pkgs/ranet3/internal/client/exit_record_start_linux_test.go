// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package client

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/logtest"
)

// startedOverAChoice is a node on a file without cap.exit ahead of its first pass, with the choice saved before its start. saved reads
// the file of that choice, nil where there is none.
func startedOverAChoice(t *testing.T) (p *publishCase, saved func() *exitchoice.Choice) {
	t.Helper()
	p = publishStarted(t, nil)
	dir := t.TempDir()
	if _, err := exitchoice.Save(dir, *exitAsked("far"), time.Unix(5, 0).UTC()); err != nil {
		t.Fatal(err)
	}
	_, record, err := prepareStartup(p.c.config(), dir)
	if err != nil {
		t.Fatal(err)
	}
	p.c.record = record
	p.c.noteExit()
	saved = func() *exitchoice.Choice {
		t.Helper()
		choice, _, err := exitchoice.Load(dir)
		if err != nil {
			t.Fatal(err)
		}
		return choice
	}
	if saved() == nil {
		t.Fatal("setup: no choice is saved")
	}
	return p, saved
}

func choiceFailedPass(r *kernel.ExitReport) { aheadOff(r); r.OtherError = "an address is busy" }

// A start on a file without cap.exit keeps the choice saved before it for as long as its passes fail, at whatever step, or withdraw
// alone, as on a node that starts down. The first pass that fails at nothing ends it.
func TestStartKeepsTheSavedChoiceUntilAPassSucceeds(t *testing.T) {
	for name, turn := range map[string]func(*kernel.ExitReport){
		"an address":        choiceFailedPass,
		"a route":           func(r *kernel.ExitReport) { aheadOff(r); r.RouteError = "a route is busy" },
		"a route not known": func(r *kernel.ExitReport) { aheadOff(r); r.RoutePending = "tun addresses were not listed" },
		"a rule":            func(r *kernel.ExitReport) { aheadOff(r); r.RuleError = "a rule is busy" },
		"the kill switch": func(r *kernel.ExitReport) {
			aheadOff(r)
			r.Switch, r.SwitchError = kernel.ExitSwitchDeletionFailed, "the table is busy"
		},
		"a turn from before a start": func(r *kernel.ExitReport) { aheadOff(r); r.Outdated = true },
		"a withdrawal that failed": func(r *kernel.ExitReport) {
			*r = kernel.ExitReport{Change: r.Change, Stopped: true, OtherError: "a route is busy"}
		},
		"a withdrawal": stopped,
	} {
		t.Run(name, func(t *testing.T) {
			p, saved := startedOverAChoice(t)
			var written syncBuffer
			logtest.SetDefault(t, slog.New(slog.NewTextHandler(&written, nil)))
			p.follow(t)
			for i := range 2 {
				p.decided(t, p.settle(p.stamp(), turn))
				if saved() == nil {
					t.Fatalf("turn %d ended the saved choice", i+1)
				}
			}
			p.decided(t, p.settle(p.stamp(), aheadOff))
			if choice := saved(); choice != nil {
				t.Errorf("the pass that succeeded left the choice %+v", choice)
			}
			if record := p.c.exitView().record; record != (exitRecord{dir: record.dir}) {
				t.Errorf("behind the end the status reads the record %+v", record)
			}
			if lines := written.lines(`level=INFO msg="a start without cap.exit ended the saved exit choice"`); len(lines) != 1 {
				t.Errorf("the end logged %q, want one line", lines)
			}
		})
	}
}

// A pass that deleted the switch can name a rule of another run that still refuses the host's traffic. No pass deletes that rule, so the
// end of the choice does not wait for it.
func TestStartEndsTheSavedChoiceBesideARuleOfAnotherRun(t *testing.T) {
	p, saved := startedOverAChoice(t)
	p.follow(t)
	p.decided(t, p.settle(p.stamp(), func(r *kernel.ExitReport) {
		aheadOff(r)
		r.Switch, r.SwitchError, r.Foreign = kernel.ExitSwitchDeletionFailed, "the host's traffic is refused by a rule", true
	}))
	if choice := saved(); choice != nil {
		t.Errorf("the pass beside a rule of another run left the choice %+v", choice)
	}
}

// Somebody whose passes fail on a file without cap.exit can stop the reconciler before going back to the file before. The withdrawal
// keeps the choice, and so does each failed pass behind the start that follows, up to the first good one.
func TestStoppedReconcilerKeepsTheChoiceAStartStillOwes(t *testing.T) {
	reconciler := func(on bool) func(*Client) error {
		return func(c *Client) error {
			_, err := c.SetSubsystem(context.Background(), control.SubsystemReconciler, on)
			return err
		}
	}
	for name, verb := range map[string]struct{ off, on func(*Client) error }{
		"down": {
			func(c *Client) error { _, err := c.Down(context.Background()); return err },
			func(c *Client) error { _, err := c.Up(context.Background()); return err },
		},
		"disable reconciler": {reconciler(false), reconciler(true)},
	} {
		t.Run(name, func(t *testing.T) {
			p, saved := startedOverAChoice(t)
			p.follow(t)
			kept := func(behind string, turn func(*kernel.ExitReport)) {
				t.Helper()
				p.decided(t, p.settle(p.stamp(), turn))
				if saved() == nil {
					t.Fatalf("%s ended the saved choice", behind)
				}
			}
			kept("a failed pass", choiceFailedPass)
			if err := verb.off(p.c); err != nil {
				t.Fatal(err)
			}
			kept("the withdrawal", stopped)
			if err := verb.on(p.c); err != nil {
				t.Fatal(err)
			}
			kept("a failed pass behind the start", choiceFailedPass)
			p.decided(t, p.settle(p.stamp(), aheadOff))
			if choice := saved(); choice != nil {
				t.Errorf("the first good pass left the choice %+v", choice)
			}
		})
	}
}

// A stop of the daemon that begins ahead of the first good pass keeps the choice for the next start, whatever turn comes behind it.
func TestStoppedStartKeepsTheSavedChoice(t *testing.T) {
	for name, turn := range map[string]func(*kernel.ExitReport){"a withdrawal": stopped, "a good pass": aheadOff} {
		t.Run(name, func(t *testing.T) {
			p, saved := startedOverAChoice(t)
			p.follow(t)
			p.decided(t, p.settle(p.stamp(), choiceFailedPass))
			p.c.MarkStopping()
			p.decided(t, p.settle(p.stamp(), turn))
			if saved() == nil {
				t.Error("the stop ended the saved choice")
			}
		})
	}
}

// A reload ahead of the first good pass ends the choice itself, with cap.exit back in the file or still out of it, and the pass
// behind it leaves alone what was chosen since.
func TestReloadEndsTheChoiceAStartStillOwes(t *testing.T) {
	t.Run("still without cap.exit", func(t *testing.T) {
		p, saved := startedOverAChoice(t)
		p.reload(t, publishEqual)
		if choice := saved(); choice != nil {
			t.Errorf("the reload left the choice %+v", choice)
		}
	})
	t.Run("with cap.exit again", func(t *testing.T) {
		p, saved := startedOverAChoice(t)
		p.follow(t)
		p.decided(t, p.settle(p.stamp(), choiceFailedPass))
		p.reload(t, publishNear)
		if choice := saved(); choice != nil {
			t.Fatalf("the reload left the choice %+v", choice)
		}
		if got := p.c.exitView().requested.resolution; got.Name != "near" {
			t.Errorf("the reload asks for %+v, want the file's default near", got)
		}
		p.c.reloadMu.Lock()
		_, err := p.c.record.choose(exitAsked("far"), time.Unix(6, 0).UTC(), exitchoice.Save, exitchoice.End)
		p.c.reloadMu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		p.decided(t, p.settle(p.stamp(), nil))
		if saved() == nil {
			t.Error("the first good pass ended a choice saved since the reload")
		}
	})
}
