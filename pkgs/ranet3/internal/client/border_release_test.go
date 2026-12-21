// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/egress"
	"ranet3.com/pkgs/ranet3/internal/kernel"
)

// A filter left on both overlays by a table the reconciler could not put back
// lets go of the second only behind a table the reconciler judged and
// accepted, whatever the next reload's file moves: the file put back, the
// refused one again, a third overlay, which joins the two until then, or
// cap.antispoof alone. A table the reconciler judges and refuses again and one
// it owes no answer release nothing, the latter whether the file is put back,
// moves cap.antispoof alone, which the filter then takes with both overlays
// held, or moves the overlay again.
func TestReloadReleasesTheFilterOnlyBehindATableTheReconcilerAccepted(t *testing.T) {
	before, after, third := overlayOf("198.51.100.0/24"), overlayOf("198.51.100.0/24", "203.0.113.0/24"), overlayOf("192.0.2.0/24", "198.51.100.0/24")
	unrestored := errors.Join(errors.New("kernel: retable refused"), kernel.ErrUnrestored)
	exempt := func(cfg *config.Config) {
		cfg.Cap.Antispoof = &egress.Antispoof{Exempt: overlayOf("198.51.100.128/25")}
	}
	for name, test := range map[string]struct {
		// judged has the reconciler owe the next reload's table an answer, which is refusal
		judged  bool
		change  func(*config.Config)
		refusal error
		want    []string
		toward  int
	}{
		"the file put back":                 {judged: true, change: func(*config.Config) {}, want: []string{tableStep(before), filterStep(before)}},
		"the refused file again":            {judged: true, change: func(cfg *config.Config) { cfg.Overlay = after }, want: []string{tableStep(after), filterStep(after)}},
		"a third overlay":                   {judged: true, change: func(cfg *config.Config) { cfg.Overlay = third }, want: []string{filterStep(before, after, third), tableStep(third), filterStep(third)}},
		"cap.antispoof alone":               {judged: true, change: exempt, want: []string{tableStep(before), filterStep(before)}},
		"a table refused again":             {judged: true, change: exempt, refusal: unrestored, want: []string{tableStep(before)}, toward: 1},
		"a table owed no answer":            {change: func(*config.Config) {}, want: []string{tableStep(before)}, toward: 1},
		"cap.antispoof alone and no answer": {change: exempt, want: []string{tableStep(before), filterStep(before, after)}, toward: 1},
		"another overlay and no answer":     {change: func(cfg *config.Config) { cfg.Overlay = third }, want: []string{filterStep(before, after, third), tableStep(third), filterStep(third, before, after)}, toward: 2},
	} {
		t.Run(name, func(t *testing.T) {
			c, path, reconciler, filter := stepNode(t, &kernel.Table{}, before)
			refused := *c.config()
			refused.Overlay = after
			writeConfig(t, path, &refused)
			reconciler.refusal = unrestored
			if err := c.ReloadFrom(path); !errors.Is(err, kernel.ErrUnrestored) || len(filter.Capability().Toward) != 1 {
				t.Fatalf("the reload the reconciler could not restore from answered %v and left the filter holding %v", err, filter.Capability().Toward)
			}
			served := c.config()
			next := *served
			test.change(&next)
			writeConfig(t, path, &next)
			filter.steps, reconciler.refusal = nil, test.refusal
			if test.judged {
				reconciler.refusal = nil
				reconciler.answers = []chan error{nil, answerOf(test.refusal)}
			}
			err := c.ReloadFrom(path)
			if !errors.Is(err, test.refusal) {
				t.Fatalf("the next reload answered %v, want %v", err, test.refusal)
			}
			if (c.config() == served) != (err != nil) {
				t.Errorf("the next reload answered %v and serves the file it found %v", err, c.config() == served)
			}
			if !slices.Equal(filter.steps, test.want) {
				t.Errorf("the next reload took the steps\n%s\nwant\n%s", strings.Join(filter.steps, "\n"), strings.Join(test.want, "\n"))
			}
			if got := len(c.borderStatus().Toward); got != test.toward {
				t.Errorf("the status shows the filter holding %d overlays beside its own, want %d", got, test.toward)
			}
		})
	}
}
