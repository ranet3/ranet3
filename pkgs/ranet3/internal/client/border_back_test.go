// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/egress"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/schema"
)

// failedBack is a node whose reload the device refused the tun MTU of, with
// the way back failed at the table before: the reconciler judged the reload's
// table and accepted it, and judged the table before and refused it. The
// reload moved the overlay from before to after where moved is set, and
// cap.table and cap.antispoof under one overlay otherwise.
type failedBack struct {
	c          *Client
	path       string
	reconciler *reconcilerStandIn
	filter     *stepFilter
	// served is the file the node serves, the one before the reload
	served *config.Config
	// mtu is the error the tun refuses every MTU with
	mtu error
	// kept is the reload as the status shows it
	kept          *control.ReloadStatus
	before, after []schema.Prefix
}

func failedBackOf(t *testing.T, moved bool) *failedBack {
	t.Helper()
	b := &failedBack{before: overlayOf("198.51.100.0/24"), after: overlayOf("198.51.100.0/24", "203.0.113.0/24")}
	b.c, b.path, b.reconciler, b.filter = stepNode(t, &kernel.Table{}, b.before)
	b.served = b.c.config()
	next := *b.served
	if moved {
		next.Overlay = b.after
	} else {
		b.after = b.before
		next.Cap.Table = &kernel.Table{Reconcile: schema.Duration(7 * time.Minute)}
		next.Cap.Antispoof = &egress.Antispoof{Exempt: overlayOf("198.51.100.128/25")}
	}
	refusal, mtu := errors.New("kernel: the table before did not stand"), errors.New("tun mtu refused")
	b.reconciler.answers = []chan error{answerOf(nil), answerOf(refusal)}
	b.mtu = mtu
	refuseTUNMTU(t, b.c, &next, mtu, nil)
	writeConfig(t, b.path, &next)
	err := b.c.ReloadFrom(b.path)
	if !errors.Is(err, mtu) || !errors.Is(err, refusal) || b.c.config() != b.served || b.reconciler.handed() != 2 {
		t.Fatalf("the reload answered %v, serves the file before %t and handed the reconciler %d tables, want %v with %v in it, the file before and both tables",
			err, b.c.config() == b.served, b.reconciler.handed(), mtu, refusal)
	}
	b.kept = b.c.Status().Reload
	if b.kept == nil || b.kept.State != control.ReloadRefused || b.kept.Error != err.Error() {
		t.Fatalf("the status shows the reload whose way back failed as %+v, want it refused with %q", b.kept, err)
	}
	b.holds(t, b.served, b.before, b.after)
	b.filter.steps = nil
	stopAfterFailure(t, b.c, b.reconciler.answerAll)
	return b
}

// holds has the filter run the rules of cfg with the none sets inside each of overlays and no other
func (b *failedBack) holds(t *testing.T, cfg *config.Config, overlays ...[]schema.Prefix) {
	t.Helper()
	if got, want := b.filter.Capability(), cfg.Border().Across(overlays...); !sameBorder(got, want) {
		t.Errorf("the filter runs the exemptions %v inside %v toward %v, want %v inside %v toward %v",
			got.Exemptions(), kernel.SchemaPrefixes(got.Overlay), towardPrefixes(got), want.Exemptions(), kernel.SchemaPrefixes(want.Overlay), towardPrefixes(want))
	}
}

// After a way back that failed, the filter runs the rules of the file the node
// serves inside every overlay it held, and the node remembers that the
// reconciler's table is not that file's. The next reload hands the reconciler
// its table whatever its file changes: the file put back, cap.antispoof alone
// or a third overlay, which joins the overlays held ahead of its table. A
// table the reconciler judges and accepts has the filter let go and ends the
// record in the status. One it owes no answer or refuses, a file that does not
// load and one the checks refuse each leave the filter and the record.
func TestReloadAfterAFailedWayBackHandsItsTableWhateverTheFilesSay(t *testing.T) {
	third := overlayOf("192.0.2.0/24", "198.51.100.0/24")
	refusal := errors.New("kernel: retable refused")
	exempt := func(cfg *config.Config) {
		cfg.Cap.Antispoof = &egress.Antispoof{Exempt: overlayOf("198.51.100.0/25")}
	}
	for name, test := range map[string]struct {
		// moved is whether the reload whose way back failed moved the overlay
		moved bool
		// change edits a copy of the served configuration for the next reload, nil for a file that cannot load
		change func(*config.Config)
		// answer carries the reply to the next table, nil when the reconciler owes no reply
		answer chan error
		// handed is whether the reconciler is handed the next reload's table
		handed bool
		// kept is whether the status keeps the reload whose way back failed
		kept bool
	}{
		"the file put back":                              {moved: true, change: func(*config.Config) {}, answer: answerOf(nil), handed: true},
		"the file put back, owed no answer":              {moved: true, change: func(*config.Config) {}, handed: true, kept: true},
		"the file put back, refused":                     {moved: true, change: func(*config.Config) {}, answer: answerOf(refusal), handed: true, kept: true},
		"cap.antispoof alone":                            {moved: true, change: exempt, answer: answerOf(nil), handed: true},
		"cap.antispoof alone, owed no answer":            {moved: true, change: exempt, handed: true, kept: true},
		"a third overlay":                                {moved: true, change: func(cfg *config.Config) { cfg.Overlay = third }, answer: answerOf(nil), handed: true},
		"a third overlay, refused":                       {moved: true, change: func(cfg *config.Config) { cfg.Overlay = third }, answer: answerOf(refusal), handed: true, kept: true},
		"a file that does not load":                      {moved: true, kept: true},
		"a file the checks refuse":                       {moved: true, change: func(cfg *config.Config) { cfg.Overlay = nil }, kept: true},
		"the file put back, the overlay unmoved":         {change: func(*config.Config) {}, answer: answerOf(nil), handed: true},
		"a file that does not load, the overlay unmoved": {kept: true},
		// the filter was left on its own overlay alone, and keeps that one beside the new
		"a third overlay, the overlay unmoved, owed no answer": {change: func(cfg *config.Config) { cfg.Overlay = third }, handed: true, kept: true},
	} {
		t.Run(name, func(t *testing.T) {
			b := failedBackOf(t, test.moved)
			next := *b.served
			if test.change == nil {
				if err := os.WriteFile(b.path, []byte("overlay: ["), 0o600); err != nil {
					t.Fatal(err)
				}
			} else {
				test.change(&next)
				writeConfig(t, b.path, &next)
			}
			b.reconciler.answers = append(b.reconciler.answers, test.answer)
			applied := test.handed && !test.kept || test.handed && test.answer == nil
			err := b.c.ReloadFrom(b.path)
			if (err == nil) != applied {
				t.Fatalf("the next reload answered %v, want it applied %t", err, applied)
			}
			if got := b.reconciler.handed() == 3; got != test.handed {
				t.Errorf("the reconciler was handed %d tables in all, want the next reload's handed over %t", b.reconciler.handed(), test.handed)
			}
			status := b.c.Status().Reload
			if test.kept && !reflect.DeepEqual(status, b.kept) || !test.kept && status != nil {
				t.Errorf("the status shows the reload as %+v, want the one whose way back failed kept %t: %+v", status, test.kept, b.kept)
			}
			serves, overlays := b.c.config(), [][]schema.Prefix{b.before, b.after}
			switch {
			case !test.kept:
				overlays = nil
			case applied:
				// a table owed no answer moves with its file's rules and lets go of nothing
				overlays = append(overlays, serves.Overlay)
			}
			b.holds(t, serves, overlays...)
			steps := b.filter.took()
			if at := slices.Index(steps, tableStep(next.Overlay)); test.handed && test.change != nil && !sameOverlay(b.served, &next) &&
				(at < 1 || steps[at-1] != filterStep(b.before, b.after, third)) {
				t.Errorf("the next reload took the steps\n%s\nwant the filter inside the third overlay and both held ahead of the table", strings.Join(steps, "\n"))
			}
			if !test.kept {
				// behind the table the reconciler accepted, a reload of the same file hands it none
				if err := b.c.ReloadFrom(b.path); err != nil || b.reconciler.handed() != 3 {
					t.Errorf("a reload of the same file once more answered %v and the reconciler was handed %d tables in all, want none more", err, b.reconciler.handed())
				}
			}
		})
	}
}

// A table the reconciler refuses and restores from has the filter asked back
// to what the reload found. Where the filter refuses that request it stays on
// both overlays, the status keeps the reload, and the next reload hands the
// reconciler its table though its file is the one the node serves. Behind
// that table, judged and accepted, the filter lets go and the record ends.
func TestReloadWhoseFilterDidNotGoBackBehindARefusedTableHandsTheNextTable(t *testing.T) {
	before, after := overlayOf("198.51.100.0/24"), overlayOf("198.51.100.0/24", "203.0.113.0/24")
	refusal, stuck := errors.New("kernel: retable refused"), errors.New("the antispoof filter refused the overlay before")
	c, path, reconciler, filter := stepNode(t, &kernel.Table{}, before)
	refuse := func(err error) {
		filter.mu.Lock()
		defer filter.mu.Unlock()
		filter.refusal = err
	}
	served := c.config()
	next := *served
	next.Overlay = after
	writeConfig(t, path, &next)
	reconciler.answers = []chan error{answerOf(refusal)}
	c.SetReconciler(Reconciler{Table: func(table kernel.Table, overlay []schema.Prefix, announced []netip.Prefix) (<-chan error, error) {
		if reconciler.handed() == 0 {
			// from the reload's table on the filter refuses each request
			refuse(stuck)
		}
		filter.note(tableStep(overlay))
		return reconciler.setTable(table, overlay, announced)
	}})
	err := c.ReloadFrom(path)
	if !errors.Is(err, refusal) || !errors.Is(err, stuck) || c.config() != served {
		t.Fatalf("the reload answered %v and serves the file before %t, want %v and %v in it and the file before", err, c.config() == served, refusal, stuck)
	}
	if kept := c.Status().Reload; kept == nil || kept.State != control.ReloadRefused || kept.Error != err.Error() {
		t.Fatalf("the status shows the reload whose filter did not go back as %+v, want it refused with %q", kept, err)
	}
	if got := filter.Capability(); !sameBorder(got, served.Border().Across(before, after)) {
		t.Fatalf("the filter that refused to go back holds %v toward %v, want both overlays", kernel.SchemaPrefixes(got.Overlay), towardPrefixes(got))
	}
	refuse(nil)
	reconciler.answers = append(reconciler.answers, answerOf(nil))
	writeConfig(t, path, served)
	if err := c.ReloadFrom(path); err != nil || reconciler.handed() != 2 || c.Status().Reload != nil {
		t.Errorf("the next reload answered %v, the reconciler was handed %d tables in all and the status shows %+v, want the file's table handed over and the record ended",
			err, reconciler.handed(), c.Status().Reload)
	}
	if got := filter.Capability(); !sameBorder(got, *served.Border()) {
		t.Errorf("behind the table the reconciler accepted the filter holds %v toward %v, want the served file's overlay alone", kernel.SchemaPrefixes(got.Overlay), towardPrefixes(got))
	}
}

// Once the wait for the old table ends, the filter keeps the served
// file's rules inside every overlay it held. A late refusal leaves
// that request in place, just as a timely refusal does. Even a late
// acceptance cannot release the overlays or clear the record. The
// next reload must hand over its table again. A timely acceptance
// and successful filter check then allow the other overlays to go.
func TestLateRestorationAnswerLeavesTheFilterAndRequiresAnotherTable(t *testing.T) {
	refusal, mtu := errors.New("kernel: the table before did not stand"), errors.New("tun mtu refused")
	for name, test := range map[string]struct {
		moved bool
		back  error
	}{
		"accepted":                     {moved: true},
		"refused":                      {moved: true, back: refusal},
		"refused and not restored":     {moved: true, back: errors.Join(refusal, kernel.ErrUnrestored)},
		"refused, the overlay unmoved": {back: refusal},
	} {
		t.Run(name, func(t *testing.T) {
			before, after := overlayOf("198.51.100.0/24"), overlayOf("198.51.100.0/24", "203.0.113.0/24")
			c, path, reconciler, filter := stepNode(t, &kernel.Table{}, before)
			served := c.config()
			next := *served
			if test.moved {
				next.Overlay = after
			} else {
				after = before
				next.Cap.Table = &kernel.Table{Reconcile: schema.Duration(7 * time.Minute)}
				next.Cap.Antispoof = &egress.Antispoof{Exempt: overlayOf("198.51.100.128/25")}
			}
			back := make(chan error, 1)
			reconciler.answers = []chan error{answerOf(nil), back}
			budget, end := context.WithCancelCause(context.Background())
			c.passes = func() (context.Context, context.CancelFunc) { return budget, func() {} }
			c.SetReconciler(Reconciler{Table: func(table kernel.Table, overlay []schema.Prefix, announced []netip.Prefix) (<-chan error, error) {
				if reconciler.handed() == 1 {
					// the wait ends as the table before is handed back
					end(errPassWait)
				}
				filter.note(tableStep(overlay))
				return reconciler.setTable(table, overlay, announced)
			}})
			refuseTUNMTU(t, c, &next, mtu, nil)
			writeConfig(t, path, &next)
			following := followClientReload(t, c, reconciler)
			var err error
			within(t, "the reload to be refused once its wait has ended", func() { err = c.ReloadFrom(path) })
			if !errors.Is(err, mtu) || c.config() != served || reconciler.handed() != 2 {
				t.Fatalf("the reload answered %v, serves the file before %t and handed the reconciler %d tables", err, c.config() == served, reconciler.handed())
			}
			if _, pending := nextReload(t, c, following); !pending {
				t.Fatal("the reload left no way back pending")
			}
			held := served.Border().Across(before, after)
			if got := filter.Capability(); !sameBorder(got, held) {
				t.Fatalf("with the table before unanswered the filter runs %v inside %v toward %v, want the served file's rules inside every overlay it held",
					got.Exemptions(), kernel.SchemaPrefixes(got.Overlay), towardPrefixes(got))
			}
			steps := filter.took()
			answerReload(t, c, back, test.back)
			if _, pending := nextReload(t, c, following); pending {
				t.Fatal("the answered way back is still pending")
			}
			if got := filter.took(); !slices.Equal(got, steps) || !sameBorder(filter.Capability(), held) {
				t.Errorf("the answer to the table before had the filter take\n%s\nwant nothing more than\n%s", strings.Join(got, "\n"), strings.Join(steps, "\n"))
			}
			kept := c.Status().Reload
			if kept == nil || kept.State != control.ReloadRefused || !strings.Contains(kept.Error, mtu.Error()) {
				t.Fatalf("the status shows the reload as %+v, want it refused with %q", kept, mtu)
			}
			c.passes = nil
			reconciler.answers = append(reconciler.answers, answerOf(nil))
			writeConfig(t, path, served)
			if err := c.ReloadFrom(path); err != nil || reconciler.handed() != 3 || c.Status().Reload != nil {
				t.Errorf("the next reload answered %v, the reconciler was handed %d tables in all and the status shows %+v, want the file's table handed over and the record ended",
					err, reconciler.handed(), c.Status().Reload)
			}
			if got := filter.Capability(); !sameBorder(got, *served.Border()) {
				t.Errorf("behind the table the reconciler accepted the filter holds %v toward %v, want the served file's overlay alone",
					kernel.SchemaPrefixes(got.Overlay), towardPrefixes(got))
			}
		})
	}
}

// A way back whose request ahead of the table the filter refuses hands the
// reconciler no table: the reload's table stays, with the filter as the way
// forward left it, on that table's policy, and the status keeps the reload.
// The next reload hands the reconciler its table though its file is the one
// the node serves, and behind that table, judged and accepted, the filter runs
// the served file's policy and the record ends.
func TestWayBackRefusedByTheFilterAheadOfTheTableHandsTheReconcilerNone(t *testing.T) {
	before, after := overlayOf("198.51.100.0/24"), overlayOf("198.51.100.0/24", "203.0.113.0/24")
	mtu, stuck := errors.New("tun mtu refused"), errors.New("the antispoof filter refused the overlay before")
	c, path, reconciler, filter := stepNode(t, &kernel.Table{}, before)
	refuse := func(err error) {
		filter.mu.Lock()
		defer filter.mu.Unlock()
		filter.refusal = err
	}
	served := c.config()
	next := *served
	next.Overlay = after
	reconciler.answers = []chan error{answerOf(nil)}
	refuseTUNMTU(t, c, &next, mtu, func() { refuse(stuck) })
	writeConfig(t, path, &next)
	following := followClientReload(t, c, reconciler)
	err := c.ReloadFrom(path)
	if !errors.Is(err, mtu) || !errors.Is(err, stuck) || c.config() != served {
		t.Fatalf("the reload answered %v and serves the file before %t, want %v and %v in it and the file before", err, c.config() == served, mtu, stuck)
	}
	if attrs, pending := nextReload(t, c, following); pending || attrs["stage"] != "tun mtu" || !strings.Contains(attrs["err"], mtu.Error()) || !strings.Contains(attrs["err"], stuck.Error()) {
		t.Errorf("the reload was recorded as %v with a way back pending %t, want the stage tun mtu, %q and %q, and none pending", attrs, pending, mtu, stuck)
	}
	if got, want := filter.took(), []string{filterStep(before, after), tableStep(after), filterStep(after)}; !slices.Equal(got, want) || reconciler.handed() != 1 {
		t.Fatalf("the reload took the steps\n%s\nand handed the reconciler %d tables, want\n%s\nand no table behind the request the filter refused",
			strings.Join(got, "\n"), reconciler.handed(), strings.Join(want, "\n"))
	}
	if kept := c.Status().Reload; kept == nil || kept.State != control.ReloadRefused || kept.Error != err.Error() {
		t.Fatalf("the status shows the reload whose way back the filter refused as %+v, want it refused with %q", kept, err)
	}
	if got := filter.Capability(); !sameBorder(got, *next.Border()) {
		t.Fatalf("the filter holds %v toward %v, want the policy of the table the reconciler kept", kernel.SchemaPrefixes(got.Overlay), towardPrefixes(got))
	}
	refuse(nil)
	reconciler.answers = append(reconciler.answers, answerOf(nil))
	writeConfig(t, path, served)
	if err := c.ReloadFrom(path); err != nil || reconciler.handed() != 2 || c.Status().Reload != nil {
		t.Errorf("the next reload answered %v, the reconciler was handed %d tables in all and the status shows %+v, want the file's table handed over and the record ended",
			err, reconciler.handed(), c.Status().Reload)
	}
	if got := filter.Capability(); !sameBorder(got, *served.Border()) {
		t.Errorf("behind the table the reconciler accepted the filter holds %v toward %v, want the served file's overlay alone", kernel.SchemaPrefixes(got.Overlay), towardPrefixes(got))
	}
}

// A reload that hands over a table it is owed no answer for, and whose way back
// the reconciler then judges and accepts inside the wait, ends what an earlier
// reload left apart: the filter lets go of every overlay but the served file's
// behind that table, the record in the status ends, and the next reload of the
// served file hands over nothing. Where the reconciler owes the table before no
// answer, refuses it or accepts it past the wait, nothing is let go of, a
// record stays and the next reload hands its table. Where the host does not
// read back the filter's last request behind an accepted table, the node stops
// and the state stays. This goes for both places a reload hands the table
// before back from, a refused tun MTU and a filter that refused its request
// behind the reload's table, and for the refused overlay offered again as for a
// third one.
func TestWayBackTheReconcilerAcceptsEndsWhatAnEarlierReloadLeftApart(t *testing.T) {
	third := overlayOf("192.0.2.0/24", "198.51.100.0/24")
	stuck := errors.New("the antispoof filter refused the overlay")
	refusal := errors.New("kernel: the table before did not stand")
	const (
		accepted = "accepted"
		unread   = "accepted, the filter's last request unread"
		unowed   = "owed no answer"
		refused  = "refused"
		late     = "accepted past the wait"
	)
	for _, filterRefuses := range []bool{false, true} {
		for _, again := range []bool{true, false} {
			for _, answer := range []string{accepted, unread, unowed, refused, late} {
				t.Run(fmt.Sprintf("filter refuses %t/overlay again %t/%s", filterRefuses, again, answer), func(t *testing.T) {
					b := failedBackOf(t, true)
					next := *b.served
					// the tun refuses every MTU since the reload before
					next.Overlay, next.Link.MTU = third, 2000
					held := [][]schema.Prefix{b.before, b.after, third}
					if again {
						next.Overlay, held = b.after, [][]schema.Prefix{b.before, b.after}
					}
					var back chan error
					switch answer {
					case accepted, unread:
						back = answerOf(nil)
					case refused:
						back = answerOf(refusal)
					case late:
						back = make(chan error, 1)
					}
					b.reconciler.answers = append(b.reconciler.answers, nil, back)
					budget, end := context.WithCancelCause(context.Background())
					defer end(nil)
					b.c.passes = func() (context.Context, context.CancelFunc) { return budget, func() {} }
					refuse := func(err error) {
						b.filter.mu.Lock()
						defer b.filter.mu.Unlock()
						b.filter.refusal = err
					}
					b.c.SetReconciler(Reconciler{Table: func(table kernel.Table, overlay []schema.Prefix, announced []netip.Prefix) (<-chan error, error) {
						b.filter.note(tableStep(overlay))
						switch b.reconciler.handed() {
						case 2:
							// the reload's own table
							if filterRefuses {
								refuse(stuck)
							}
						case 3:
							// the table before
							refuse(nil)
							if answer == unread {
								b.filter.unreadFrom(1)
							}
							if answer == late {
								end(errPassWait)
							}
						}
						return b.reconciler.setTable(table, overlay, announced)
					}})
					writeConfig(t, b.path, &next)

					var err error
					within(t, "the reload to be refused", func() { err = b.c.ReloadFrom(b.path) })
					first := b.mtu
					if filterRefuses {
						first = stuck
					}
					if !errors.Is(err, first) || errors.Is(err, refusal) != (answer == refused) || errors.Is(err, errUnread) != (answer == unread) ||
						b.c.config() != b.served || b.reconciler.handed() != 4 {
						t.Fatalf("the reload answered %v, serves the file before %t and handed the reconciler %d tables in all, want %v and what the way back met, the file before and both its tables",
							err, b.c.config() == b.served, b.reconciler.handed(), first)
					}

					released := answer == accepted || answer == unread
					var want []string
					if !again {
						want = append(want, filterStep(b.before, held...))
					}
					want = append(want, tableStep(next.Overlay))
					if !filterRefuses {
						want = append(want, filterStep(next.Overlay, held...))
					}
					want = append(want, tableStep(b.before))
					switch {
					case released:
						want = append(want, filterStep(b.before))
					case !filterRefuses:
						want = append(want, filterStep(b.before, held...))
					}
					if got := b.filter.took(); !slices.Equal(got, want) {
						t.Errorf("the reload took the steps\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
					}
					if stopped := b.c.ctx.Err() != nil; stopped != (answer == unread) {
						t.Errorf("the node is stopped %t, want that only behind a request its host did not read back", stopped)
					}
					if answer == unread {
						if err := b.c.Run(t.Context()); !errors.Is(err, errUnread) {
							t.Errorf("Run answered %v, want the failure the daemon exits for", err)
						}
					}
					if answer == late {
						answerReload(t, b.c, back, nil)
						if got := b.filter.took(); !slices.Equal(got, want) {
							t.Errorf("the answer past the wait had the filter take\n%s\nwant nothing more than\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
						}
					}
					if released {
						held = nil
					}
					b.holds(t, b.served, held...)
					apart, kept := answer != accepted, b.c.Status().Reload
					if b.c.tableApart != apart || (kept != nil) != apart || apart && kept.State != control.ReloadRefused {
						t.Errorf("the reconciler's table counts as apart %t and the status shows the reload as %+v, want both only where the way back did not end behind an accepted table read back, %t",
							b.c.tableApart, kept, apart)
					}
					if answer == unowed && !reflect.DeepEqual(kept, b.kept) {
						t.Errorf("the status shows the reload as %+v, want the one before it kept, %+v", kept, b.kept)
					}
					if answer == unread {
						return
					}

					b.c.passes = nil
					b.reconciler.answers = append(b.reconciler.answers, answerOf(nil))
					writeConfig(t, b.path, b.served)
					if err := b.c.ReloadFrom(b.path); err != nil || (b.reconciler.handed() == 5) != apart || b.c.Status().Reload != nil {
						t.Errorf("the next reload of the served file answered %v, the reconciler was handed %d tables in all and the status shows %+v, want its table handed over %t and no record",
							err, b.reconciler.handed(), b.c.Status().Reload, apart)
					}
					b.holds(t, b.served)
				})
			}
		}
	}
}

// shownAtEvents records the reload status at each subsequent daemon.reload
// event. A pending reload's worker emits the event before it records the
// end of that reload
func shownAtEvents(t *testing.T, c *Client) *[]control.ReloadStatus {
	t.Helper()
	shown := new([]control.ReloadStatus)
	_, during := c.events.Subscribe(func(kind, _ string, _ []slog.Attr) bool {
		if kind == "daemon.reload" {
			var status control.ReloadStatus
			if kept := c.lateReload.Load(); kept != nil {
				status = *kept
			}
			*shown = append(*shown, status)
		}
		return false
	}, 0)
	t.Cleanup(during.Close)
	*shown = nil
	return shown
}

// A pending reload that is refused with its way back failed ends in the status
// once, as its worker records it. Up to then the status shows it pending, with
// no refusal and no time of an end: at the event of the refusal, which comes
// ahead of that record, a reader still finds the reload pending.
func TestPendingReloadRefusedShowsNoEndAheadOfItsRecord(t *testing.T) {
	before, after := overlayOf("198.51.100.0/24"), overlayOf("198.51.100.0/24", "203.0.113.0/24")
	mtu, stuck := errors.New("tun mtu refused"), errors.New("the antispoof filter refused the overlay")
	lost := errors.New("kernel: the table before did not stand")
	for name, test := range map[string]struct {
		// answer is the reconciler's to the reload's table
		answer error
		// mtu is whether the device refuses the reload's tun MTU
		mtu bool
		// stuck is which table handed over has the filter refuse its requests from there on, 0 for none
		stuck int
		// back is the answer the table before is owed where the reload hands it back
		back chan error
		// stopped is whether the node's stop has ended the worker's wait as the answer comes
		stopped bool
		reasons []error
	}{
		"refused and not restored":                       {answer: errors.Join(lost, kernel.ErrUnrestored), reasons: []error{lost}},
		"refused, and the filter does not go back":       {answer: lost, stuck: 1, reasons: []error{lost, stuck}},
		"the filter refuses, and the table before fails": {stuck: 1, back: answerOf(lost), reasons: []error{stuck, lost}},
		"the tun refuses, and the table before fails":    {mtu: true, back: answerOf(lost), reasons: []error{mtu, lost}},
		"the tun refuses behind a stop, the table before unanswered": {mtu: true, stuck: 2, back: make(chan error, 1), stopped: true,
			reasons: []error{mtu, stuck, errBackUnjudged}},
	} {
		t.Run(name, func(t *testing.T) {
			c, path, reconciler, filter := stepNode(t, &kernel.Table{}, before)
			served := c.config()
			next := *served
			next.Overlay = after
			if test.mtu {
				refuseTUNMTU(t, c, &next, mtu, nil)
			}
			answer := make(chan error, 1)
			reconciler.answers = []chan error{answer, test.back}
			c.SetReconciler(Reconciler{Table: func(table kernel.Table, overlay []schema.Prefix, announced []netip.Prefix) (<-chan error, error) {
				if reconciler.handed()+1 == test.stuck {
					filter.mu.Lock()
					filter.refusal = stuck
					filter.mu.Unlock()
				}
				return reconciler.setTable(table, overlay, announced)
			}})
			writeConfig(t, path, &next)
			spentWait(c)
			following := followClientReload(t, c, reconciler)
			var err error
			within(t, "the reload to be left pending once its wait has ended", func() { err = c.ReloadFrom(path) })
			if err != nil {
				t.Fatalf("the reload answered %v, want it left pending", err)
			}
			if _, pending := nextReload(t, c, following); !pending {
				t.Fatal("the reload is not pending once its wait has ended")
			}
			record, row := pendingOf(c), *c.Status().Reload
			shown := shownAtEvents(t, c)
			c.reloadMu.Lock()
			answer <- test.answer
			if test.stopped {
				c.endPending()
			}
			c.reloadMu.Unlock()
			awaited(t, "the pending reload worker to finish", record.done)
			attrs, pending := nextReload(t, c, following)
			if pending || c.config() != served {
				t.Fatalf("the answered reload is pending %t and the node serves the file before %t", pending, c.config() == served)
			}
			if row.State != control.ReloadPending || !row.At.IsZero() || !reflect.DeepEqual(*shown, []control.ReloadStatus{row}) {
				t.Errorf("the status showed the reload as %+v at the event of its refusal, want it pending there, %+v", *shown, row)
			}
			kept := c.Status().Reload
			if kept == nil || kept.State != control.ReloadRefused || kept.At.IsZero() || kept.Path != row.Path || !kept.Since.Equal(row.Since) || kept.Error != attrs["err"] {
				t.Fatalf("the status shows the reload as %+v, want it refused since %s with %q", kept, row.Since, attrs["err"])
			}
			for _, reason := range test.reasons {
				if !strings.Contains(kept.Error, reason.Error()) {
					t.Errorf("the status gives the refusal as %q, want %q in it", kept.Error, reason)
				}
			}
			if !c.tableApart {
				t.Error("the reconciler's table counts as the served file's after a way back that failed")
			}
		})
	}
}

// A reload refused inside its wait, with the table before unanswered and the
// filter not gone back, shows restoring as its first state and ends once, at
// the answer, with every failure in it. Nothing the reload calls comes between
// the 2 records it could make there, so keepRefused is asked by itself too: it
// leaves the record alone while the table before is unanswered.
func TestReloadRefusedWithTheTableBeforeUnansweredShowsNoEnd(t *testing.T) {
	before, after := overlayOf("198.51.100.0/24"), overlayOf("198.51.100.0/24", "203.0.113.0/24")
	mtu, stuck := errors.New("tun mtu refused"), errors.New("the antispoof filter refused the overlay")
	c, path, reconciler, filter := stepNode(t, &kernel.Table{}, before)
	served := c.config()
	next := *served
	next.Overlay = after
	refuseTUNMTU(t, c, &next, mtu, nil)
	back := make(chan error, 1)
	reconciler.answers = []chan error{answerOf(nil), back}
	budget, end := context.WithCancelCause(context.Background())
	defer end(nil)
	c.passes = func() (context.Context, context.CancelFunc) { return budget, func() {} }
	c.SetReconciler(Reconciler{Table: func(table kernel.Table, overlay []schema.Prefix, announced []netip.Prefix) (<-chan error, error) {
		if reconciler.handed() == 1 {
			// the wait ends as the table before is handed back, and the filter refuses each request from there on
			end(errPassWait)
			filter.mu.Lock()
			filter.refusal = stuck
			filter.mu.Unlock()
		}
		return reconciler.setTable(table, overlay, announced)
	}})
	writeConfig(t, path, &next)
	following, shown := followClientReload(t, c, reconciler), shownAtEvents(t, c)
	var err error
	within(t, "the reload to be refused once its wait has ended", func() { err = c.ReloadFrom(path) })
	if _, pending := nextReload(t, c, following); !pending || !errors.Is(err, mtu) || !errors.Is(err, stuck) || c.config() != served {
		t.Fatalf("the reload answered %v with a way back pending %t and serves the file before %t", err, pending, c.config() == served)
	}
	row := *c.Status().Reload
	if row.State != control.ReloadRestoring || !row.At.IsZero() || !strings.Contains(row.Error, mtu.Error()) || !strings.Contains(row.Error, stuck.Error()) {
		t.Fatalf("the status shows the reload as %+v, want it restoring with both failures and no end", row)
	}
	answerReload(t, c, back, nil)
	if _, pending := nextReload(t, c, following); pending {
		t.Fatal("the answered way back is still pending")
	}
	if !reflect.DeepEqual(*shown, []control.ReloadStatus{row, row}) {
		t.Errorf("the status showed the reload as %+v at its events, want it restoring at each, %+v", *shown, row)
	}
	kept := c.Status().Reload
	if kept == nil || kept.State != control.ReloadRefused || kept.At.IsZero() || !kept.Since.Equal(row.Since) || kept.Error != row.Error || !c.tableApart {
		t.Errorf("the status shows the reload as %+v and the reconciler's table counts as apart %t, want it refused with %q and apart", kept, c.tableApart, row.Error)
	}

	c.reloadMu.Lock()
	defer c.reloadMu.Unlock()
	run := &reloadRun{path: path, asked: time.Now().UTC(), back: back}
	c.keepRefused(run, stuck)
	if got := c.lateReload.Load(); got != kept {
		t.Errorf("with the table before unanswered the refusal was recorded as %+v, want the record left alone", got)
	}
	run.back = nil
	c.keepRefused(run, stuck)
	if got := c.lateReload.Load(); got == kept || got.State != control.ReloadRefused || got.At.IsZero() || got.Error != stuck.Error() {
		t.Errorf("with nothing left to wait for the refusal was recorded as %+v, want it refused with %q", got, stuck)
	}
}
