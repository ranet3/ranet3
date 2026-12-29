// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package client

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/schema"
	"ranet3.com/pkgs/ranet3/srv6"
)

// aheadCase is a node in mode off, whose tun follows the mesh's own default.
type aheadCase struct {
	*publishCase
	// refused holds for each table whether the tun refused a default as the reconciler got it
	refused []bool
	// at runs as the table of that number is handed over, the first being 1
	at map[int]func() error
}

func aheadOf(t *testing.T) *aheadCase {
	t.Helper()
	p := aheadFrom(t, nil)
	p.settle(1, aheadOff)
	p.want(t, "at the start", aheadFollows)
	return p
}

// aheadFrom is the same for a node with exit.
func aheadFrom(t *testing.T, exit *exitchoice.File) *aheadCase {
	t.Helper()
	p := &aheadCase{publishCase: publishOf(t, exit), at: map[int]func() error{}}
	adapter := p.c.reconcilerNow()
	adapter.Table = func(table kernel.Table, overlay []schema.Prefix, announced []netip.Prefix) (<-chan error, error) {
		p.refused = append(p.refused, p.c.Mesh.Steering().RefusesDefault())
		if at := p.at[len(p.refused)]; at != nil {
			if err := at(); err != nil {
				return nil, err
			}
		}
		// The leaf's own recorder takes no way back.
		return p.leaf.setTable(table, overlay, announced)
	}
	adapter.PrepareFinal = func(table kernel.Table, overlay []schema.Prefix, announced []netip.Prefix) (func() (<-chan error, error), error) {
		return func() (<-chan error, error) { return adapter.Table(table, overlay, announced) }, nil
	}
	p.c.SetReconciler(adapter)
	return p
}

func aheadOff(r *kernel.ExitReport) { r.Asked, r.Switch = false, kernel.ExitSwitchDeleted }

// aheadBeside is aheadOff where 2 steps failed that no direct egress waits for:
// a rule of another program takes a lookup, and the switch before stays.
func aheadBeside(r *kernel.ExitReport) {
	aheadOff(r)
	r.OtherError = "a lookup is taken by another table"
	r.Switch, r.SwitchError = kernel.ExitSwitchDeletionFailed, "the table is busy"
}

var (
	aheadFollows = publishWant{mtu: 1400}
	// the near path leaves 1336 bytes, which the tun takes ahead of it
	aheadWaits = publishWant{sids: publishRefuses, mtu: 1336, owed: true}
)

func (p *aheadCase) fails(t *testing.T, change func(*config.Config)) error {
	t.Helper()
	next := *p.c.config()
	change(&next)
	writeConfig(t, p.path, &next)
	err := p.c.ReloadFrom(p.path)
	if err == nil {
		t.Fatal("the reload was applied")
	}
	return err
}

// The pass that applies an exit puts the host's defaults into the tun before
// the client knows of it, so the tun refuses them from before the hand-over on.
func TestReloadFromModeOffRefusesADefaultBeforeTheHandOver(t *testing.T) {
	block := func(selected *string, fallback string) func(*config.Config) {
		return func(next *config.Config) {
			next.Cap.Exit = publishExitOf("near", fallback, "near", "far")
			next.Cap.Exit.Default = selected
		}
	}
	for _, tc := range []struct {
		name        string
		change      func(*config.Config)
		waits, ends publishWant
	}{
		{"a path", publishNear, aheadWaits, publishWant{sids: 1, mtu: 1336}},
		{"a longer path", publishFar, publishWant{sids: publishRefuses, mtu: 1320, owed: true}, publishWant{sids: 2, mtu: 1320}},
		{"a path without the kill switch", block(new("near"), "uplink"), aheadWaits, publishWant{sids: 1, mtu: 1336}},
		{"the mesh's own choice", block(new("auto"), "none"), publishWant{sids: publishRefuses, mtu: 1400, owed: true}, aheadFollows},
		{"direct egress", block(nil, "uplink"), publishWant{sids: publishRefuses, mtu: 1400, owed: true}, publishWant{sids: publishRefuses, mtu: 1400}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := aheadOf(t)
			p.reload(t, tc.change)
			if want := []bool{true}; !slices.Equal(p.refused, want) {
				t.Fatalf("the tun refused a default as each table was handed over: %v, want %v", p.refused, want)
			}
			p.want(t, "before any pass", tc.waits)
			p.settle(1, aheadOff)
			p.publish()
			p.want(t, "after a pass on the table before it", tc.waits)
			p.settle(p.stamp(), func(r *kernel.ExitReport) { r.RoutesJudged, r.RoutePending = false, "another route holds the key ::/0" })
			p.publish()
			p.want(t, "while another route holds a key", tc.waits)
			p.settle(p.stamp(), nil)
			p.publish()
			p.want(t, "once the change is applied", tc.ends)
		})
	}
}

// A refusal lasts as long as the passes on the path fail, with the cause kept
// for the status, and a reload without the block ends it.
func TestLastingRefusalNamesItsCauseAndEndsWithTheBlock(t *testing.T) {
	p := aheadOf(t)
	p.reload(t, publishNear)
	for range 3 {
		p.settle(p.stamp(), func(r *kernel.ExitReport) { r.RouteError = "the write failed" })
		p.publish()
		p.want(t, "behind a failed pass", aheadWaits)
	}
	if waits := p.c.exitWaits.Load(); waits == nil || waits.cause != "the write failed" {
		t.Errorf("the status is given %+v as what the change waits for, want the failed write", waits)
	}
	p.reload(t, func(next *config.Config) { next.Cap.Exit = nil })
	p.settle(p.stamp(), aheadOff)
	p.publish()
	p.want(t, "without the block", aheadFollows)
	if waits := p.c.exitWaits.Load(); waits != nil {
		t.Errorf("the status is still given %+v", waits)
	}
}

// Where the path is refused before it went in, the request behind it is still
// owed and the tun is as it was.
func TestRefusedPathLeavesThePendingRequest(t *testing.T) {
	refused := errors.New("the reconciler refused the table")
	p := aheadOf(t)
	p.at[2] = func() error { return refused }
	p.reload(t, func(next *config.Config) {
		next.Cap.Exit = publishExitOf("auto", "none", "near", "far")
	})
	waits := publishWant{sids: publishRefuses, mtu: 1400, owed: true}
	p.want(t, "before the pass on the mesh's own choice", waits)
	if err := p.fails(t, publishNear); !errors.Is(err, refused) {
		t.Fatalf("the reload was refused with %v, want %v", err, refused)
	}
	p.want(t, "after the refused path", waits)
	p.settle(p.stamp(), nil)
	p.publish()
	p.want(t, "once that is in", aheadFollows)
}

// A reload whose table never went in, or that the reconciler refused and took
// out again, leaves the tun refusing until the next report says that mode off
// is still in.
func TestRefusedTableLeavesTheTunInModeOff(t *testing.T) {
	refused := errors.New("the reconciler refused the table")
	p := aheadOf(t)
	p.at[1] = func() error { return refused }
	if err := p.fails(t, publishNear); !errors.Is(err, refused) {
		t.Fatalf("the reload was refused with %v, want %v", err, refused)
	}
	refuses := publishWant{sids: publishRefuses, mtu: 1400, owed: true}
	p.want(t, "after a table that was not taken", refuses)
	p.publish()
	p.want(t, "with the report from before it", refuses)
	p.settle(p.stamp(), aheadOff)
	p.publish()
	p.want(t, "once the table before is known to be in", aheadFollows)

	p = aheadOf(t)
	answer := publishPending(t, p.publishCase, publishNear)
	p.want(t, "while the reload is pending", publishWant{sids: publishRefuses, mtu: 1400})
	answerReload(t, p.c, answer, refused)
	p.want(t, "after the table was taken out again", refuses)
	p.settle(p.stamp(), aheadOff)
	p.publish()
	p.want(t, "once the table before is known to be back", aheadFollows)
	for i, got := range p.refused {
		if !got {
			t.Errorf("the tun let a default through as table %d was handed over", i+1)
		}
	}
}

// The pass on a refused table can have left the kill switch broken, so an exit
// that needs it waits for a report where the reconciler has taken the table out
// again, and one that does not is back in the same call.
func TestRefusedTableHasTheExitWaitForItsKillSwitch(t *testing.T) {
	refused := errors.New("the reconciler refused the table")
	for fallback, waits := range map[string]bool{"none": true, "uplink": false} {
		p := aheadFrom(t, publishExitOf("near", fallback, "near", "far"))
		near := publishWant{sids: 1, mtu: 1336}
		if !waits {
			p.settle(1, aheadOff)
		}
		p.publish()
		p.want(t, "at the start", near)
		answer := publishPending(t, p.publishCase, func(next *config.Config) { next.Cap.Exit = publishExitOf("far", fallback, "near", "far") })
		if !p.c.Mesh.Steering().RefusesDefault() {
			t.Error("while the reload is pending the tun does not refuse")
		}
		answerReload(t, p.c, answer, refused)
		if waits {
			p.want(t, "with the table taken out again", publishWant{sids: publishRefuses, mtu: 1336, owed: true})
			p.settle(1, func(r *kernel.ExitReport) { r.Switch = kernel.ExitSwitchNotHolding })
			p.publish()
			p.want(t, "with the switch broken", publishWant{sids: publishRefuses, mtu: 1336, owed: true})
			p.settle(1, nil)
			p.publish()
		}
		p.want(t, "once the exit before is known to be in", near)
	}
}

// What a request waits for whose table no pass had taken as the next reload
// went out. The reconciler applies it ahead of a table it refuses, so that one
// costs it nothing. One whose table stays in does, since no pass applies the
// request then, so log and status name that reload, and the next one hands the
// request's table over, even of the same file.
func TestRefusedReloadNamesTheRequestItCost(t *testing.T) {
	refused := errors.New("the trial fails")
	for _, tc := range []struct {
		name        string
		change      func(*config.Config)
		waits, ends publishWant
		// off says that the request drops cap.exit, so that it needs no kill switch and a failed pass has it wait for no exit
		off bool
	}{
		{"another exit", publishFar, publishWant{sids: publishRefuses, mtu: 1320, owed: true}, publishWant{sids: 2, mtu: 1320}, false},
		{"the mesh's own choice", func(next *config.Config) { next.Cap.Exit = publishExitOf("auto", "none", "near", "far") },
			publishWant{sids: publishRefuses, mtu: 1336, waiting: 1400, owed: true}, publishWant{mtu: 1400}, false},
		{"no exit", func(next *config.Config) { next.Cap.Exit = nil },
			publishWant{sids: 1, mtu: 1336, waiting: 1400, owed: true}, publishWant{mtu: 1400}, true},
		{"the exit before again", publishTable, publishWant{sids: 1, mtu: 1336, owed: true}, publishWant{sids: 1, mtu: 1336}, false},
	} {
		for _, how := range []struct{ late, stays bool }{{}, {late: true}, {stays: true}, {true, true}} {
			t.Run(fmt.Sprintf("%s, refused late %t, its table stays %t", tc.name, how.late, how.stays), func(t *testing.T) {
				p := publishOf(t, publishExitOf("near", "none", "near", "far"))
				first := p.stamp()
				p.reload(t, tc.change)
				asked := p.stamp()
				p.want(t, "before any pass", tc.waits)
				// says reads what the change waits for and whether the status keeps the refused reload as the one that cost it
				says := func(when, cause string, cost bool) {
					t.Helper()
					p.c.reloadMu.Lock()
					defer p.c.reloadMu.Unlock()
					waits, late := p.c.exitWaits.Load(), p.c.lateReload.Load()
					if (waits == nil) != (cause == "") || waits != nil && waits.cause != cause {
						t.Errorf("%s the change waits for %+v, want %q", when, waits, cause)
					}
					if got := late != nil && late.State == control.ReloadRefused && late.Path == p.path && !late.Since.IsZero() && !late.At.IsZero() &&
						strings.Contains(late.Error, refused.Error()) && strings.HasSuffix(late.Error, ", and the cap.table asked for before it is not in, which the next reload hands over again"); got != cost {
						t.Errorf("%s the status keeps the reload %+v, want it to say what that cost %t", when, late, cost)
					}
				}
				settle := func(change uint64) {
					p.settle(change, func(r *kernel.ExitReport) {
						if tc.off {
							aheadOff(r)
						}
					})
					p.publish()
				}
				if !how.stays {
					refuseReload(t, p, publishTable, how.late, refused)
					p.want(t, "after the refused reload", tc.waits)
					p.settle(first, func(r *kernel.ExitReport) { r.Outdated = true })
					p.publish()
					says("behind a report from before the refusal", "", false)
					tables := len(p.leaf.tables)
					p.reload(t, func(*config.Config) {})
					if got := len(p.leaf.tables); got != tables {
						t.Errorf("a reload that changes nothing handed over %d tables", got-tables)
					}
					p.settle(asked, func(r *kernel.ExitReport) { r.RouteError = "the write failed" })
					p.publish()
					failed := "the write failed"
					if tc.off {
						failed = ""
					}
					says("behind a failed pass on its table", failed, false)
					settle(asked)
					p.want(t, "once the change is applied", tc.ends)
					says("once the change is applied", "", false)
					return
				}
				loses := publishTable
				if tc.ends.sids == 0 {
					// No path is left that needs more than the smaller mtu.
					loses = func(next *config.Config) { next.Cap.Exit = publishExitOf("auto", "none"); publishSmaller(next) }
				}
				stays, waits := loseTable(t, p, loses, how.late, refused), tc.waits
				waits.sids = publishRefuses
				p.want(t, "after the refused reload", waits)
				if !how.late {
					p.settle(stays, func(r *kernel.ExitReport) { r.Outdated = true })
					p.publish()
					says("behind a report from before a start", "", false)
				}
				const cause = "the refused reload of %s took the place of its cap.table, which the next reload hands over again"
				p.settle(stays, nil)
				p.publish()
				p.want(t, "with the refused table in force", waits)
				says("with the refused table in force", fmt.Sprintf(cause, p.path), true)
				asked = p.stamp()
				p.reload(t, func(*config.Config) {})
				if p.stamp() == asked {
					t.Fatal("the next reload handed no table over")
				}
				p.settle(stays, nil)
				p.publish()
				p.want(t, "with the table handed over again", waits)
				says("with the table handed over again", "", false)
				settle(p.stamp())
				p.want(t, "once that is in", tc.ends)
				says("once that is in", "", false)
			})
		}
	}
}

// A reload that is refused behind the one that cost the request its table keeps
// its own row in the status, whether a report has named the loss by then and
// whether the reload was left pending or not. What the request waits for goes on
// naming the one whose table stays in.
func TestReloadRefusedBehindALostTableKeepsItsOwnRow(t *testing.T) {
	lost, refused := errors.New("the trial fails"), fmt.Errorf("%w: a route stayed", kernel.ErrUnrestored)
	for _, how := range []struct{ named, late bool }{{}, {late: true}, {named: true}, {true, true}} {
		t.Run(fmt.Sprintf("the loss named before %t, refused late %t", how.named, how.late), func(t *testing.T) {
			p := publishOf(t, publishExitOf("near", "none", "near", "far"))
			p.reload(t, publishFar)
			stays, first := loseTable(t, p, publishTable, false, lost), p.path
			row := func(when string, refusal error, cost bool) {
				t.Helper()
				p.settle(stays, nil)
				p.publish()
				if late := p.c.lateReload.Load(); late == nil || late.State != control.ReloadRefused || late.Path != p.path || !strings.Contains(late.Error, refusal.Error()) ||
					strings.HasSuffix(late.Error, "which the next reload hands over again") != cost {
					t.Errorf("%s the status keeps %+v, want the reload of %s refused with %q, and that it cost a table %t", when, late, p.path, refusal, cost)
				}
				if waits := p.c.exitWaits.Load(); waits == nil || waits.cause != "the refused reload of "+first+" took the place of its cap.table, which the next reload hands over again" {
					t.Errorf("%s the change waits for %+v, want the reload of %s", when, waits, first)
				}
			}
			if how.named {
				row("behind the loss", lost, true)
			} else {
				// The next reload reads the last report as it is admitted, and this one tells it nothing.
				p.settle(stays, func(r *kernel.ExitReport) { r.Outdated = true })
			}
			p.path = filepath.Join(t.TempDir(), "second.json")
			refuseReload(t, p, publishTable, how.late, refused)
			row("behind the second refusal", refused, false)
			row("behind the next pass", refused, false)
			tables := len(p.leaf.tables)
			p.reload(t, func(*config.Config) {})
			if got := len(p.leaf.tables); got != tables+1 {
				t.Errorf("the next reload handed %d tables over, want one", got-tables)
			}
		})
	}
}

// A node without cap.exit names the reload that cost it its table as any other does, since no pass will, whatever that reload asked for and
// however late the table before it was refused. With that handed over again it follows no exit, so nothing tells of one.
func TestRefusedReloadNamesTheTableItCostANodeWithoutAnExit(t *testing.T) {
	const line, again = "the reconciler is not done with the cap.table asked for", "the next reload hands over again"
	refused := errors.New("the trial fails")
	for _, tc := range []struct {
		name   string
		change func(*config.Config)
		late   bool
		// owed says that the device refused a larger mtu
		owed bool
	}{
		{"a reload that asks for an exit", publishNear, false, false},
		{"a reload that asks for an exit, refused late", publishNear, true, false},
		{"a reload of cap.table and link.mtu", publishSmaller, false, false},
		{"a reload of cap.table and link.mtu, refused late", publishSmaller, true, false},
		{"a reload of cap.table and link.mtu, with a larger mtu owed", publishSmaller, false, true},
		{"a reload of cap.table and link.mtu, refused late with a larger mtu owed", publishSmaller, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, ends := publishWithoutAnExit(t, tc.owed)
			// With the start settled the client reads no more reports by itself.
			before := len(p.published())
			written := capturedLog(t)
			p.follow(t)
			p.reload(t, publishEqual)
			// The loop can read the last report as soon as the reload has ended, so that one is from before a start already.
			p.outdate()
			stays := loseTable(t, p, tc.change, tc.late, refused)
			p.decided(t, p.settle(stays, func(r *kernel.ExitReport) { r.Outdated = true }))
			row := func(lost bool) bool {
				late := p.c.lateReload.Load()
				return late != nil && late.State == control.ReloadRefused && late.Path == p.path && strings.Contains(late.Error, refused.Error()) && strings.HasSuffix(late.Error, again) == lost
			}
			if !row(false) {
				t.Errorf("behind a report from before a start the status keeps %+v, want the refusal alone", p.c.lateReload.Load())
			}
			p.settle(stays, aheadOff)
			waitFor(t, 5*time.Second, "the status to name the refused reload", func() bool { return row(true) })
			p.settle(stays, aheadOff)
			p.publish()
			if lines := written.lines(line); len(lines) != 1 || !strings.Contains(lines[0], tableLost+p.path) || !row(true) {
				t.Errorf("the log tells of the table in %q and the status keeps %+v, want one line that names the refused reload", lines, p.c.lateReload.Load())
			}
			if pending := p.c.requestedExit(nil).Pending; pending == nil || pending.Step != "next reload" {
				t.Errorf("the status waits for %+v, want the next reload", pending)
			}
			tables := len(p.leaf.tables)
			p.reload(t, func(*config.Config) {})
			if got := len(p.leaf.tables); got != tables+1 {
				t.Fatalf("the next reload handed %d tables over, want one", got-tables)
			}
			p.settle(p.stamp(), aheadOff)
			p.publish()
			p.want(t, "with the table handed over again", ends)
			if !row(false) {
				t.Errorf("with the table handed over again the status keeps %+v, want the refusal alone", p.c.lateReload.Load())
			}
			// The device refuses the larger mtu again behind the table handed over again.
			records := 0
			if tc.owed {
				records = 1
			}
			if got, lines := len(p.published())-before, written.count("the tun follows the requested exit"); got != records || lines != 0 {
				t.Errorf("the node recorded %d times and logged %d lines on an exit it follows, want %d and none", got, lines, records)
			}
			if lines := written.count("the tun waits for the reconciler"); lines != 0 {
				t.Errorf("the log has %d lines on an exit the node waits for", lines)
			}
		})
	}
}

// A client whose request is settled reads no more reports by itself. A refused
// reload ends what settled the request, so the client reads on until a report
// settles it again, also where the tun keeps its exit and waits for nothing.
func TestRefusedReloadHasASettledClientReadOn(t *testing.T) {
	for _, late := range []bool{false, true} {
		t.Run(fmt.Sprintf("refused late %t", late), func(t *testing.T) {
			p := publishOf(t, publishExitOf("near", "none", "near", "far"))
			read := p.settle(p.stamp(), nil)
			p.follow(t)
			p.decided(t, read)
			refuseReload(t, p, publishTable, late, errors.New("the trial fails"))
			p.decided(t, p.settle(p.stamp(), func(r *kernel.ExitReport) { r.Outdated = true }))
			p.want(t, "behind the refusal", publishWant{sids: 1, mtu: 1336})
			p.decided(t, p.settle(p.stamp(), nil))
			p.c.reloadMu.Lock()
			defer p.c.reloadMu.Unlock()
			if !p.c.settled {
				t.Error("the report on the table before did not settle the request again")
			}
		})
	}
}

// refuseReload has the reconciler refuse the table of a reload of change with
// refusal, while that reload waits for it or, late, once it was left pending.
func refuseReload(t *testing.T, p *publishCase, change func(*config.Config), late bool, refusal error) {
	t.Helper()
	if late {
		answerReload(t, p.c, publishPending(t, p, change), refusal)
		return
	}
	answer := make(chan error, 1)
	answer <- refusal
	p.leaf.mu.Lock()
	p.leaf.answers = append(make([]chan error, len(p.leaf.tables)), answer)
	p.leaf.mu.Unlock()
	next := *p.c.config()
	change(&next)
	writeConfig(t, p.path, &next)
	if err := p.c.ReloadFrom(p.path); !errors.Is(err, refusal) {
		t.Fatalf("the reload ended with %v, want %v", err, refusal)
	}
}

// publishSmaller moves cap.table and has the tun of a node without an exit path take a smaller mtu than one with the near path has.
func publishSmaller(next *config.Config) { publishTable(next); next.Link.MTU = 1330 }

// loseTable has the device refuse a reload of change behind its table, and the reconciler the table before that with refusal, while the reload
// waits for it or, late, once it was left pending. It returns the change of the table that stays in force.
func loseTable(t *testing.T, p *publishCase, change func(*config.Config), late bool, refusal error) (stays uint64) {
	t.Helper()
	adapter := p.c.reconcilerNow()
	// The leaf's own recorder takes no way back.
	adapter.Table = p.leaf.setTable
	p.c.SetReconciler(adapter)
	back, busy, tables := make(chan error, 1), errors.New("the device is busy"), len(p.leaf.tables)
	p.leaf.mu.Lock()
	p.leaf.answers = append(make([]chan error, tables+1), back)
	p.leaf.mu.Unlock()
	next := *p.c.config()
	change(&next)
	if next.Link.MTU == p.c.config().Link.MTU {
		next.Link.MTU = 1380
	}
	writeConfig(t, p.path, &next)
	set, passes := p.dev.set, p.c.passes
	p.dev.set = func(int) error { return busy }
	if late {
		spentWait(p.c)
	} else {
		back <- refusal
	}
	if err := p.c.ReloadFrom(p.path); !errors.Is(err, busy) || errors.Is(err, refusal) == late || len(p.leaf.tables) != tables+2 {
		t.Fatalf("the reload ended with %v behind %d tables, want the device's refusal behind one and the one before", err, len(p.leaf.tables)-tables)
	}
	p.dev.set, p.c.passes = set, passes
	if late {
		answerReload(t, p.c, back, refusal)
	}
	return p.leaf.tables[tables].ExitChange()
}

// Past the hand-over the refused table's defaults can stand in the kernel until
// a later pass, and the reconciler's last report can be older than that table.
// The tun refuses until a report on the table before, handed back, says that it
// is in force.
func TestRefusedReloadRefusesADefaultUntilTheTableBeforeIsBack(t *testing.T) {
	refused := errors.New("refused")
	wider := func(next *config.Config) {
		next.Overlay = append(slices.Clone(next.Overlay), schema.MustPrefix("198.51.100.0/24"))
	}
	starts := []struct {
		name    string
		exit    *exitchoice.File
		asks    func(*config.Config)
		clean   func(*kernel.ExitReport)
		follows publishWant
	}{
		{"mode off", nil, publishNear, aheadBeside, aheadFollows},
		// neither a drain of the tun nor a kill switch has this one wait
		{"an exit without a kill switch", publishExitOf("near", "uplink", "near", "far"), publishFarUnderUplink, aheadOff, publishWant{sids: 1, mtu: 1336}},
	}
	for _, tc := range []struct {
		name    string
		change  func(*config.Config)
		prepare func(t *testing.T, p *aheadCase)
		// back says the table before goes back, and else the next reload brings it
		back bool
		// handed counts the tables offered, the one before among them
		handed int
	}{
		{"the device refuses the mtu", func(*config.Config) {}, func(_ *testing.T, p *aheadCase) {
			p.dev.set = func(int) error { return refused }
		}, true, 2},
		{"the filter refuses the request behind the table", wider, func(_ *testing.T, p *aheadCase) {
			border := &borderRecord{border: *p.c.config().Border()}
			p.c.SetBorder(border)
			p.at[1] = func() error { border.refusal = refused; return nil }
			p.at[2] = func() error { border.refusal = nil; return nil }
		}, true, 2},
		{"the filter refuses that and the request behind the table before", wider, func(_ *testing.T, p *aheadCase) {
			border := &borderRecord{border: *p.c.config().Border()}
			p.c.SetBorder(border)
			p.at[1] = func() error { border.refusal = refused; return nil }
		}, true, 2},
		{"the device refuses the mtu and the filter the request behind the table before", wider, func(_ *testing.T, p *aheadCase) {
			border := &borderRecord{border: *p.c.config().Border()}
			p.c.SetBorder(border)
			p.dev.set = func(int) error { return refused }
			p.at[2] = func() error { border.refusal = refused; return nil }
		}, true, 2},
		{"the filter refuses that and the reconciler the table before", wider, func(_ *testing.T, p *aheadCase) {
			border := &borderRecord{border: *p.c.config().Border()}
			p.c.SetBorder(border)
			p.at[1] = func() error { border.refusal = refused; return nil }
			p.at[2] = func() error { border.refusal = nil; return refused }
		}, false, 2},
		{"the filter refuses the way back", wider, func(_ *testing.T, p *aheadCase) {
			border := &borderRecord{border: *p.c.config().Border()}
			p.c.SetBorder(border)
			p.dev.set = func(int) error { border.refusal = refused; return refused }
		}, false, 1},
	} {
		for _, start := range starts {
			t.Run(start.name+"/"+tc.name, func(t *testing.T) {
				p := aheadFrom(t, start.exit)
				p.settle(1, aheadOff)
				p.want(t, "at the start", start.follows)
				tc.prepare(t, p)
				if err := p.fails(t, func(next *config.Config) { start.asks(next); tc.change(next) }); !errors.Is(err, refused) {
					t.Fatalf("the reload was refused with %v, want %v", err, refused)
				}
				p.dev.set = nil
				if want := slices.Repeat([]bool{true}, tc.handed); !slices.Equal(p.refused, want) {
					t.Fatalf("the tun refused a default as each table was handed over: %v, want %v", p.refused, want)
				}
				if last := p.leaf.tables[len(p.leaf.tables)-1].ExitChange(); tc.back != (last == p.stamp()) {
					t.Fatalf("the last table carries the change %d and the node waits for %d, with the table before handed back %t", last, p.stamp(), tc.back)
				}
				waits := publishWant{sids: publishRefuses, mtu: start.follows.mtu, owed: true}
				p.want(t, "after the refusal", waits)
				p.follow(t)
				// the pass under way at the refusal began on the table before the reload, or on the refused one
				p.decided(t, p.settle(1, aheadOff))
				p.want(t, "after a report from before the reload", waits)
				p.decided(t, p.settle(2, nil))
				p.want(t, "after a pass on the refused table", waits)
				held, late := p.c.exitWaits.Load(), p.c.lateReload.Load()
				if tc.back != (held == nil) || !tc.back && (!strings.HasSuffix(held.cause, "the next reload hands over again") || late == nil || !strings.HasSuffix(late.Error, ", and the cap.table asked for before it is not in, which the next reload hands over again")) {
					t.Errorf("the change waits for %+v and the status keeps %+v, with its table handed back %t", held, late, tc.back)
				}
				if !tc.back {
					p.c.border.Store(nil)
					p.reload(t, func(*config.Config) {})
					p.want(t, "with that table handed over again", waits)
				}
				// A filter or a table apart from the file is no reason to ask for more than the change needs.
				p.decided(t, p.settle(p.stamp(), start.clean))
				p.want(t, "once the table before is in force", start.follows)
			})
		}
	}
}

// A table the reconciler could not take out again leaves its routes beside the
// table before, which the reconciler keeps to. It answers ahead of that turn's
// report, so the tun refuses until a later turn finds nothing of the refused one.
func TestUnrestoredTableKeepsTheRefusal(t *testing.T) {
	for _, tc := range []struct {
		name   string
		exit   *exitchoice.File
		change func(*config.Config)
		// clean is the report of a turn that finds nothing of the refused table
		clean   func(*kernel.ExitReport)
		follows publishWant
	}{
		{"mode off", nil, publishNear, aheadBeside, aheadFollows},
		// neither a drain of the tun nor a kill switch has this one wait
		{"an exit without a kill switch", publishExitOf("near", "uplink", "near", "far"), publishFarUnderUplink, aheadOff, publishWant{sids: 1, mtu: 1336}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := aheadFrom(t, tc.exit)
			p.settle(1, aheadOff)
			p.want(t, "at the start", tc.follows)
			answer := publishPending(t, p.publishCase, tc.change)
			answerReload(t, p.c, answer, fmt.Errorf("%w: a route stayed", kernel.ErrUnrestored))
			waits := publishWant{sids: publishRefuses, mtu: tc.follows.mtu, owed: true}
			p.want(t, "with the report from before the reload", waits)
			p.follow(t)
			p.decided(t, p.settle(1, func(r *kernel.ExitReport) { aheadOff(r); r.Outdated = true }))
			p.want(t, "with the report of a pass that was under way", waits)
			for range 3 {
				p.decided(t, p.settle(1, func(r *kernel.ExitReport) { aheadOff(r); r.Left = "an address stayed" }))
				p.want(t, "while something of the refused table is left", waits)
			}
			// a request without cap.exit waits for no exit
			if held := p.c.exitWaits.Load(); (held == nil) != (tc.exit == nil) || held != nil && held.cause != "an address stayed" {
				t.Errorf("the change waits for %+v, want what the refused table left where it asks for an exit", held)
			}
			if n := len(p.leaf.tables); n != 1 {
				t.Fatalf("the reconciler got %d tables, want the refused one alone", n)
			}
			p.decided(t, p.settle(1, tc.clean))
			p.want(t, "once it is gone", tc.follows)
		})
	}
}

// A refused reload that keeps the exit interrupts nothing where the state before
// it is back. Where that could not be restored, nothing says what the kernel
// still holds of the refused table, and the tun refuses until a report on the
// table before finds nothing of it left. On a node that never had an exit neither
// table leads to one, so its tun stays open.
func TestRefusedReloadThatKeepsTheExit(t *testing.T) {
	refused := errors.New("refused")
	wider := func(next *config.Config) {
		next.Overlay = append(slices.Clone(next.Overlay), schema.MustPrefix("198.51.100.0/24"))
	}
	narrower := func(next *config.Config) { publishEqual(next); next.Link.MTU = 1380 }
	filter := func(p *aheadCase) *borderRecord {
		border := &borderRecord{border: *p.c.config().Border()}
		p.c.SetBorder(border)
		return border
	}
	device := func(p *aheadCase) { p.dev.set = func(int) error { return refused } }
	unrestored := fmt.Errorf("%w: a route stayed", kernel.ErrUnrestored)
	starts := []struct {
		name    string
		exit    *exitchoice.File
		clean   func(*kernel.ExitReport)
		follows publishWant
	}{
		{"an exit with its kill switch", publishExitOf("near", "none", "near", "far"), nil, publishWant{sids: 1, mtu: 1336}},
		{"an exit without one", publishExitOf("near", "uplink", "near", "far"), aheadOff, publishWant{sids: 1, mtu: 1336}},
		{"the mesh's own choice", publishExitOf("auto", "none", "near", "far"), nil, publishWant{mtu: 1400}},
		{"no cap.exit", nil, aheadOff, publishWant{mtu: 1400}},
	}
	for _, tc := range []struct {
		name    string
		change  func(*config.Config)
		answers []error
		prepare func(p *aheadCase)
		// back answers for the table before behind the reload's wait
		back error
		// keeps says that the tun goes on, and returns that the reconciler has the table before
		keeps, returns bool
	}{
		{"the reconciler refuses the table", publishEqual, []error{refused}, nil, nil, true, true},
		{"the reconciler refuses it and cannot restore", publishEqual, []error{unrestored}, nil, nil, false, true},
		{"the device refuses the mtu", narrower, nil, device, nil, true, true},
		{"the filter refuses the request behind the table", wider, nil, func(p *aheadCase) {
			border := filter(p)
			p.at[1] = func() error { border.refusal = refused; return nil }
			p.at[2] = func() error { border.refusal = nil; return nil }
		}, nil, true, true},
		{"the filter refuses that and the request behind the table before", wider, nil, func(p *aheadCase) {
			border := filter(p)
			p.at[1] = func() error { border.refusal = refused; return nil }
		}, nil, false, true},
		{"the filter refuses that and the reconciler the table before", wider, nil, func(p *aheadCase) {
			border := filter(p)
			p.at[1] = func() error { border.refusal = refused; return nil }
			p.at[2] = func() error { border.refusal = nil; return refused }
		}, nil, false, false},
		{"the device refuses the mtu and the reconciler the table before", narrower, nil, func(p *aheadCase) {
			device(p)
			p.at[2] = func() error { return refused }
		}, nil, false, false},
		{"the device refuses the mtu and the filter the way back", func(next *config.Config) { wider(next); narrower(next) }, nil, func(p *aheadCase) {
			border := filter(p)
			p.dev.set = func(int) error { border.refusal = refused; return refused }
		}, nil, false, false},
		{"the device refuses the mtu and the reconciler takes the table before too late", narrower, []error{nil}, nil, nil, true, true},
		{"the device refuses the mtu and the reconciler that one too late", narrower, []error{nil}, nil, refused, false, false},
		{"the device refuses the mtu and the reconciler that one and cannot restore", narrower, []error{nil}, nil, unrestored, false, false},
	} {
		for _, start := range starts {
			t.Run(start.name+"/"+tc.name, func(t *testing.T) {
				p := aheadFrom(t, start.exit)
				p.settle(1, start.clean)
				p.publish()
				p.want(t, "at the start", start.follows)
				if tc.prepare != nil {
					tc.prepare(p)
				}
				p.leaf.mu.Lock()
				for _, err := range tc.answers {
					p.leaf.answers = append(p.leaf.answers, answerOf(err))
				}
				late := make(chan error, 1)
				if len(tc.answers) == 1 && tc.answers[0] == nil {
					p.leaf.answers = append(p.leaf.answers, late)
				}
				owes := len(p.leaf.answers) == 2
				p.leaf.mu.Unlock()
				if owes {
					// The wait ends as the device is asked, between both answers.
					ctx, cancel := context.WithCancelCause(context.Background())
					p.c.passes = func() (context.Context, context.CancelFunc) { return ctx, func() {} }
					p.dev.set = func(int) error { cancel(errPassWait); return refused }
				}
				tables := len(p.leaf.tables)
				if err := p.fails(t, tc.change); !errors.Is(err, refused) && !errors.Is(err, kernel.ErrUnrestored) {
					t.Fatalf("the reload was refused with %v", err)
				}
				p.dev.set = nil
				if owes {
					p.want(t, "while the reconciler owes the table before", start.follows)
					answerReload(t, p.c, late, tc.back)
				}
				stands := start.follows
				refuses := !tc.keeps && start.exit != nil
				if stands.owed = !tc.keeps; refuses {
					stands.sids = publishRefuses
				}
				p.want(t, "after the refusal", stands)
				if exit := p.c.requestedExit(nil); refuses && (exit.Applied.Kind != control.ExitKindNone || exit.Traffic == control.ExitTrafficExit || exit.Verified || exit.Pending == nil) {
					t.Errorf("the tun refuses and the status is %+v", exit)
				}
				if got := p.c.exitView().owed; got != stands.owed {
					t.Errorf("a reader is told that the tun waits for its exit %t, want %t", got, stands.owed)
				}
				reads := func(change uint64, edit func(*kernel.ExitReport)) {
					p.settle(change, func(r *kernel.ExitReport) {
						if start.clean != nil {
							start.clean(r)
						}
						if edit != nil {
							edit(r)
						}
					})
					p.publish()
				}
				reads(1, func(r *kernel.ExitReport) { r.Outdated = true })
				p.want(t, "with the report of a pass that was under way", stands)
				if !tc.keeps {
					force := p.stamp()
					if !tc.returns {
						force = p.leaf.tables[tables].ExitChange()
					}
					reads(force, func(r *kernel.ExitReport) { r.Left = "an address stayed" })
					p.want(t, "while something of the refused table is left", stands)
				}
				if !tc.returns {
					p.c.border.Store(nil)
					p.reload(t, func(*config.Config) {})
					p.want(t, "with the table before handed over again", stands)
				}
				reads(p.stamp(), nil)
				p.want(t, "once the table before is in force", start.follows)
			})
		}
	}
}

// A pass that restores the table before can end while the reload is still
// pending on it, and no later one is needed.
func TestPendingWayBackEndsTheRefusal(t *testing.T) {
	p := aheadOf(t)
	refused := errors.New("the device refused the mtu")
	first, back := make(chan error, 1), make(chan error, 1)
	p.leaf.mu.Lock()
	p.leaf.answers = []chan error{first, back}
	p.leaf.mu.Unlock()
	spentWait(p.c)
	if state := p.reload(t, publishNear)["state"]; state != control.ReloadPending {
		t.Fatalf("the reload was recorded in state %q, want pending", state)
	}
	p.dev.set = func(mtu int) error {
		if mtu != 1400 {
			return refused
		}
		return nil
	}
	answerReload(t, p.c, first, nil)
	p.follow(t)
	p.decided(t, p.settle(p.stamp(), aheadOff))
	p.want(t, "while the way back is pending", publishWant{sids: publishRefuses, mtu: 1400, owed: true})
	answerReload(t, p.c, back, nil)
	p.want(t, "once the way back has ended", aheadFollows)
}

// A node taken off its reconciler during the wait follows the change it has
// accepted once that has withdrawn, and one that ends refused leaves mode off.
func TestDownAndDisableEndTheRefusal(t *testing.T) {
	for name, stop := range map[string]func(*Client) error{
		"down": func(c *Client) error { _, err := c.Down(context.Background()); return err },
		"disable": func(c *Client) error {
			_, err := c.SetSubsystem(context.Background(), control.SubsystemReconciler, false)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			p := aheadOf(t)
			p.reload(t, publishNear)
			p.want(t, "before any pass", aheadWaits)
			if err := stop(p.c); err != nil {
				t.Fatal(err)
			}
			p.publish()
			p.want(t, "ahead of the withdrawal", aheadWaits)
			p.settle(p.stamp(), stopped)
			p.publish()
			p.want(t, "with the accepted change", publishWant{sids: 1, mtu: 1336})

			p = aheadOf(t)
			answer := publishPending(t, p.publishCase, publishNear)
			if err := stop(p.c); err != nil {
				t.Fatal(err)
			}
			waits := publishWant{sids: publishRefuses, mtu: 1400, owed: true}
			p.want(t, "while the reload is pending", waits)
			answerReload(t, p.c, answer, errors.New("the reconciler stopped ahead of the table"))
			p.want(t, "after the reload is refused", waits)
			p.settle(p.stamp(), stopped)
			p.publish()
			p.want(t, "after the withdrawal", aheadFollows)

			p = aheadOf(t)
			p.dev.set = func(int) error { return errors.New("the device refused the mtu") }
			p.fails(t, publishNear)
			if err := stop(p.c); err != nil {
				t.Fatal(err)
			}
			p.settle(p.stamp(), stopped)
			p.publish()
			p.want(t, "after a way back that was withdrawn", aheadFollows)
		})
	}
}

// The daemon's stop leaves the table of a pending reload unjudged, so nothing
// says that its defaults are out of the tun, and the tun refuses to its end.
func TestStopKeepsTheRefusalOfAnUnjudgedReload(t *testing.T) {
	for _, tc := range []struct {
		name   string
		exit   *exitchoice.File
		change func(*config.Config)
		mtu    int
	}{
		{"mode off", nil, publishNear, 1400},
		// neither a drain of the tun nor a kill switch has this one wait
		{"an exit without a kill switch", publishExitOf("near", "uplink", "near", "far"), publishFarUnderUplink, 1336},
		{"an exit that the reload keeps", publishExitOf("near", "uplink", "near", "far"), publishEqual, 1336},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := aheadFrom(t, tc.exit)
			p.settle(1, aheadOff)
			answer := publishPending(t, p.publishCase, tc.change)
			within(t, "the stop", p.c.BeginStop)
			record := pendingOf(p.c)
			if record != nil {
				answerReload(t, p.c, answer, kernel.ErrStopping)
			}
			p.settle(1, aheadOff)
			p.publish()
			p.want(t, "after the stop", publishWant{sids: publishRefuses, mtu: tc.mtu, owed: true})
		})
	}
}

// Nor does the tun of a node that stops go on under an exit that a refused
// reload kept, where nothing says that the table before is back.
func TestStopRefusesUnderAKeptExit(t *testing.T) {
	narrower := func(next *config.Config) { publishEqual(next); next.Link.MTU = 1380 }
	follows, refuses := publishWant{sids: 1, mtu: 1336}, publishWant{sids: publishRefuses, mtu: 1336, owed: true}
	start := func(t *testing.T, change func(*config.Config)) (p *aheadCase, first, back chan error) {
		t.Helper()
		p = aheadFrom(t, publishExitOf("near", "none", "near", "far"))
		p.settle(1, nil)
		p.publish()
		first, back = make(chan error, 1), make(chan error, 1)
		p.leaf.mu.Lock()
		p.leaf.answers = []chan error{first, back}
		p.leaf.mu.Unlock()
		p.dev.set = func(int) error { return errors.New("the device refused the mtu") }
		spentWait(p.c)
		if state := p.reload(t, change)["state"]; state != control.ReloadPending {
			t.Fatalf("the reload was recorded in state %q, want pending", state)
		}
		return p, first, back
	}
	t.Run("the way back is pending", func(t *testing.T) {
		p, first, _ := start(t, narrower)
		answerReload(t, p.c, first, nil)
		p.want(t, "while the reconciler owes the table before", follows)
		within(t, "the stop", p.c.BeginStop)
		p.want(t, "after the stop", refuses)
	})
	t.Run("the way back begins behind the stop", func(t *testing.T) {
		p, first, _ := start(t, narrower)
		adapter := p.c.reconcilerNow()
		adapter.Leave = func(<-chan error) bool { return false }
		p.c.SetReconciler(adapter)
		ended := make(chan struct{})
		go func() { defer close(ended); p.c.BeginStop() }()
		waitFor(t, 5*time.Second, "the stop to reach the pending reload", func() bool {
			p.c.reloadMu.Lock()
			defer p.c.reloadMu.Unlock()
			return p.c.pending != nil && p.c.pending.stopped
		})
		p.want(t, "while the stop waits for the table", follows)
		answerReload(t, p.c, first, nil)
		awaited(t, "the stop", ended)
		if len(p.refused) != 2 {
			t.Fatalf("the reconciler got %d tables, want the one before again", len(p.refused))
		}
		p.want(t, "after the stop", refuses)
	})
	t.Run("the filter does not read back", func(t *testing.T) {
		p := aheadFrom(t, publishExitOf("near", "none", "near", "far"))
		p.settle(1, nil)
		p.publish()
		border := &borderRecord{border: *p.c.config().Border()}
		p.c.SetBorder(border)
		p.at[1] = func() error { border.missing = true; return nil }
		err := p.fails(t, func(next *config.Config) {
			next.Overlay = append(slices.Clone(next.Overlay), schema.MustPrefix("198.51.100.0/24"))
		})
		if !errors.Is(err, errUnread) || len(p.refused) != 1 {
			t.Fatalf("the reload ended with %v after %d tables, want one table and a filter not read back", err, len(p.refused))
		}
		p.want(t, "after the refusal", refuses)
	})
}

// The same holds for the second table of a reload, whether its answer is there
// as the reload asks for it or comes to a reload that is pending.
func TestStopKeepsTheRefusalOfAnUnjudgedSecondTable(t *testing.T) {
	for _, tc := range []struct {
		name   string
		exit   *exitchoice.File
		clean  func(*kernel.ExitReport)
		change func(*config.Config)
		// refuses says that the tun refuses a default as either table goes out
		refuses bool
	}{
		{"the exit loses its kill switch", publishExitOf("near", "none", "near", "far"), nil,
			func(next *config.Config) { next.Cap.Exit = publishExitOf("near", "uplink", "near", "far") }, true},
		{"the old exit carries on", publishExitOf("near", "uplink", "near", "far"), aheadOff,
			func(next *config.Config) { next.Cap.Exit = nil }, false},
	} {
		for _, late := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/late %t", tc.name, late), func(t *testing.T) {
				p := aheadFrom(t, tc.exit)
				p.settle(1, tc.clean)
				p.publish()
				p.want(t, "at the start", publishWant{sids: 1, mtu: 1336})
				final := make(chan error, 1)
				p.leaf.mu.Lock()
				p.leaf.answers = []chan error{answerOf(nil), final}
				p.leaf.mu.Unlock()
				p.at[2] = func() error { p.c.stopBegun.Store(true); return nil }
				if late {
					spentWait(p.c)
					if state := p.reload(t, tc.change)["state"]; state != control.ReloadPending {
						t.Fatalf("the reload was recorded in state %q, want pending", state)
					}
					answerReload(t, p.c, final, kernel.ErrStopping)
				} else {
					final <- kernel.ErrStopping
					p.fails(t, tc.change)
				}
				if want := []bool{tc.refuses, tc.refuses}; !slices.Equal(p.refused, want) {
					t.Fatalf("the tun refused a default as each table went out %v, want %v", p.refused, want)
				}
				p.want(t, "after the answer", publishWant{sids: publishRefuses, mtu: 1336, owed: true})
			})
		}
	}
}

// Only a node without a reconciler has its tun follow the exit asked for with
// no report. One that is stopped, disabled, failing or silent keeps that node's
// tun refusing.
func TestOnlyANodeWithoutAReconcilerNeedsNoReport(t *testing.T) {
	left := func(r *kernel.ExitReport) { stopped(r); r.OtherError = "a route stayed" }
	verb := func(ask func(*Client, context.Context) error) func(*testing.T, *aheadCase) {
		return func(t *testing.T, p *aheadCase) {
			if err := ask(p.c, context.Background()); err != nil {
				t.Fatal(err)
			}
		}
	}
	down := verb(func(c *Client, ctx context.Context) error { _, err := c.Down(ctx); return err })
	up := verb(func(c *Client, ctx context.Context) error { _, err := c.Up(ctx); return err })
	subsystem := func(on bool) func(*testing.T, *aheadCase) {
		return verb(func(c *Client, ctx context.Context) error {
			_, err := c.SetSubsystem(ctx, control.SubsystemReconciler, on)
			return err
		})
	}
	for _, tc := range []struct {
		name    string
		prepare []func(*testing.T, *aheadCase)
		report  func(*kernel.ExitReport)
		opens   bool
	}{
		{name: "none", prepare: []func(*testing.T, *aheadCase){func(_ *testing.T, p *aheadCase) { p.c.SetReconciler(Reconciler{}) }}, opens: true},
		{name: "one that has not reported"},
		{name: "one that fails", report: func(r *kernel.ExitReport) { r.RouteError = "the write failed" }},
		{name: "one that is down and left a route", prepare: []func(*testing.T, *aheadCase){down}, report: left},
		{name: "one that is down and has not reported", prepare: []func(*testing.T, *aheadCase){down}},
		{name: "one that is disabled and left a route", prepare: []func(*testing.T, *aheadCase){subsystem(false)}, report: left},
		{name: "one that is up again and fails", prepare: []func(*testing.T, *aheadCase){down, up}, report: func(r *kernel.ExitReport) { r.RouteError = "the write failed" }},
		{name: "one that is enabled again and has not reported", prepare: []func(*testing.T, *aheadCase){subsystem(false), subsystem(true)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := aheadFrom(t, publishExitOf("near", "none", "near", "far"))
			// as the node starts
			p.outdate()
			p.c.reloadMu.Lock()
			p.c.unsettle()
			p.c.reloadMu.Unlock()
			for _, step := range tc.prepare {
				step(t, p)
			}
			if tc.report != nil {
				p.settle(p.stamp(), tc.report)
			}
			want := publishWant{sids: publishRefuses, mtu: 1336, owed: true}
			if tc.opens {
				want = publishWant{sids: 1, mtu: 1336}
			}
			for range 3 {
				p.publish()
				p.want(t, "with that reconciler", want)
			}
		})
	}
}

// What routing.md's "How a change goes in" lists. A reload that changes the way
// a chosen exit carries the host's traffic refuses it until a report settles the
// reload, and one that hands the reconciler another table for anything else
// interrupts nothing.
func TestReloadRefusesForEachKeyOfTheExitAlone(t *testing.T) {
	exit := func(change func(*exitchoice.File)) func(*config.Config) {
		return func(next *config.Config) {
			file := *next.Cap.Exit
			change(&file)
			next.Cap.Exit = &file
		}
	}
	table := func(change func(*kernel.Table)) func(*config.Config) {
		return func(next *config.Config) {
			table := *next.Cap.Table
			change(&table)
			next.Cap.Table = &table
		}
	}
	moved := map[string]bool{}
	for _, tc := range []struct {
		name   string
		change func(*config.Config)
		// path and auto say that the reload refuses under a path and under the mesh's own choice
		path, auto bool
	}{
		{"default", exit(func(f *exitchoice.File) { f.Default = new("far") }), true, true},
		{"a segment of the path in paths", exit(func(f *exitchoice.File) {
			f.Paths = map[string][]schema.Addr{"near": f.Paths["far"], "far": f.Paths["far"]}
		}), true, false},
		{"fallback", exit(func(f *exitchoice.File) { f.Fallback = new("uplink") }), true, true},
		{"lan", exit(func(f *exitchoice.File) { f.LAN = []schema.Prefix{schema.MustPrefix("203.0.113.0/24")} }), true, true},
		{"inbound", exit(func(f *exitchoice.File) { f.Inbound = []string{"22/tcp"} }), true, true},
		{"forward", exit(func(f *exitchoice.File) { f.Forward = []string{"docker*"} }), true, true},
		{"cap.segment.source", func(next *config.Config) { next.Cap.Segment = &srv6.Segments{Source: schema.MustAddr("3fff::7")} }, true, false},
		{"the first IPv6 address of cap.table.addresses", table(func(t *kernel.Table) {
			t.Addresses = append([]schema.Prefix{schema.MustPrefix("3fff::9/20")}, t.Addresses...)
		}), true, false},

		{"a later address", table(func(t *kernel.Table) {
			t.Addresses = append(slices.Clone(t.Addresses), schema.MustPrefix("3fff::9/20"))
		}), false, false},
		{"cap.table.reconcile", table(func(t *kernel.Table) { t.Reconcile = schema.Duration(77 * time.Second) }), false, false},
		{"a path that is not chosen", exit(func(f *exitchoice.File) { f.Paths = map[string][]schema.Addr{"near": f.Paths["near"]} }), false, false},
		{"the same fallback written out", exit(func(f *exitchoice.File) { f.Fallback = nil }), false, false},
		{"overlay", func(next *config.Config) {
			next.Overlay = append(slices.Clone(next.Overlay), schema.MustPrefix("198.51.100.0/24"))
		}, false, false},
	} {
		for start, refuses := range map[string]bool{"near": tc.path, "auto": tc.auto} {
			t.Run(tc.name+" under "+start, func(t *testing.T) {
				p := aheadFrom(t, publishExitOf(start, "none", "near", "far"))
				before := p.c.requested.table.Mode().Normalized()
				steers := func() bool { return !p.c.Mesh.Steering().RefusesDefault() }
				if !steers() {
					t.Fatal("the exit is not settled at the start")
				}
				p.reload(t, tc.change)
				if steers() == refuses || slices.Contains(p.refused, !refuses) || refuses && len(p.refused) == 0 {
					t.Fatalf("the tun refused a default as each table was handed over %v, and after the reload %t, want %t", p.refused, !steers(), refuses)
				}
				p.settle(p.stamp(), nil)
				p.publish()
				if !steers() {
					t.Error("the tun still refuses behind the report that settles the reload")
				}
				after := p.c.requested.table.Mode().Normalized()
				for i, field := range reflect.VisibleFields(reflect.TypeFor[kernel.ExitMode]()) {
					if !reflect.DeepEqual(reflect.ValueOf(before).Field(i).Interface(), reflect.ValueOf(after).Field(i).Interface()) {
						moved[field.Name] = true
					}
				}
			})
		}
	}
	for _, field := range reflect.VisibleFields(reflect.TypeFor[kernel.ExitMode]()) {
		if !moved[field.Name] {
			t.Errorf("no reload here changes %s of the exit's policy", field.Name)
		}
	}
}
