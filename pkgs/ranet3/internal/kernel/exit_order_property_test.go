// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux

package kernel

import (
	"errors"
	"fmt"
	"testing"
	"testing/synctest"

	"hegel.dev/go/hegel"
	"ranet3.com/pkgs/ranet3/internal/pbt"
)

type orderPropertyTable struct {
	change uint64
	asked  bool
}

type orderPropertyStep struct {
	action string
	table  orderPropertyTable
}

func TestExitOrderProperty(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		on := orderPropertyTable{1, true}
		off := orderPropertyTable{0, false}
		high := orderPropertyTable{^uint64(0), false}
		turn := orderPropertyStep{action: "turn"}
		orderPropertyRun(t, t.Fatalf, []orderPropertyStep{
			{"withdraw", high}, {"fail", off}, {"reserve", high},
			{"withdraw", on}, turn, {"fail", on}, {"overtake", on},
			{"replace", on}, {"replace", off}, {"confirm", on},
			{"confirm", orderPropertyTable{1, false}}, turn,
		})

		pbt.Check(t, func(ht *hegel.T) {
			actions := []string{"confirm", "withdraw", "fail", "replace", "overtake", "reserve", "turn"}
			changes := []uint64{0, 1, 2, ^uint64(0)}
			steps := make([]orderPropertyStep, hegel.Draw(ht, pbt.Spanning(3, 8)))
			for i := range steps {
				action := actions[hegel.Draw(ht, pbt.Spanning(0, len(actions)-1))]
				steps[i].action = action
				if action != "turn" {
					steps[i].table = orderPropertyTable{
						change: changes[hegel.Draw(ht, pbt.Spanning(0, len(changes)-1))],
						asked:  hegel.Draw(ht, pbt.Spanning(0, 1)) == 1,
					}
				}
			}
			orderPropertyRun(t, ht.Fatalf, append(steps, turn))
		})
	})
}

type orderPropertyPlatform struct {
	*sourcedTransactionPlatform
	switcher
	resume chan struct{}
	at     string
}

func (p *orderPropertyPlatform) orderPropertyPause(at string) {
	p.at = at
	<-p.resume
	p.at = ""
}

func (p *orderPropertyPlatform) standSourced(r *Reconciler, network passNetwork) error {
	p.orderPropertyPause("stand")
	return p.sourcedTransactionPlatform.standSourced(r, network)
}

func (p *orderPropertyPlatform) sourcedObserved(r *Reconciler, routes []Route) (SourcedStatus, error) {
	status, err := p.sourcedTransactionPlatform.sourcedObserved(r, routes)
	if err != nil {
		p.orderPropertyPause("failed observation")
	} else {
		p.orderPropertyPause("observation")
	}
	return status, err
}

func (p *orderPropertyPlatform) deleteFallback() error {
	p.orderPropertyPause("delete")
	return p.switcher.deleteFallback()
}

type orderPropertyOffer struct {
	table orderPropertyTable
	reply <-chan error
}

func orderPropertyRun(t *testing.T, fatalf func(string, ...any), steps []orderPropertyStep) {
	r, fake, _, stop := sourcedTransactionHarness(t)
	defer stop()
	synctest.Wait()
	p := &orderPropertyPlatform{
		sourcedTransactionPlatform: r.plat.(*sourcedTransactionPlatform),
		switcher:                   fake,
		resume:                     make(chan struct{}),
	}
	defer close(p.resume)
	r.use(p)
	r.rt.Sessions = func() int { return 1 }
	r.rt.Network = (&hostNetwork{state: exitPassHost()}).read

	step := 0
	fail := func(format string, args ...any) {
		fatalf("step %d of %+v, %s", step, steps, fmt.Sprintf(format, args...))
	}
	advance := func() {
		select {
		case p.resume <- struct{}{}:
			synctest.Wait()
		default:
			fail("no pass waiting at %q", p.at)
		}
	}
	identity := func(table Table) orderPropertyTable {
		return orderPropertyTable{table.change, table.Mode() != nil}
	}
	base := r.Table()
	current := identity(base)
	held := fake.fallback != nil
	deletes := fake.fallbackDeletes
	_, _, changed, _ := r.ExitReports()
	unpublished := func(want orderPropertyTable) {
		_, _, next, _ := r.ExitReports()
		if next != changed || identity(r.Table()) != want {
			fail("at %q in force %+v, want %+v and no new report", p.at, identity(r.Table()), want)
		}
	}
	// Reply channels distinguish acceptances even when change numbers repeat.
	var latest <-chan error
	offer := func(input orderPropertyTable) orderPropertyOffer {
		var mode *ExitMode
		if input.asked {
			mode = &ExitMode{Fallback: FallbackNone}
		}
		table := base.WithMode(mode)
		table.change = input.change
		reply, err := r.SetTable(table, r.rt.Overlay, r.rt.Announced)
		if err != nil || reply == nil {
			fail("offer %+v returned a reply channel %t and error %v", input, reply != nil, err)
		}
		latest = reply
		return orderPropertyOffer{input, reply}
	}
	answer := func(o orderPropertyOffer) error {
		select {
		case err, ok := <-o.reply:
			if !ok {
				fail("closed reply for %+v", o.table)
			}
			return err
		default:
			fail("missing reply for %+v at %q", o.table, p.at)
			return nil
		}
	}
	ordinary := func() orderPropertyOffer {
		var change NetworkChange
		r.NetworkChanged(change)
		return orderPropertyOffer{table: current}
	}
	observe := func(input orderPropertyTable, fault bool) {
		if p.at != "stand" || identity(r.table) != input {
			fail("at %q with %+v, want stand for %+v", p.at, identity(r.table), input)
		}
		unpublished(current)
		writes := fake.fallbackWrites
		p.failStatusOnce = fault
		advance()
		want := "observation"
		if fault {
			want = "failed observation"
		}
		if p.at != want || identity(r.table) != input {
			fail("at %q with %+v, want %s for %+v", p.at, identity(r.table), want, input)
		}
		unpublished(current)
		if !input.asked && fake.fallbackWrites != writes {
			fail("unexpected switch write for %+v", input)
		}
		held = held || input.asked
		if (fake.fallback != nil) != held || fake.fallbackDeletes != deletes {
			fail("at %s held %t after %d deletes, want %t and %d", want, fake.fallback != nil, fake.fallbackDeletes, held, deletes)
		}
	}

	reserved := false
	settle := func(rollback, newer bool) {
		want := ExitSwitchDeleted
		switch {
		case current.asked:
			want = ExitSwitchHolding
		case rollback || reserved:
			want = ExitSwitchNotAttempted
		case newer:
			want = ExitSwitchKeptForNewerTable
		}
		if p.at == "delete" && (!held || want != ExitSwitchDeleted) {
			fail("unexpected deletion for %+v with protection %t, want %q", current, held, want)
		}
		if held && want == ExitSwitchDeleted {
			if p.at != "delete" || identity(r.table) != current || fake.fallback == nil {
				fail("at %q with %+v, want deletion for %+v with protection standing", p.at, identity(r.table), current)
			}
			unpublished(current)
			release, wait, err := r.ReserveTable()
			if release != nil {
				release()
			}
			if release != nil || wait == nil || err != nil {
				fail("admission during deletion returned release %t, wait %t and error %v", release != nil, wait != nil, err)
			}
			select {
			case <-wait:
				fail("admission resumed before deletion")
			default:
			}
			advance()
			select {
			case <-wait:
			default:
				fail("admission still waiting after deletion")
			}
			held = false
			deletes++
		}
		next := ""
		if newer {
			next = "stand"
		}
		if p.at != next || (fake.fallback != nil) != held || fake.fallbackDeletes != deletes {
			fail("at %q held %t after %d deletes, want %q, %t and %d for %+v", p.at, fake.fallback != nil, fake.fallbackDeletes, next, held, deletes, current)
		}
		report, _, published, _ := r.ExitReports()
		expected := ExitReport{
			Change: current.change, Judged: true, RoutesJudged: true, RulesJudged: true,
			AskedKnown: true, Asked: current.asked, Switch: want, StillDeleted: want != ExitSwitchDeleted && !held,
		}
		if published == changed || report != expected || identity(r.Table()) != current {
			fail("published %+v with %+v in force, want a new report %+v for %+v", report, identity(r.Table()), expected, current)
		}
		changed = published
	}

	turn := func(o orderPropertyOffer, action string, during func()) {
		synctest.Wait()
		before := latest
		observe(o.table, action == "fail")
		if action == "withdraw" && !r.LeaveTable(o.reply) {
			fail("withdrawal lost at observation for %+v", o.table)
		}
		if during != nil {
			during()
		}
		rollback := action == "withdraw" || action == "fail"
		if len(o.reply) != 0 {
			fail("reply before judgment of %+v", o.table)
		}
		advance()
		if rollback {
			observe(current, false)
			if len(o.reply) != 0 {
				fail("reply before restoration of %+v", current)
			}
			advance()
		}
		if o.reply != nil {
			err := answer(o)
			if (err != nil) != rollback || errors.Is(err, ErrTableLeft) != (action == "withdraw") {
				fail("%s of %+v returned %v", action, o.table, err)
			}
			if err == nil {
				current = o.table
			}
		}
		settle(rollback, before != latest)
	}

	turn(offer(orderPropertyTable{1, true}), "confirm", nil)
	for i, input := range steps {
		step = i + 1
		switch input.action {
		case "turn":
			turn(ordinary(), "turn", nil)
		case "reserve":
			func() {
				release, wait, err := r.ReserveTable()
				if release != nil {
					defer release()
				}
				if release == nil || wait != nil || err != nil {
					fail("reservation returned release %t, wait %t and error %v", release != nil, wait != nil, err)
				}
				reserved = true
				turn(offer(input.table), "confirm", nil)
				turn(ordinary(), "turn", nil)
				reserved = false
			}()
			if !current.asked {
				// Only release can supply this wake.
				turn(orderPropertyOffer{table: current}, "release", nil)
			}
		case "replace", "overtake":
			var first, last orderPropertyOffer
			if input.action == "replace" {
				first = offer(orderPropertyTable{change: 3})
			} else {
				first = ordinary()
			}
			turn(first, "confirm", func() {
				intermediate := offer(orderPropertyTable{4, !input.table.asked})
				last = offer(input.table)
				if err := answer(intermediate); err == nil || errors.Is(err, ErrTableLeft) {
					fail("superseded offer %+v returned %v", intermediate.table, err)
				}
			})
			turn(last, "confirm", nil)
		default:
			turn(offer(input.table), input.action, nil)
		}
	}
}
