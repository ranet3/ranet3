// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package client

import (
	"errors"
	"log/slog"
	"net/netip"
	"reflect"
	"strings"
	"sync"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/schema"
)

type exitLeafRecorder struct {
	*reconcilerStandIn

	lock sync.Mutex
	// Each reservation has its own sequence. Only writes[released] can still grow.
	writes   [][]string
	released int
	fault    error

	report      kernel.ExitReport
	lastApplied uint64
	changed     chan struct{}
	finished    chan struct{}

	startup kernel.Table
	last    exitLeafState
}

type exitLeafState struct {
	reserves, handed  int
	order             string
	change            uint64
	replaced, changed <-chan struct{}
}

func exitLeafReload(t *testing.T, start func(*config.Config)) (*Client, string, *exitLeafRecorder, *events.Bus) {
	t.Helper()
	c, path, standIn, bus := reloadOf(t, start)
	startup := mustPrepareStartup(t, c.config())
	if startup.table == nil || startup.table.ExitChange() == 0 {
		t.Fatal("startup has no stamped table")
	}
	r := &exitLeafRecorder{
		reconcilerStandIn: standIn,
		startup:           *startup.table,
		finished:          make(chan struct{}),
	}
	r.publish(r.startup)
	t.Cleanup(func() { close(r.finished) })

	adapter := c.reconcilerNow()
	adapter.Reserve = r.reserve
	adapter.Table = r.table
	adapter.PrepareFinal = r.prepareFinal
	adapter.Reports = r.reports
	c.SetReconciler(adapter)
	r.last = r.state(t, c)
	return c, path, r, bus
}

func (r *exitLeafRecorder) fail(message string) error {
	r.fault = errors.Join(r.fault, errors.New(message))
	return r.fault
}

func (r *exitLeafRecorder) reserve() (func(), <-chan struct{}, error) {
	r.lock.Lock()
	defer r.lock.Unlock()
	i := len(r.writes)
	if i != r.released {
		return nil, nil, r.fail("nested table reservations")
	}
	r.writes = append(r.writes, nil)
	return func() {
		r.lock.Lock()
		defer r.lock.Unlock()
		if r.released != i {
			r.fail("table reservation released twice")
			return
		}
		steps := r.writes[i]
		if len(steps) != 0 && steps[0] == "prepare" && steps[len(steps)-1] != "final" {
			r.fail("table reservation released before the prepared handoff")
		}
		r.released++
	}, nil, nil
}

func (r *exitLeafRecorder) table(table kernel.Table, overlay []schema.Prefix, announced []netip.Prefix) (<-chan error, error) {
	r.lock.Lock()
	defer r.lock.Unlock()
	i := r.released
	if i == len(r.writes) {
		return nil, r.fail("table offered without a reservation")
	}
	steps := r.writes[i]
	if len(steps) != 0 && (len(steps) != 1 || steps[0] != "prepare") {
		return nil, r.fail("first table offered twice")
	}
	step := "first"
	if table.ExitChange() == 0 {
		step = "unstamped first"
	}
	r.writes[i] = append(steps, step)
	return r.handoff(table, overlay, announced)
}

func (r *exitLeafRecorder) prepareFinal(table kernel.Table, overlay []schema.Prefix, announced []netip.Prefix) (func() (<-chan error, error), error) {
	r.lock.Lock()
	defer r.lock.Unlock()
	i := r.released
	if i == len(r.writes) || len(r.writes[i]) != 0 {
		return nil, r.fail("final preparation requires a fresh reservation")
	}
	r.writes[i] = append(r.writes[i], "prepare")
	return func() (<-chan error, error) {
		r.lock.Lock()
		defer r.lock.Unlock()
		if r.released != i || len(r.writes[i]) != 2 {
			return nil, r.fail("final handoff must follow the first offer under the original reservation")
		}
		r.writes[i] = append(r.writes[i], "final")
		return r.handoff(table, overlay, announced)
	}, nil
}

// These reloads have no sourced key and settle on handoff.
func (r *exitLeafRecorder) handoff(table kernel.Table, overlay []schema.Prefix, announced []netip.Prefix) (<-chan error, error) {
	reply, err := r.setTable(table, overlay, announced)
	if reply == nil && err == nil {
		r.publish(table)
	}
	return reply, err
}

func (r *exitLeafRecorder) publish(table kernel.Table) {
	mode := table.Mode()
	asked := mode != nil && mode.Refuses()
	r.report = kernel.ExitReport{
		Change:       table.ExitChange(),
		Judged:       true,
		RoutesJudged: true,
		RulesJudged:  true,
		AskedKnown:   true,
		Asked:        asked,
		Switch:       kernel.ExitSwitchDeleted,
	}
	if asked {
		r.report.Switch = kernel.ExitSwitchHolding
	}
	if r.report.Applied(r.report.Change) {
		r.lastApplied = r.report.Change
	}
	if r.changed != nil {
		close(r.changed)
	}
	r.changed = make(chan struct{})
}

func (r *exitLeafRecorder) reports() (kernel.ExitReport, uint64, <-chan struct{}, <-chan struct{}) {
	r.lock.Lock()
	defer r.lock.Unlock()
	return r.report, r.lastApplied, r.changed, r.finished
}

func (r *exitLeafRecorder) state(t *testing.T, c *Client) exitLeafState {
	t.Helper()
	c.reloadMu.Lock()
	defer c.reloadMu.Unlock()
	read := c.readExit()

	r.lock.Lock()
	defer r.lock.Unlock()
	if r.fault != nil {
		t.Fatal(r.fault)
	}
	if len(r.writes) != r.released {
		t.Fatalf("reserved the table %d times and released it %d times", len(r.writes), r.released)
	}
	n := r.handed()
	table := r.startup
	if n != 0 {
		table = r.tables[n-1]
	}
	change := table.ExitChange()
	// A reload without a handoff keeps the lists as its file writes them.
	if change == 0 || read.change != change || c.requested.table == nil || !reflect.DeepEqual(c.requested.table.Normalized(), table.Normalized()) {
		t.Fatalf("accepted change %d on %+v, want a nonzero change matching %+v", read.change, c.requested.table, table)
	}
	mode := table.Mode()
	if !read.applied || !read.verified || r.lastApplied != change || !read.report.Verified(change, mode != nil && mode.Refuses()) {
		t.Fatalf("change %d lacks application evidence, last applied %d, report %+v", change, r.lastApplied, read.report)
	}
	select {
	case <-read.replaced:
		t.Fatal("the accepted change is already marked replaced")
	default:
	}
	s := exitLeafState{reserves: r.released, handed: n, change: change, replaced: read.replaced, changed: read.changed}
	if r.released != 0 {
		s.order = strings.Join(r.writes[r.released-1], " ")
	}
	return s
}

func (r *exitLeafRecorder) before(t *testing.T, c *Client, bus *events.Bus) func(int, string) {
	t.Helper()
	before := r.state(t, c)
	if before != r.last {
		t.Fatal("table ownership, offers or accepted change moved between reloads")
	}
	reload := func(kind, _ string, _ []slog.Attr) bool { return kind == "daemon.reload" }
	count := len(bus.Recorded(reload, 0))

	return func(offers int, label string) {
		t.Helper()
		after := r.state(t, c)
		reserves := after.reserves - before.reserves
		if reserves != 1 && !(label == "refused" && reserves == 0) {
			t.Fatalf("reload took %d table reservations, want one on success and at most one on refusal", reserves)
		}
		if got := after.handed - before.handed; got != offers {
			t.Fatalf("reload handed the reconciler %d tables, want %d", got, offers)
		}
		want := [...]string{"", "first", "prepare unstamped first final"}[offers]
		if reserves != 0 && after.order != want {
			t.Fatalf("reload made table calls %q, want %q", after.order, want)
		}
		if offers == 0 {
			if after.change != before.change || after.replaced != before.replaced || after.changed != before.changed {
				t.Fatalf("reload without a handoff changed the accepted request or report from %d to %d", before.change, after.change)
			}
		} else {
			if after.change <= before.change || after.replaced == before.replaced || after.changed == before.changed {
				t.Fatalf("reload did not replace change %d and its report with a fresh change, got %d", before.change, after.change)
			}
			select {
			case <-before.replaced:
			default:
				t.Fatal("reload left the previous request current")
			}
		}
		r.last = after

		reloads := bus.Recorded(reload, 0)
		if len(reloads) < count {
			t.Fatal("recorded reloads disappeared")
		}
		if label == "" || label == "refused" {
			for _, event := range reloads[count:] {
				if got := event.Attrs["applied"]; strings.Contains(got, "cap.") {
					t.Errorf("reload without a handoff reported applying %q", got)
				}
			}
			return
		}
		if len(reloads) == count {
			t.Fatalf("no new reload event for %s", label)
		}
		if got := lastReload(t, bus)["applied"]; got != label {
			t.Errorf("the reload was recorded as applying %q, want %s", got, label)
		}
	}
}
