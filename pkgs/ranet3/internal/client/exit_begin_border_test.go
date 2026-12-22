// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"cmp"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/schema"
)

func TestBeginTableBorder(t *testing.T) {
	filterErr := errors.New("filter refused change")
	offerErr := errors.New("table refused on offer")
	passErr := errors.New("table refused on pass")
	unrestored := fmt.Errorf("pass failed: %w", kernel.ErrUnrestored)
	for _, tc := range []struct {
		name   string
		apart  bool
		filter error
		offer  error
		answer error
		stage  string
		calls  int
	}{
		{name: "accepted", calls: 1},
		{name: "filter refused", filter: filterErr, stage: "reborder", calls: 1},
		{name: "offer refused", offer: offerErr, stage: "retable", calls: 2},
		{name: "pass refused", answer: passErr, stage: "retable", calls: 2},
		{name: "table unrestored", answer: unrestored, stage: "retable", calls: 1},
		{name: "accepted while apart", apart: true, calls: 1},
		{name: "filter refused while apart", apart: true, filter: filterErr, stage: "reborder", calls: 1},
		{name: "pass refused while apart", apart: true, answer: passErr, stage: "retable", calls: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old := reloadTableFinalConfig("none", false)
			next := reloadTableFinalConfig("", true)
			next.Cap.Table.ID = old.Cap.Table.ID
			saved := exitchoice.Choice{Kind: "path", Name: "west"}
			c, run, selected, check := beginPair(t, old, next, exitRecord{saved: new(saved)})

			back := *old.Border()
			both := old.Border().Across(next.Overlay)
			var held [][]schema.Prefix
			var prior *control.ReloadStatus
			if tc.apart {
				other := append(slices.Clone(old.Overlay), schema.Prefix{Prefix: netip.MustParsePrefix("198.51.100.0/24")})
				back = old.Border().Across(other)
				held = back.Overlays()
				both = old.Border().Across(other, next.Overlay)
				prior = &control.ReloadStatus{Path: "previous", State: control.ReloadRefused, Error: "earlier refusal"}
				c.lateReload.Store(new(*prior))
				c.tableApart = true
			}
			filter := &borderRecord{border: back, refusal: tc.filter}
			var f borderFilter = filter
			c.border.Store(&f)

			mode, err := old.ExitPolicy()
			if err != nil {
				t.Fatal(err)
			}
			path := []netip.Addr{prepareExitMatrixAddr(2), prepareExitMatrixAddr(3)}
			first := next.WrittenTable().WithExit(mode, old.ExitSource(), path, false, 0)
			final := next.WrittenTable().WithExit(nil, netip.Addr{}, nil, false, 12)
			want := selected
			want.table = &final
			overlay, announced := slices.Clone(next.Overlay), next.Routes().Announced()
			checkTable := func(got, expected kernel.Table, prefixes []schema.Prefix, routes []netip.Prefix) {
				t.Helper()
				if !reflect.DeepEqual(got, expected) {
					t.Errorf("table = %+v, want %+v", got, expected)
				}
				if !slices.Equal(prefixes, overlay) || !slices.Equal(routes, announced) {
					t.Errorf("overlay and announcements = %v %v, want %v %v", prefixes, routes, overlay, announced)
				}
			}

			var prepared, offered, handedFinal int
			c.SetReconciler(Reconciler{
				PrepareFinal: func(table kernel.Table, prefixes []schema.Prefix, routes []netip.Prefix) (func() (<-chan error, error), error) {
					prepared++
					checkTable(table, final, prefixes, routes)
					if filter.calls() != 0 || !sameBorder(filter.Capability(), back) || offered != 0 {
						t.Error("filter or table moved before final preparation")
					}
					return func() (<-chan error, error) {
						handedFinal++
						return nil, nil
					}, nil
				},
				Table: func(table kernel.Table, prefixes []schema.Prefix, routes []netip.Prefix) (<-chan error, error) {
					offered++
					checkTable(table, first, prefixes, routes)
					if prepared != 1 || filter.calls() != 1 || !sameBorder(filter.Capability(), both) {
						t.Error("first offer without preparation and protection across overlays")
					}
					if run.retabled || run.judged || c.requested.table.ExitChange() != 7 {
						t.Error("table accepted before the first offer returned")
					}
					if tc.offer != nil {
						return nil, tc.offer
					}
					answer := make(chan error, 1)
					answer <- tc.answer
					return answer, nil
				},
			})

			c.reloadMu.Lock()
			defer c.reloadMu.Unlock()
			err = c.beginTable(run, selected)
			check(tc.stage)
			if wantErr := cmp.Or(tc.filter, tc.offer, tc.answer); err != wantErr {
				t.Errorf("beginTable error = %v, want %v", err, wantErr)
			}
			offers := 1
			if tc.filter != nil {
				offers = 0
			}
			if prepared != 1 || offered != offers || handedFinal != 0 || filter.calls() != tc.calls {
				t.Errorf("preparations, offers, finals and filter calls = %d %d %d %d, want 1 %d 0 %d",
					prepared, offered, handedFinal, filter.calls(), offers, tc.calls)
			}
			if c.exitChange != 12 || selected.table.ExitChange() != 0 {
				t.Errorf("issued and preview changes = %d %d, want 12 0", c.exitChange, selected.table.ExitChange())
			}
			if !reflect.DeepEqual(run.table.selected, want) || !reflect.DeepEqual(run.table.first, &first) || run.table.final == nil {
				t.Error("reload lost the selected exit, first table or final handoff")
			}
			if run.border.across != (tc.filter == nil) || !sameBorder(run.border.back, back) || !reflect.DeepEqual(run.border.held, held) {
				t.Errorf("border leg = %+v", run.border)
			}
			unrestoredPass := tc.answer == unrestored
			protection := both
			if tc.stage != "" && !unrestoredPass {
				protection = back
			}
			if got := filter.Capability(); !sameBorder(got, protection) {
				t.Errorf("filter = %+v, want %+v", got, protection)
			}
			accepted := tc.stage == ""
			if run.retabled != accepted || run.judged != accepted || run.result.Applies != accepted {
				t.Errorf("retabled, judged and applies = %t %t %t, want all %t", run.retabled, run.judged, run.result.Applies, accepted)
			}
			if len(run.applied) != 0 || !reflect.DeepEqual(c.record, exitRecord{saved: &saved}) {
				t.Error("first handoff applied changes or changed the saved choice")
			}
			if c.pending != nil || run.back != nil || c.stopBegun.Load() {
				t.Error("unexpected pending reload, restoration answer or stop")
			}
			if c.tableApart != (tc.apart || unrestoredPass) {
				t.Errorf("tableApart = %t", c.tableApart)
			}
			status := c.lateReload.Load()
			if unrestoredPass {
				if status == nil || status.State != control.ReloadRefused || status.Path != run.path ||
					!status.Since.Equal(run.asked) || status.At.IsZero() || status.Error != unrestored.Error() {
					t.Errorf("refusal status = %+v", status)
				}
			} else if !reflect.DeepEqual(status, prior) {
				t.Errorf("reload status = %+v, want %+v", status, prior)
			}
		})
	}
}

// A node that stops ahead of the pass on a reload's table puts nothing back. The filter stays inside both overlays, and the refusal says that the
// table was not judged.
func TestBeginTableStoppedAheadOfThePass(t *testing.T) {
	const unjudged = "config: this node stopped before the reconciler had judged the reload's cap.table"
	detail := errors.New("the table before was not put back")
	for name, answer := range map[string]error{
		"stopping":                      kernel.ErrStopping,
		"table left":                    kernel.ErrTableLeft,
		"stopping with a further error": errors.Join(kernel.ErrStopping, detail),
	} {
		t.Run(name, func(t *testing.T) {
			old, next := reloadTableFinalConfig("none", false), reloadTableFinalConfig("", true)
			next.Cap.Table.ID = old.Cap.Table.ID
			c, run, selected, check := beginPair(t, old, next, exitRecord{saved: &exitchoice.Choice{Kind: "path", Name: "west"}})
			filter := &borderRecord{border: *old.Border()}
			var f borderFilter = filter
			c.border.Store(&f)
			c.SetReconciler(Reconciler{
				PrepareFinal: func(kernel.Table, []schema.Prefix, []netip.Prefix) (func() (<-chan error, error), error) {
					return func() (<-chan error, error) { return nil, nil }, nil
				},
				Table: func(kernel.Table, []schema.Prefix, []netip.Prefix) (<-chan error, error) {
					ready := make(chan error, 1)
					ready <- answer
					return ready, nil
				},
			})

			c.reloadMu.Lock()
			defer c.reloadMu.Unlock()
			err := c.beginTable(run, selected)
			check("")
			if err == nil || !strings.HasPrefix(err.Error(), unjudged) || errors.Is(err, detail) != errors.Is(answer, detail) {
				t.Errorf("the reload ended with %v, want that no pass judged its table", err)
			}
			if both := old.Border().Across(next.Overlay); filter.calls() != 1 || !sameBorder(filter.Capability(), both) {
				t.Errorf("the filter was asked %d times and has %+v, want it once and across both overlays", filter.calls(), filter.Capability())
			}
			if !c.Mesh.Steering().RefusesDefault() || !c.steeringPending {
				t.Error("the tun takes a default behind a table that no pass judged")
			}
			if c.overtaken != nil || c.tableApart || c.lateReload.Load() != nil || run.retabled || run.judged || c.pending != nil {
				t.Errorf("the stop left overtaken %+v, tableApart %t, the status %+v, retabled %t and judged %t", c.overtaken, c.tableApart, c.lateReload.Load(), run.retabled, run.judged)
			}
		})
	}
}

// A refused table that the reconciler never took or went back from leaves the tun as it was before the reload, also where that reconciler is
// stopping and where the filter stays inside both overlays. Its drops are then still those of the served file.
func TestBeginTableRefusedLeavesTheTun(t *testing.T) {
	refused, stuck := errors.New("table refused"), errors.New("filter refused to go back")
	for _, tc := range []struct {
		name          string
		offer, answer error
		filter        error
	}{
		{name: "refused at the offer", offer: refused},
		{name: "stopping at the offer", offer: kernel.ErrStopping},
		{name: "refused by a pass", answer: refused},
		{name: "refused by a pass and the filter stays", answer: refused, filter: stuck},
	} {
		for _, moves := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, the exit moves %t", tc.name, moves), func(t *testing.T) {
				old, next := reloadTableFinalConfig("uplink", false), reloadTableFinalConfig("uplink", true)
				next.Cap.Table.ID = old.Cap.Table.ID
				if moves {
					next.Cap.Exit.Default = new("west")
				}
				c, run, selected, check := beginPair(t, old, next, exitRecord{})
				run.tun.refuse = moves
				filter := &borderRecord{border: *old.Border()}
				var f borderFilter = filter
				c.border.Store(&f)
				before := c.Mesh.Steering()
				c.SetReconciler(Reconciler{Table: func(kernel.Table, []schema.Prefix, []netip.Prefix) (<-chan error, error) {
					if got := c.Mesh.Steering().RefusesDefault(); got != moves {
						t.Errorf("the tun refuses a default %t as the table is offered, want %t", got, moves)
					}
					filter.mu.Lock()
					filter.refusal = tc.filter
					filter.mu.Unlock()
					if tc.offer != nil {
						return nil, tc.offer
					}
					answer := make(chan error, 1)
					answer <- tc.answer
					return answer, nil
				}})

				c.reloadMu.Lock()
				defer c.reloadMu.Unlock()
				err := c.beginTable(run, selected)
				check("retable")
				if want := cmp.Or(tc.offer, tc.answer); !errors.Is(err, want) || !errors.Is(err, tc.filter) && tc.filter != nil {
					t.Errorf("the reload ended with %v, want %v and %v", err, want, tc.filter)
				}
				if c.Mesh.Steering() != before || c.steeringPending {
					t.Errorf("the tun refuses a default %t and waits for a report %t, want what it did before", c.Mesh.Steering().RefusesDefault(), c.steeringPending)
				}
				want := *old.Border()
				if tc.filter != nil {
					want = want.Across(next.Overlay)
				}
				if got := filter.Capability(); !sameBorder(got, want) || c.tableApart != (tc.filter != nil) {
					t.Errorf("the filter has %+v and the table counts as apart %t, want %+v and %t", got, c.tableApart, want, tc.filter != nil)
				}
			})
		}
	}
}
