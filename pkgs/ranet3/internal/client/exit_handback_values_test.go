// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/schema"
)

func TestRetableBackValues(t *testing.T) {
	for _, tc := range []struct {
		state         string
		mode, decline bool
	}{
		{"path", true, false},
		{"held", true, true},
		{"none", false, false},
		{"off", false, false},
		{"auto", true, false},
	} {
		for _, sourced := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/sourced=%t", tc.state, sourced), func(t *testing.T) {
				c, run, check := handbackPair(t, tc.state, sourced)
				prior, original, _ := handbackPair(t, tc.state, sourced)
				want := *prior.requested.table
				old, next := original.oldView.cfg, run.cfg
				announced := old.Routes().Announced()
				if old.Cap.Table.Proto == next.Cap.Table.Proto ||
					len(old.Overlay) == 0 || reflect.DeepEqual(old.Overlay, next.Overlay) {
					t.Fatal("need distinct protocols and overlays")
				}
				if len(announced) < 2 || announced[0] == announced[1] || slices.Equal(announced, next.Routes().Announced()) {
					t.Fatal("need distinct ordered announcements")
				}
				if want.ExitChange() == 0 || want.ExitChange() >= c.exitChange {
					t.Fatalf("accepted change = %d, last issued = %d", want.ExitChange(), c.exitChange)
				}
				if (want.Sourced != nil) != sourced || sourced && len(want.Sourced.To) == 0 {
					t.Fatalf("unexpected sourced destinations %+v", want.Sourced)
				}

				res := prior.requested.resolution
				if res.State != tc.state || (want.Mode() != nil) != tc.mode {
					t.Fatalf("unexpected resolution %+v and mode %+v", res, want.Mode())
				}
				var source netip.Addr
				var path []netip.Addr
				switch tc.state {
				case "held":
					if res.Reason != "path no longer defined" {
						t.Fatalf("expected a missing saved path, got %+v", res)
					}
				case "path":
					file := old.Cap.Exit
					if res.Name != "west" || file == nil || file.Default == nil || *file.Default != "east" {
						t.Fatal("need west selected over the east default")
					}
					source = old.ExitSource()
					for _, sid := range file.Paths["west"] {
						path = append(path, sid.Addr)
					}
					if !source.IsValid() || len(path) == 0 || len(file.Paths["east"]) == 0 ||
						reflect.DeepEqual(file.Paths["west"], file.Paths["east"]) {
						t.Fatal("need an effective source and distinct exit paths")
					}
				}
				prepared := old.WrittenTable().WithExit(want.Mode(), source, path, tc.decline, want.ExitChange())
				if !reflect.DeepEqual(want, prepared) {
					t.Fatalf("accepted table = %+v, want %+v", want, prepared)
				}

				var calls int
				var answer chan error
				c.SetReconciler(Reconciler{
					Table: func(got kernel.Table, overlay []schema.Prefix, routes []netip.Prefix) (<-chan error, error) {
						calls++
						if !reflect.DeepEqual(got, want) {
							t.Errorf("offered table = %+v, want %+v", got, want)
						}
						if !reflect.DeepEqual(overlay, old.Overlay) {
							t.Errorf("overlay = %v, want %v", overlay, old.Overlay)
						}
						if !slices.Equal(routes, announced) {
							t.Errorf("announcements = %v, want %v", routes, announced)
						}
						if sourced {
							answer = make(chan error, 1)
							answer <- nil
						}
						return answer, nil
					},
				})

				c.reloadMu.Lock()
				judged, err := c.retableBack(run)
				c.reloadMu.Unlock()
				check()
				if calls != 1 {
					t.Errorf("Table calls = %d, want 1", calls)
				}
				if judged != sourced || err != nil {
					t.Errorf("retableBack = (%t, %v), want (%t, nil)", judged, err, sourced)
				}
				if run.back != nil || len(answer) != 0 {
					t.Error("restoration left an outstanding answer")
				}
			})
		}
	}
}
