// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"errors"
	"fmt"
	"math"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/schema"
)

func reloadTableErrorsPrepare(t *testing.T, cfg *config.Config, change uint64) exitSelection {
	t.Helper()
	s, err := prepareExit(cfg, nil, nil, change)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

type reloadTableErrorsInputs struct {
	old, next           *config.Config
	requested, selected exitSelection
}

type reloadTableErrorsRun struct {
	client                  *Client
	in, want                reloadTableErrorsInputs
	signal                  chan struct{}
	prepared                []uint64
	tables, finals, reports int
	failure                 error
	nilFinal                bool
}

func reloadTableErrorsStart(t *testing.T, inputs func(*testing.T) reloadTableErrorsInputs, issued uint64) *reloadTableErrorsRun {
	t.Helper()
	r := &reloadTableErrorsRun{in: inputs(t), want: inputs(t), signal: make(chan struct{})}
	c := &Client{requested: r.in.requested, replaced: r.signal, exitChange: issued}
	r.client = c
	c.SetReconciler(Reconciler{
		Table: func(kernel.Table, []schema.Prefix, []netip.Prefix) (<-chan error, error) {
			r.tables++
			return nil, nil
		},
		Reports: func() (kernel.ExitReport, uint64, <-chan struct{}, <-chan struct{}) {
			r.reports++
			var report kernel.ExitReport
			return report, 0, nil, nil
		},
		PrepareFinal: func(table kernel.Table, _ []schema.Prefix, _ []netip.Prefix) (func() (<-chan error, error), error) {
			reloadTableErrorsUnchanged(t, r)
			r.prepared = append(r.prepared, table.ExitChange())
			if c.exitChange != table.ExitChange() {
				t.Errorf("preparing change %d with counter %d", table.ExitChange(), c.exitChange)
			}
			if r.failure != nil || r.nilFinal {
				return nil, r.failure
			}
			return func() (<-chan error, error) {
				r.finals++
				return nil, nil
			}, nil
		},
	})
	c.reloadMu.Lock()
	t.Cleanup(c.reloadMu.Unlock)
	return r
}

func reloadTableErrorsUnchanged(t *testing.T, r *reloadTableErrorsRun) {
	t.Helper()
	c := r.client
	if !reflect.DeepEqual(r.in, r.want) {
		t.Fatal("reload changed its inputs")
	}
	if c.requested.table != r.in.requested.table || !reflect.DeepEqual(c.requested, r.want.requested) {
		t.Fatal("reload changed the accepted request")
	}
	if !reflect.DeepEqual(&c.record, new(exitRecord)) {
		t.Fatal("reload changed the exit record")
	}
	if c.replaced != r.signal {
		t.Fatal("reload replaced the signal")
	}
	select {
	case <-r.signal:
		t.Fatal("reload closed the signal")
	default:
	}
}

func reloadTableErrorsTry(t *testing.T, r *reloadTableErrorsRun, issued uint64, prepared ...uint64) (reloadTable, error) {
	t.Helper()
	c := r.client
	got, err := c.planReloadTable(r.in.old, r.in.next, r.in.selected, false)
	if c.exitChange != issued || !reflect.DeepEqual(r.prepared, prepared) {
		t.Fatalf("counter = %d, prepared = %v, want %d and %v", c.exitChange, r.prepared, issued, prepared)
	}
	if r.tables != 0 || r.finals != 0 || r.reports != 0 {
		t.Fatalf("unexpected calls to Table (%d), final (%d) or Reports (%d)", r.tables, r.finals, r.reports)
	}
	reloadTableErrorsUnchanged(t, r)
	return got, err
}

func reloadTableErrorsRefusal(t *testing.T, r *reloadTableErrorsRun, issued uint64, prepared ...uint64) error {
	t.Helper()
	got, err := reloadTableErrorsTry(t, r, issued, prepared...)
	if err == nil {
		t.Fatal("expected reload refusal")
	}
	if !reflect.DeepEqual(got, reloadTable{}) {
		t.Fatalf("refusal returned nonzero result %+v", got)
	}
	return err
}

func TestReloadTableErrorsInconsistent(t *testing.T) {
	cfg := func(table bool) *config.Config {
		c := prepareExitMatrixConfig(nil)
		if !table {
			c.Cap.Table = nil
		}
		return c
	}
	for _, tc := range []struct {
		name                       string
		files, requested, selected bool
		stamp                      uint64
	}{
		{"missing requested table", true, false, true, 0},
		{"missing selected table", true, true, false, 3},
		{"missing both tables", true, false, false, 0},
		{"unexpected requested table", false, true, false, 3},
		{"unexpected selected table", false, false, true, 0},
		{"unexpected tables", false, true, true, 3},
		{"unstamped request without a move", true, true, true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inputs := func(t *testing.T) reloadTableErrorsInputs {
				t.Helper()
				return reloadTableErrorsInputs{
					old:       cfg(tc.files),
					next:      cfg(tc.files),
					requested: reloadTableErrorsPrepare(t, cfg(tc.requested), tc.stamp),
					selected:  reloadTableErrorsPrepare(t, cfg(tc.selected), 0),
				}
			}
			r := reloadTableErrorsStart(t, inputs, 5)
			err := reloadTableErrorsRefusal(t, r, 5)
			if strings.Contains(err.Error(), "no reconciler is running") {
				t.Fatalf("inconsistent input reported as a missing adapter: %v", err)
			}
		})
	}
}

func reloadTableErrorsRemoval(t *testing.T) reloadTableErrorsInputs {
	t.Helper()
	old := prepareExitMatrixConfig(&exitchoice.File{
		Default: new("east"),
		Paths:   map[string][]schema.Addr{"east": {{Addr: prepareExitMatrixAddr(2)}}},
	})
	next := prepareExitMatrixConfig(nil)
	return reloadTableErrorsInputs{
		old:       old,
		next:      next,
		requested: reloadTableErrorsPrepare(t, old, 3),
		selected:  reloadTableErrorsPrepare(t, next, 0),
	}
}

func TestReloadTableErrorsIssue(t *testing.T) {
	for _, tc := range []struct {
		name   string
		issued uint64
		cause  string
	}{
		{"uninitialized", 0, "client: missing startup exit change"},
		{"exhausted", math.MaxUint64, "client: exit change numbers exhausted"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := reloadTableErrorsStart(t, reloadTableErrorsRemoval, tc.issued)
			err := reloadTableErrorsRefusal(t, r, tc.issued)
			if !strings.Contains(err.Error(), tc.cause) {
				t.Fatalf("issue error = %v, want cause %q", err, tc.cause)
			}
		})
	}
}

func TestReloadTableErrorsPrepareFinal(t *testing.T) {
	r := reloadTableErrorsStart(t, reloadTableErrorsRemoval, 5)
	cause := errors.New("final table refused")
	r.failure = fmt.Errorf("prepare: %w", cause)
	err := reloadTableErrorsRefusal(t, r, 6, 6)
	if !errors.Is(err, r.failure) || !errors.Is(err, cause) {
		t.Fatalf("lost preparation cause in %v", err)
	}

	r.failure, r.nilFinal = nil, true
	reloadTableErrorsRefusal(t, r, 7, 6, 7)

	r.nilFinal = false
	got, err := reloadTableErrorsTry(t, r, 8, 6, 7, 8)
	if err != nil {
		t.Fatal(err)
	}
	if got.selected.table == nil || got.selected.table.ExitChange() != 8 {
		t.Fatalf("selected table = %+v, want change 8", got.selected.table)
	}
	if got.first == nil || got.first.ExitChange() != 0 || got.final == nil {
		t.Fatalf("incomplete removal after two abandoned changes: %+v", got)
	}
}
