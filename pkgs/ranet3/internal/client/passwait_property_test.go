// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package client

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"hegel.dev/go/hegel"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/pbt"
	"ranet3.com/pkgs/ranet3/schema"
)

// pendingSteps is the longest run of moves one case makes
const pendingSteps = 12

// the moves a case draws, by index
const (
	// askReload reloads the file the node does not serve, whose cap.table the reconciler owes an answer
	askReload = iota
	// askConfirm and askRefuse are the reconciler's answer to the reload that waits for it
	askConfirm
	askRefuse
	askDown
	askUp
	askDisable
	askEnable
	asks
)

var askNames = [asks]string{"reload", "the reconciler confirms", "the reconciler refuses", "down", "up", "disable", "enable"}

// pendingModel holds where a node should stand after the moves so far
type pendingModel struct {
	// file is the one the node serves, and asked the one the reload that waits read
	file, asked int
	// late is the state the status shows of a reload that outlasted its wait, empty for none
	late string
	down bool
	// disabled is the reconciler's, stopped over the socket
	disabled bool
}

func (m pendingModel) pending() bool { return m.late == control.ReloadPending }

// pendingRig is one node whose every wait for the reconciler has ended, so each reload that moves cap.table is left pending
// until the case answers for the reconciler
type pendingRig struct {
	ht        *hegel.T
	c         *Client
	files     [2]string
	sweeps    [2]schema.Duration
	following <-chan control.Delivery

	mu sync.Mutex
	// answer is owed to the table handed last
	answer chan error
	// started says the reconciler was last told to run, as a new one stands
	started bool
}

// pendingCase is the property's testing.T as the fixtures that build one case's node see it
// that T runs a cleanup once the whole test ends, which would keep the node of every case open until then, where this
// closes it as its case ends
// a fixture fails the test and not the case, since hegel runs a failed case again and drops the message where it then passes
type pendingCase struct {
	*testing.T
	cleanups []func()
}

// Cleanup has f run as the case ends, the last registered first
func (c *pendingCase) Cleanup(f func()) { c.cleanups = append(c.cleanups, f) }

// end runs the case's cleanups, each one deferred so the rest still run when one panics
func (c *pendingCase) end() {
	for _, f := range c.cleanups {
		defer f()
	}
}

func newPendingRig(ht *hegel.T, t *pendingCase) *pendingRig {
	r := &pendingRig{ht: ht, sweeps: [2]schema.Duration{schema.Duration(time.Minute), schema.Duration(2 * time.Minute)}, started: true}
	c, path, _, bus := reloadOf(t, func(old *config.Config) { old.Cap.Table = &kernel.Table{Reconcile: r.sweeps[0]} })
	r.c = c
	for i, sweep := range r.sweeps {
		next := *c.config()
		next.Cap.Table = &kernel.Table{Reconcile: sweep}
		r.files[i] = filepath.Join(filepath.Dir(path), fmt.Sprintf("config-%d.yaml", i))
		writeConfig(t, r.files[i], &next)
	}
	if err := c.SetStateDir(t.TempDir()); err != nil {
		t.Fatalf("%v", err)
	}
	c.SetReconciler(Reconciler{
		Table: func(kernel.Table, []schema.Prefix, []netip.Prefix) (<-chan error, error) {
			r.mu.Lock()
			defer r.mu.Unlock()
			r.answer = make(chan error, 1)
			return r.answer, nil
		},
		Enable: func(_ context.Context, on bool) error {
			r.mu.Lock()
			defer r.mu.Unlock()
			r.started = on
			return nil
		},
		DropHold: func() {},
	})
	spentWait(c)
	r.following = reloadEvents(t, bus)
	return r
}

// answers has the reconciler answer the reload that waits, and returns once that reload has ended
func (r *pendingRig) answers(judged error, after string) {
	r.mu.Lock()
	answer := r.answer
	r.mu.Unlock()
	answer <- judged
	if attrs, pending := nextReload(r.ht.T, r.c, r.following); pending || (judged == nil) != (attrs["err"] == "") {
		r.ht.Fatalf("after %s: the reload ended as %v with a reload pending %t", after, attrs, pending)
	}
}

// check says how the node differs from the model, empty where it agrees
func (r *pendingRig) check(model pendingModel) string {
	c := r.c
	var problems []string
	if stored := c.config().Cap.Table.Reconcile; stored != r.sweeps[model.file] {
		problems = append(problems, fmt.Sprintf("the node serves cap.table reconcile %s, want %s", stored, r.sweeps[model.file]))
	}
	late := ""
	if status := c.Status().Reload; status != nil {
		late = status.State
	}
	if late != model.late {
		problems = append(problems, fmt.Sprintf("the status shows the reload as %q, want %q", late, model.late))
	}
	if down := c.Status().Down != nil; down != model.down {
		problems = append(problems, fmt.Sprintf("the status shows the node down %t, want %t", down, model.down))
	}
	r.mu.Lock()
	started := r.started
	r.mu.Unlock()
	if want := !model.down && !model.disabled; started != want {
		problems = append(problems, fmt.Sprintf("the reconciler was last told to run %t, want %t", started, want))
	}
	return strings.Join(problems, ", ")
}

// every run of reloads, answers of the reconciler, down, up, disable and enable agrees with the model
// a reload left waiting publishes nothing until the reconciler confirms it, and nothing at all where the reconciler refuses it
// while one waits a second reload, an up and a start of the reconciler are refused for it, and a down and a disable go through
// the status shows the reload as pending, applied or refused, from its answer until the next reload starts
func TestPendingReloadAndTheVerbsAgreeWithTheirModel(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		fixtures := &pendingCase{T: ht.T}
		defer fixtures.end()
		r := newPendingRig(ht, fixtures)
		var model pendingModel
		var done []string
		for range hegel.Draw(ht, pbt.Spanning(1, pendingSteps)) {
			move := hegel.Draw(ht, pbt.Spanning(0, asks-1))
			done = append(done, askNames[move])
			model = r.make(move, model, strings.Join(done, ", "))
			if problem := r.check(model); problem != "" {
				ht.Fatalf("after %s: %s", strings.Join(done, ", "), problem)
			}
		}
		if model.pending() {
			// no reload outlives its case
			r.answers(kernel.ErrStopping, strings.Join(done, ", "))
		}
	})
}

// make takes one move on the node and returns the model after it, failing the case where the node answers otherwise
func (r *pendingRig) make(move int, model pendingModel, after string) pendingModel {
	ctx, c := context.Background(), r.c
	refusedForIt := func(what string, err error) {
		if err == nil || !strings.Contains(err.Error(), "still waits for the reconciler") {
			r.ht.Fatalf("after %s: %s while a reload waits answered %v, want it refused for that reload", after, what, err)
		}
	}
	switch move {
	case askReload:
		target := 1 - model.file
		c.SetConfigPath(r.files[target])
		var result control.Result
		var err error
		// the reconciler answers a reload only in a later move, so one that waits for that answer never returns
		within(r.ht.T, fmt.Sprintf("the reload after %s to answer once its wait has ended", after), func() { result, err = c.Reload(ctx) })
		if model.pending() {
			refusedForIt("a reload", err)
			break
		}
		if err != nil || len(result.Missed) != 1 || len(result.Acted) != 0 {
			r.ht.Fatalf("after %s: the reload answered %+v and %v, want its file missed as pending", after, result, err)
		}
		if attrs, pending := nextReload(r.ht.T, c, r.following); !pending || attrs["state"] != control.ReloadPending {
			r.ht.Fatalf("after %s: the reload was recorded as %v with a reload pending %t", after, attrs, pending)
		}
		model.late, model.asked = control.ReloadPending, target
	case askConfirm:
		if model.pending() {
			r.answers(nil, after)
			model.late, model.file = control.ReloadApplied, model.asked
		}
	case askRefuse:
		if model.pending() {
			r.answers(errors.New("kernel: the pass could not stand the table"), after)
			model.late = control.ReloadRefused
		}
	case askDown:
		if _, err := c.Down(ctx); err != nil {
			r.ht.Fatalf("after %s: down failed: %v", after, err)
		}
		model.down = true
	case askUp:
		result, err := c.Up(ctx)
		switch {
		case !model.down:
			if err != nil || !strings.Contains(result.Detail, "already up") {
				r.ht.Fatalf("after %s: up on a node that is up answered %q and %v", after, result.Detail, err)
			}
		case model.pending():
			refusedForIt("an up", err)
		default:
			if err != nil {
				r.ht.Fatalf("after %s: up failed: %v", after, err)
			}
			model.down = false
		}
	case askDisable:
		if _, err := c.SetSubsystem(ctx, control.SubsystemReconciler, false); err != nil {
			r.ht.Fatalf("after %s: the disable was refused: %v", after, err)
		}
		model.disabled = true
	case askEnable:
		_, err := c.SetSubsystem(ctx, control.SubsystemReconciler, true)
		switch {
		case model.down:
			if err == nil || strings.Contains(err.Error(), "still waits for the reconciler") {
				r.ht.Fatalf("after %s: the enable on a node that is down answered %v, want it refused for the down", after, err)
			}
		case model.disabled && model.pending():
			refusedForIt("a start of the reconciler", err)
		default:
			if err != nil {
				r.ht.Fatalf("after %s: the enable was refused: %v", after, err)
			}
			model.disabled = false
		}
	}
	return model
}
