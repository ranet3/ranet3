// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package kernel

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"ranet3.com/pkgs/ranet3/internal/bubble"
)

// handTables hands tables under one reservation as a reload does, the last as
// its final table
func handTables(t *testing.T, reconciler *Reconciler, tables ...Table) {
	t.Helper()
	release, wait, err := reconciler.ReserveTable()
	for wait != nil {
		<-wait
		release, wait, err = reconciler.ReserveTable()
	}
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	for _, table := range tables[:len(tables)-1] {
		if _, err := reconciler.SetTable(table, coverOverlay, nil); err != nil {
			t.Fatal(err)
		}
	}
	final, err := reconciler.PrepareFinalTable(tables[len(tables)-1], coverOverlay, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := final(); err != nil {
		t.Fatal(err)
	}
}

// A reload into fallback = "none" waits while another program's route holds a
// key, with its other rejects in. down, a table with no exit and a reload to
// the uplink each take them out while that route is still there.
func TestSwitchWaitingWithRejectsInIsReleased(t *testing.T) {
	none, uplink := &ExitMode{Fallback: FallbackNone}, &ExitMode{Fallback: FallbackUplink}
	for name, test := range map[string]struct {
		ask   func(*testing.T, *Reconciler, *rejectingKernel)
		taken func(*ExitMode) bool
	}{
		"down": {
			ask: func(t *testing.T, reconciler *Reconciler, k *rejectingKernel) {
				if err := reconciler.SetEnabled(context.Background(), false); err != nil {
					t.Fatal(err)
				}
				// The first stopped pass takes them out, ahead of the retry that takes the table.
				synctest.Wait()
				if held, _ := k.held(); !reconciler.Stats().Stopped || len(held) != 0 {
					t.Errorf("behind the down the reconciler has stopped %v and left the rejects at %v, want it stopped and none", reconciler.Stats().Stopped, held)
				}
			},
			// A stopped reconciler takes the waiting table at the next retry and writes no reject for it.
			taken: func(mode *ExitMode) bool { return mode != nil && mode.Refuses() },
		},
		"clear": {
			ask: func(t *testing.T, reconciler *Reconciler, _ *rejectingKernel) {
				handTables(t, reconciler, reconciler.Table().WithMode(nil))
			},
			taken: func(mode *ExitMode) bool { return mode == nil },
		},
		"reload to the uplink": {
			ask: func(t *testing.T, reconciler *Reconciler, _ *rejectingKernel) {
				handTables(t, reconciler, reconciler.Table().WithMode(none), reconciler.Table().WithMode(uplink))
			},
			taken: func(mode *ExitMode) bool { return mode != nil && !mode.Refuses() },
		},
	} {
		t.Run(name, bubble.Run(func(t *testing.T) {
			reconciler, _, k := rejectingHarness(t, nil, coverAddresses...)
			key := openKey(t)
			other := key.String() + " on utun5"
			k.others[key] = other
			runThroughFirstPass(t, reconciler)
			handTables(t, reconciler, reconciler.Table().WithMode(none))
			synctest.Wait()
			if held, _ := k.held(); !slices.Equal(held, keysBut(key)) || !strings.Contains(reconciler.Stats().SwitchWaiting, key.String()) {
				t.Fatalf("the reload waits for %q with rejects at %v, want it to wait for %s with one at each other key", reconciler.Stats().SwitchWaiting, held, key)
			}

			test.ask(t, reconciler, k)
			time.Sleep(minRetryInterval)
			synctest.Wait()
			if held, _ := k.held(); len(held) != 0 || reconciler.Stats().SwitchWaiting != "" || !test.taken(reconciler.Table().Mode()) {
				t.Errorf("%s later the rejects stand at %v, the pass waits for %q and mode %+v is in force, want no reject, no wait and the table that was asked for",
					minRetryInterval, held, reconciler.Stats().SwitchWaiting, reconciler.Table().Mode())
			}
			if k.otherAt(key) != other {
				t.Errorf("the release took %s away", other)
			}
		}))
	}
}

// stallingRejects is the fake whose listing of the routes and whose close each
// run a stall first
type stallingRejects struct {
	*rejectingKernel
	list, end func()
}

func (k stallingRejects) Routes() ([]Route, error) {
	k.list()
	return k.rejectingKernel.Routes()
}

func (k stallingRejects) Close() error {
	k.end()
	return k.rejectingKernel.Close()
}

// The stop of a failed mesh leaves the rejects of a table that waits, as it
// does those of one in force, unless a disable, which a down asks for as well,
// came ahead of its look at them. A disable behind that look says they stand.
func TestSwitchWaitingAtAFailedMeshsStop(t *testing.T) {
	const stands = "its kill switch still stands, rejects on lo0"
	for name, c := range map[string]struct {
		// stopping has the disable meet the stop rather than a pass, and closing its close rather than its look at the switch
		stopping, closing bool
	}{
		"a disable during a pass":            {},
		"a disable ahead of the stop's look": {stopping: true},
		"a disable behind it":                {stopping: true, closing: true},
	} {
		t.Run(name, func(t *testing.T) {
			reconciler, _, k := rejectingHarness(t, nil, coverAddresses...)
			key := openKey(t)
			other := key.String() + " on utun5"
			k.others[key] = other
			ctx, cancel := context.WithCancelCause(context.Background())
			defer cancel(nil)
			var armed atomic.Bool
			var once sync.Once
			reached, release := make(chan struct{}), make(chan struct{})
			stall := func(closing bool) func() {
				return func() {
					if armed.Load() && closing == c.closing && (ctx.Err() != nil) == c.stopping {
						once.Do(func() { close(reached); <-release })
					}
				}
			}
			reconciler.use(stallingRejects{k, stall(false), stall(true)})
			reconciler.rules = nil
			ended := make(chan error, 1)
			go func() { ended <- reconciler.Run(ctx) }()
			arrived(t, "the first pass", reconciler.FirstPass())
			handTables(t, reconciler, reconciler.Table().WithMode(&ExitMode{Fallback: FallbackNone}))
			waitFor(t, func() bool { return strings.Contains(reconciler.Stats().SwitchWaiting, key.String()) })

			armed.Store(true)
			if c.stopping {
				cancel(ErrMeshFailed)
			} else {
				reconciler.wakeLoop()
			}
			arrived(t, "the stall", reached)
			answered := make(chan error, 1)
			go func() { answered <- reconciler.SetEnabled(context.Background(), false) }()
			waitFor(t, func() bool { return !reconciler.Enabled() })
			cancel(ErrMeshFailed)
			close(release)
			if err := <-ended; err != nil {
				t.Errorf("the reconciler stopped with %v", err)
			}
			want := []netip.Prefix(nil)
			if c.closing {
				want = keysBut(key)
			}
			if held, _ := k.held(); !slices.Equal(held, want) || k.otherAt(key) != other {
				t.Errorf("the stop left the rejects at %v and %q at the other key, want %v and %q", held, k.otherAt(key), want, other)
			}
			if err := <-answered; c.closing != (err != nil && strings.Contains(err.Error(), stands)) || !c.closing && err != nil {
				t.Errorf("the disable answered %v, want one that says the switch stands %t", err, c.closing)
			}
		})
	}
}

// Only rejects that went in refuse traffic for a table not in force yet, so
// the log and the pass say it of those alone.
func TestSwitchWaitingNamesTheRejectsInPlace(t *testing.T) {
	for name, test := range map[string]struct {
		taken []int // the keys other routes hold, by their place in rejectKeys, nil for all
		says  bool
	}{
		"all but one": {taken: []int{0}, says: true},
		"no reject":   {},
	} {
		t.Run(name, func(t *testing.T) {
			reconciler, _, k := steppedHarness(t, nil)
			for i, key := range rejectKeys {
				if test.taken == nil || slices.Contains(test.taken, i) {
					k.others[key] = key.String() + " on utun5"
				}
			}
			said := logged(t)
			if err := reconciler.setTable(reconciler.table.WithMode(&ExitMode{Fallback: FallbackNone}), coverOverlay, nil); err != nil {
				t.Fatal(err)
			}
			if reconciler.adopt() {
				t.Fatal("the reload was taken with another program's route at a key")
			}
			_, _ = reconciler.reconcileTurn()
			reason := reconciler.Stats().SwitchWaiting
			if got := strings.Contains(said.String(), "refuse the host's unbound traffic"); got != test.says || (reason != "") != test.says {
				t.Errorf("the log tells of refused traffic %v and the pass reports %q, want both %v:\n%s", got, reason, test.says, said)
			}
			if test.says && !strings.Contains(reason, rejectKeys[0].String()) {
				t.Errorf("the pass reports %q, want the key %s in it", reason, rejectKeys[0])
			}
		})
	}
}
