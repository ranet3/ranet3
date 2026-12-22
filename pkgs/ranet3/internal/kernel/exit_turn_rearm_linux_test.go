// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"ranet3.com/pkgs/ranet3/schema"
)

const (
	turnRearmA uint64 = 27
	turnRearmB uint64 = 13
)

type turnRearmCall struct {
	change   uint64
	snapshot bool
}

type turnRearmPlatform struct {
	*sourcedTransactionPlatform
	calls   []turnRearmCall
	entered chan struct{}
	release chan struct{}
	once    sync.Once
	failure error
}

func (p *turnRearmPlatform) disarmSourcedPeers(r *Reconciler) error {
	p.calls = append(p.calls, turnRearmCall{r.table.change, r.reloadState != nil})
	if err := p.sourcedTransactionPlatform.disarmSourcedPeers(r); err != nil {
		return err
	}
	// Both pass defers run before restoration releases the snapshot.
	if r.activeReload != nil && r.table.change == turnRearmA && r.reloadState == nil {
		p.once.Do(func() {
			close(p.entered)
			<-p.release
		})
		return p.failure
	}
	return nil
}

func turnRearmLoop(t *testing.T, failure error) (*Reconciler, *turnRearmPlatform, func()) {
	t.Helper()
	const sourcedID = 201
	table := Table{
		ID:        200,
		Sourced:   &Sourced{ID: sourcedID, To: handoverOverlay},
		Addresses: prefixes(prefix("2001:db8:aa::1/128")),
		Reconcile: schema.Duration(time.Minute),
		change:    turnRearmA,
	}
	r, _, ordinary := harness(t, table, Runtime{Interface: "tun7", Overlay: handoverOverlay})
	r.now = time.Now
	source, raw := writePlatform(t)
	conn := &sourcedMirrorConn{fakeNetlink: raw}
	source.conn = conn
	p := &turnRearmPlatform{
		sourcedTransactionPlatform: &sourcedTransactionPlatform{ordinary: ordinary, source: source},
		entered:                    make(chan struct{}),
		release:                    make(chan struct{}),
		failure:                    failure,
	}
	source.sourcedFilterApply = func(_ string, to, _ []netip.Prefix) error {
		p.filtered.Store(&to)
		return nil
	}
	source.sourcedFilterClear = func() error {
		p.filtered.Store(nil)
		return nil
	}
	source.sourcedFilterRead = func() SourcedFilter { return SourcedFilter{State: "held"} }
	source.retable(r.Table())
	conn.view = source.sourcedRouteView(sourcedID)
	r.use(p)

	ctx, cancel := context.WithCancel(context.Background())
	release := sync.OnceFunc(func() { close(p.release) })
	ended := make(chan error, 1)
	t.Cleanup(func() {
		cancel()
		release()
		select {
		case err := <-ended:
			if err != nil {
				t.Errorf("Run returned %v", err)
			}
		case <-time.After(harnessBudget):
			t.Error("Run did not stop")
		}
	})
	go func() { ended <- r.Run(ctx) }()
	select {
	case <-r.FirstPass():
		if err := r.FirstPassError(); err != nil {
			t.Fatalf("initial A failed with %v", err)
		}
	case <-time.After(harnessBudget):
		t.Fatal("initial A did not finish")
	}
	synctest.Wait()
	return r, p, release
}

func TestExitTurnRearm(t *testing.T) {
	for _, tc := range []struct {
		name string
		fail bool
	}{
		{"failed disarm", true},
		{"clean disarm", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				turnRearmCheck(t, tc.fail)
			})
		})
	}
}

func turnRearmCheck(t *testing.T, fail bool) {
	trial := errors.New("trial stand failed")
	restore := errors.New("restored stand failed")
	disarm := errors.New("restored peer disarm failed")
	var failure error
	wantDisarm := 0
	if fail {
		failure = disarm
		wantDisarm = 1
	}
	r, p, release := turnRearmLoop(t, failure)
	before, last, changed, _ := r.ExitReports()
	if r.sw != nil {
		t.Fatal("initial A has a switch backend")
	}
	initial := ExitReport{
		Change: turnRearmA, Judged: true, RoutesJudged: true, RulesJudged: true,
		AskedKnown: true, Switch: ExitSwitchNotAttempted,
	}
	if before != initial || !before.Applied(turnRearmA) || before.Verified(turnRearmA, false) || last != turnRearmA {
		t.Fatalf("initial A reported %+v with last applied %d, want %+v applied but unverified", before, last, initial)
	}

	stand := func() error {
		if r.activeReload == nil {
			return nil
		}
		switch r.table.change {
		case turnRearmB:
			return trial
		case turnRearmA:
			return restore
		}
		return nil
	}
	p.failStand.Store(&stand)
	b := r.Table()
	b.change = turnRearmB
	answer := owedTable(t, r, b)
	select {
	case <-p.entered:
	case err := <-answer:
		t.Fatalf("B answered %v without the final disarm of A", err)
	case <-time.After(harnessBudget):
		t.Fatal("restoration did not reach the final disarm of A")
	}
	select {
	case <-changed:
		t.Fatal("published before the final disarm of A returned")
	case err := <-answer:
		t.Fatalf("B answered %v before the final disarm of A returned", err)
	default:
	}
	release()
	synctest.Wait()

	wantCalls := []turnRearmCall{{turnRearmB, true}, {turnRearmA, true}, {turnRearmA, false}}
	if !slices.Equal(p.calls, wantCalls) {
		t.Fatalf("disarms %+v, want %+v", p.calls, wantCalls)
	}
	select {
	case err := <-answer:
		if !errors.Is(err, trial) || !errors.Is(err, restore) || errors.Is(err, disarm) != fail || errors.Is(err, ErrTableLeft) {
			t.Errorf("B reply %v, want both stand errors and disarm error present %t", err, fail)
		} else if text := err.Error(); !strings.Contains(text, "could not be restored") ||
			strings.Count(text, trial.Error()) != 1 || strings.Count(text, restore.Error()) != 1 ||
			strings.Count(text, disarm.Error()) != wantDisarm {
			t.Errorf("B reply %q, want both stand failures once and %d disarm failures", text, wantDisarm)
		}
	default:
		t.Error("B received no reply")
	}
	select {
	case <-changed:
	default:
		t.Fatal("restoration of A did not publish")
	}
	got, last, _, _ := r.ExitReports()
	if current := r.Table().change; current != turnRearmA || last != turnRearmA {
		t.Errorf("current change %d and last applied %d, want A (%d) for both", current, last, turnRearmA)
	}
	other := got.OtherError
	want := ExitReport{Change: turnRearmA, AskedKnown: true, Switch: ExitSwitchNotAttempted, OtherError: other, Left: other}
	if got != want {
		t.Errorf("settled report %+v, want %+v", got, want)
	}
	if strings.Contains(other, trial.Error()) || strings.Contains(other, ErrTableLeft.Error()) ||
		strings.Count(other, restore.Error()) != 1 || strings.Count(other, disarm.Error()) != wantDisarm ||
		!fail && other != restore.Error() {
		t.Errorf("A reported %q, want the restored stand failure and %d disarm failures", other, wantDisarm)
	}
}
