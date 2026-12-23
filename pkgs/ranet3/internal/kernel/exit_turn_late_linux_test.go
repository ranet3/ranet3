// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

const (
	turnLateA = 2
	turnLateB = 1
)

type turnLatePlatform struct {
	*sourcedTransactionPlatform
	disarmErr error
	mu        sync.Mutex // Protects disarms and the pass history in turnLateRun.
	disarms   int
}

func (p *turnLatePlatform) disarmSourcedPeers(r *Reconciler) error {
	if r.table.change == turnLateB {
		p.mu.Lock()
		p.disarms++
		p.mu.Unlock()
		if p.disarmErr != nil {
			return p.disarmErr
		}
	}
	return p.sourcedTransactionPlatform.disarmSourcedPeers(r)
}

func TestExitTurnLate(t *testing.T) {
	disarm := errors.New("could not disarm trial peers")
	restore := errors.New("could not retire restored protection")
	for _, tc := range []struct {
		name            string
		disarm, restore error
	}{
		{"failed disarm", disarm, nil},
		{"clean disarm", nil, nil},
		{"failed disarm and retirement", disarm, restore},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				turnLateRun(t, tc.disarm, tc.restore)
			})
		})
	}
}

func turnLateRun(t *testing.T, disarm, restore error) {
	r, _, _, stop := sourcedTransactionHarness(t)
	t.Cleanup(stop)
	synctest.Wait()
	_, _, start, finished := r.ExitReports()
	a := r.Table()
	a.change = turnLateA
	canClear := r.sw != nil
	if err := owedReply(t, r, "initial table", owedTable(t, r, a)); err != nil {
		t.Fatal(err)
	}
	before := turnLateSettled(t, r, start, canClear)

	hold := judging(t, r)
	release := sync.OnceFunc(func() { close(hold.release) })
	defer release()
	p := &turnLatePlatform{sourcedTransactionPlatform: r.plat.(*sourcedTransactionPlatform), disarmErr: disarm}
	type turnLatePass struct {
		change  uint64
		trigger string
	}
	var passes []turnLatePass
	retire := func() error {
		p.mu.Lock()
		passes = append(passes, turnLatePass{r.table.change, r.trigger})
		p.mu.Unlock()
		if r.activeReload != nil {
			if _, _, changed, _ := r.ExitReports(); changed != before {
				t.Error("the trial published before restoration finished")
			}
			if r.table.change == turnLateA {
				return restore
			}
		}
		return nil
	}
	p.failRetire.Store(&retire)
	r.use(p)
	canClear = r.sw != nil

	b := a
	b.change = turnLateB
	answer := owedTable(t, r, b)
	synctest.Wait()
	select {
	case <-hold.entered:
	default:
		t.Fatal("the trial did not reach its route listing")
	}
	if r.table.change != turnLateB || r.Table().change != turnLateA || r.activeReload != answer {
		t.Fatalf("judging %d with %d in force, want the offered trial over the initial table", r.table.change, r.Table().change)
	}
	if !r.LeaveTable(answer) {
		t.Fatal("withdrawal lost while the trial was still running")
	}
	release()
	changed := turnLateSettled(t, r, before, false, disarm, restore)
	if got, _, _, _ := r.ExitReports(); got.Left != exitFailure(restore) {
		t.Fatalf("the report says the withdrawn trial left %q, want %q", got.Left, exitFailure(restore))
	}
	reply := owedReply(t, r, "withdrawn trial", answer)
	for _, cause := range []error{ErrTableLeft, disarm, restore} {
		if cause != nil && !errors.Is(reply, cause) {
			t.Fatalf("withdrawal reply %v lost %v", reply, cause)
		}
	}
	if disarm == nil && reply != ErrTableLeft {
		t.Fatalf("clean disarm returned %v, want ErrTableLeft", reply)
	}
	if restore == nil && reply.Error() != errors.Join(ErrTableLeft, disarm).Error() {
		t.Fatalf("unexpected withdrawal reply %v", reply)
	}

	want := []turnLatePass{{turnLateB, "reload"}, {turnLateA, "reload restore"}}
	recorded := func() ([]turnLatePass, int) {
		p.mu.Lock()
		defer p.mu.Unlock()
		return slices.Clone(passes), p.disarms
	}
	checkPasses := func() {
		t.Helper()
		got, disarms := recorded()
		if !slices.Equal(got, want) || disarms != 1 {
			t.Fatalf("passes %v and %d trial disarms, want %v and one disarm", got, disarms, want)
		}
	}
	checkPasses()
	quiet := func(d time.Duration) {
		t.Helper()
		<-time.After(d)
		synctest.Wait()
		select {
		case <-changed:
			got, _ := recorded()
			t.Fatalf("unexpected publication after %v, passes %v", d, got)
		case <-finished:
			t.Fatal("the loop stopped before the next sweep")
		default:
		}
		checkPasses()
	}
	sweep := a.Reconcile.Duration()
	if disarm != nil {
		quiet(minRetryInterval - time.Nanosecond)
		<-time.After(time.Nanosecond)
		changed = turnLateSettled(t, r, changed, canClear)
		want = append(want, turnLatePass{turnLateA, "retry"})
		checkPasses()
		sweep -= minRetryInterval
	}
	quiet(sweep - time.Nanosecond)
}

// A trial that its own pass refuses leaves the same doubt as a withdrawn one where its peers could not be taken out.
func TestExitTurnRefusedTrialLeavesDoubt(t *testing.T) {
	fault, disarm := errors.New("trial retirement failed"), errors.New("could not disarm trial peers")
	for _, tc := range []struct {
		name   string
		disarm error
	}{
		{"failed disarm", disarm},
		{"clean disarm", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r, _, _, stop := sourcedTransactionHarness(t)
				t.Cleanup(stop)
				synctest.Wait()
				_, _, start, _ := r.ExitReports()
				a := r.Table()
				a.change = turnLateA
				if err := owedReply(t, r, "initial table", owedTable(t, r, a)); err != nil {
					t.Fatal(err)
				}
				before := turnLateSettled(t, r, start, r.sw != nil)

				p := &turnLatePlatform{sourcedTransactionPlatform: r.plat.(*sourcedTransactionPlatform), disarmErr: tc.disarm}
				retire := func() error {
					if r.table.change == turnLateB {
						return fault
					}
					return nil
				}
				p.failRetire.Store(&retire)
				r.use(p)
				b := a
				b.change = turnLateB
				reply := owedReply(t, r, "refused trial", owedTable(t, r, b))
				if want := errors.Join(fault, tc.disarm).Error(); !errors.Is(reply, fault) || errors.Is(reply, ErrUnrestored) ||
					errors.Is(reply, disarm) != (tc.disarm != nil) || reply.Error() != want {
					t.Fatalf("the refused trial returned %v, want %q", reply, want)
				}
				changed := turnLateSettled(t, r, before, false, tc.disarm)
				<-time.After(minRetryInterval)
				turnLateSettled(t, r, changed, r.sw != nil)
			})
		})
	}
}

func turnLateSettled(t *testing.T, r *Reconciler, previous <-chan struct{}, cleared bool, faults ...error) <-chan struct{} {
	t.Helper()
	synctest.Wait()
	report, last, changed, _ := r.ExitReports()
	select {
	case <-previous:
	default:
		t.Fatalf("no publication for the completed turn, latest report %+v", report)
	}
	var got, want []string
	if report.OtherError != "" {
		got = strings.Split(report.OtherError, "\n")
	}
	for _, fault := range faults {
		if fault != nil {
			want = append(want, fault.Error())
		}
	}
	if !sameSourcedMembers(got, want) {
		t.Fatalf("other errors %q, want %q", got, want)
	}
	expected := ExitReport{
		Change: turnLateA, Judged: true, RoutesJudged: true, RulesJudged: true,
		AskedKnown: true, Switch: ExitSwitchNotAttempted, OtherError: report.OtherError, Left: report.Left,
	}
	if cleared {
		expected.Switch = ExitSwitchDeleted
	}
	// the peers of the trial can still be let in
	expected.Doubt = len(faults) > 0 && faults[0] != nil
	if report != expected || last != turnLateA || r.Table().change != turnLateA || changed == previous {
		t.Fatalf("report %+v, last applied %d, confirmed %d, want a fresh %+v", report, last, r.Table().change, expected)
	}
	if !report.Applied(turnLateA) || report.Applied(turnLateB) || report.Verified(turnLateA, false) != cleared {
		t.Fatalf("want only the initial table applied with verification %t, got %+v", cleared, report)
	}
	return changed
}
