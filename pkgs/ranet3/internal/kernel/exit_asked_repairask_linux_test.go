// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"unsafe"
)

type askedRepairaskPlatform struct {
	*fakeKernel
	standErr  error
	disarmErr error
	fault     string
	rereadErr error
	steps     []string
}

func (p *askedRepairaskPlatform) standSourced(*Reconciler, passNetwork) error {
	p.steps = append(p.steps, "stand")
	return p.standErr
}

func (p *askedRepairaskPlatform) disarmSourcedPeers(*Reconciler) error {
	p.steps = append(p.steps, "disarm")
	return p.disarmErr
}

func (p *askedRepairaskPlatform) readFallback(sets fallbackSets) (fallbackRead, error) {
	p.steps = append(p.steps, "read")
	if p.fallbackWrites != 0 && !reflect.DeepEqual(p.fallback, &sets) {
		p.t.Error("the repair read back different sets from the ones it wrote")
	}
	return p.fakeKernel.readFallback(sets)
}

func (p *askedRepairaskPlatform) writeFallback(sets fallbackSets, remake bool) error {
	p.steps = append(p.steps, "write")
	if err := p.fakeKernel.writeFallback(sets, remake); err != nil {
		return err
	}
	p.spoiled, p.failFallback, p.fallbackDropped = p.fault, p.rereadErr, 7
	return nil
}

func (p *askedRepairaskPlatform) deleteFallback() error {
	p.steps = append(p.steps, "delete")
	return p.fakeKernel.deleteFallback()
}

func (p *askedRepairaskPlatform) holdsFallback() (bool, error) {
	p.steps = append(p.steps, "list")
	return p.fakeKernel.holdsFallback()
}

func TestExitAskedRepairask(t *testing.T) {
	standErr := errors.New("sourced protection failed")
	disarmErr := errors.New("peer disarm failed")
	rereadErr := errors.New("switch reread failed")
	fault := strings.Clone("its output chain changed after the rewrite")
	for _, c := range []struct {
		name      string
		fault     string
		rereadErr error
		disarmErr error
		state     FallbackState
		reason    string
		dropped   uint64
		bytes     uint64
	}{
		{
			name:    "holding with a note",
			state:   FallbackHolding,
			reason:  "the pass did not list the routes, so the state reads the last listing",
			dropped: 7,
			bytes:   420,
		},
		{
			name:    "fault on reread",
			fault:   fault,
			state:   FallbackNotHolding,
			reason:  fault,
			dropped: 7,
		},
		{
			name:      "disarm and reread errors",
			rereadErr: rereadErr,
			disarmErr: disarmErr,
			state:     FallbackNotHolding,
			reason:    rereadErr.Error(),
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			table := Table{ID: 200, Sourced: &Sourced{ID: 201, To: handoverOverlay}}
			r, _, fake := harness(t, table.WithMode(&ExitMode{Fallback: FallbackNone}), Runtime{
				Overlay:  handoverOverlay,
				Network:  func() NetworkState { return exitPassHost() },
				Sessions: func() int { return 1 },
			})
			p := &askedRepairaskPlatform{
				fakeKernel: fake,
				standErr:   standErr,
				disarmErr:  c.disarmErr,
				fault:      c.fault,
				rereadErr:  c.rereadErr,
			}
			r.use(p)
			// Another writer left a switch after the previous mode cleared it.
			r.exitStatus, r.fallbackClear = &ExitStatus{}, true
			fake.fallback, fake.fallbackDropped = &fallbackSets{tun: "old0"}, 2
			// The rules that go with the switch stand, so the repair lists them once and writes none.
			for _, family := range []Family{FamilyIPv4, FamilyIPv6} {
				fake.rules[refusalOf(family, linuxLoopback)] = true
			}

			report, err := r.reconcilePass()
			if want := []string{"stand", "disarm", "read", "write", "read"}; !slices.Equal(p.steps, want) {
				t.Fatalf("the pass ran %v, want %v", p.steps, want)
			}
			if fake.fallbackWrites != 1 || fake.fallbackDeletes != 0 || fake.fallback == nil || fake.fallback.tun != r.rt.Interface {
				t.Fatalf("the repair left %+v after %d writes and %d deletes", fake.fallback, fake.fallbackWrites, fake.fallbackDeletes)
			}
			if !r.switchAsked || r.fallbackClear || r.routesListed || fake.listed != 0 || fake.ruleLists != 1 || len(fake.rules) != 2 {
				t.Errorf("asked %t, clear %t, routes listed %t, address and rule listings %d and %d with the rules %v",
					r.switchAsked, r.fallbackClear, r.routesListed, fake.listed, fake.ruleLists, fake.rules)
			}

			want := ExitReport{OtherError: errors.Join(standErr, c.disarmErr).Error(), SwitchError: c.fault}
			wantErr := want.OtherError
			if c.rereadErr != nil {
				want.SwitchError = "write the kill switch, " + fakeTableForm.where + ": " + c.rereadErr.Error()
				wantErr += "\n" + want.SwitchError
			}
			if report != want {
				t.Errorf("repair report %+v, want %+v", report, want)
			}
			if err == nil || err.Error() != wantErr || !errors.Is(err, standErr) || c.disarmErr != nil && !errors.Is(err, c.disarmErr) {
				t.Errorf("the pass returned %v, want %q with the sourced errors preserved", err, wantErr)
			}
			if c.disarmErr == nil && unsafe.StringData(report.OtherError) == unsafe.StringData(standErr.Error()) {
				t.Error("the report retained the sourced error's storage")
			}
			if c.rereadErr != nil {
				var wrapped interface {
					error
					Unwrap() error
				}
				joined, ok := err.(interface{ Unwrap() []error })
				if !ok || !errors.As(joined.Unwrap()[1], &wrapped) || wrapped.Error() != want.SwitchError || !errors.Is(wrapped, c.rereadErr) {
					t.Errorf("the pass lost the wrapped reread error in %v", err)
				} else if unsafe.StringData(report.SwitchError) == unsafe.StringData(wrapped.Error()) {
					t.Error("the report retained the wrapped error's storage")
				}
			}
			stats := r.Stats()
			if stats.Err != wantErr {
				t.Errorf("the pass recorded %q, want %q", stats.Err, wantErr)
			}
			if r.exitStatus == nil || r.exitStatus.Fallback == nil ||
				stats.Exit == nil || !reflect.DeepEqual(stats.Exit.Fallback, r.exitStatus.Fallback) {
				t.Fatalf("the repair left exit status %+v and recorded %+v", r.exitStatus, stats.Exit)
			}
			status := r.exitStatus.Fallback
			if status.State != c.state || status.Fault != c.reason || !status.DropsRead || status.Uncounted ||
				status.Dropped != c.dropped || status.DroppedBytes != c.bytes {
				t.Errorf("repair status %+v, want %s with %q and %d drops totaling %d bytes", status, c.state, c.reason, c.dropped, c.bytes)
			}
			if r.fallbackState != c.state || r.fallbackFault != c.reason || !r.fallbackDropsRead ||
				r.fallbackDropped != c.dropped || r.fallbackBytes != c.bytes {
				t.Errorf("the pass kept %s with %q, drops read %t, %d drops totaling %d bytes",
					r.fallbackState, r.fallbackFault, r.fallbackDropsRead, r.fallbackDropped, r.fallbackBytes)
			}
			if c.fault != "" && (unsafe.StringData(report.SwitchError) == unsafe.StringData(c.fault) ||
				unsafe.StringData(report.SwitchError) == unsafe.StringData(status.Fault)) {
				t.Error("the report retained the readback fault's storage")
			}
		})
	}
}

// A pass that repairs the switch behind an early failure gives its status out
// anew, and leaves the one of the pass before to whoever reads that.
func TestExitRepairLeavesThePublishedStatus(t *testing.T) {
	r, fake := fallbackHarness(t, &ExitMode{Fallback: FallbackNone})
	if _, err := r.reconcilePass(); err != nil {
		t.Fatal(err)
	}
	published := r.Stats().Exit
	if published == nil || published.Fallback == nil || published.Fallback.State != FallbackHolding {
		t.Fatalf("the pass recorded %+v, want a switch that holds", published)
	}
	before := published.Fallback

	r.use(&askedRepairPlatform{fakeKernel: fake, standErr: errors.New("sourced protection failed")})
	r.table.Sourced = &Sourced{ID: 201, To: handoverOverlay}
	read := make(chan FallbackState)
	go func() { read <- published.Fallback.State }()
	fake.spoiled = "another program's rule"
	if _, err := r.reconcilePass(); err == nil {
		t.Fatal("the pass did not fail")
	}
	if state := <-read; state != FallbackHolding || published.Fallback != before {
		t.Errorf("the status given out before now reads %+v, and was read as %s", published.Fallback, state)
	}
	if now := r.Stats().Exit; now == published || now.Fallback == nil || now.Fallback.State != FallbackNotHolding {
		t.Errorf("the repair recorded %+v, want a switch that does not hold", now)
	}
}
