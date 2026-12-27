// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build (linux && !android) || (darwin && !ios)

package kernel

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/netstack"
)

// switchedHarness is a reconciler under fallback = "none" past a whole pass, with its own prefix 203.0.113.0/24 beyond the mesh and
// docker0 forwarded, so the switch has a rule at 5445 and one at 5450 for each family of lo and docker0
func switchedHarness(t *testing.T) (*Reconciler, *managedKernel) {
	t.Helper()
	r, k := managedHarness(t, &ExitMode{Forward: []string{"docker0", "br-*"}, Fallback: FallbackNone, LAN: exitPassLAN}, false)
	r.rt.Events = events.New()
	r.src.(*netstack.RouteTable).Set(netip.Prefix{}, prefix("203.0.113.0/24"), netstack.Local)
	if err := r.reconcile(); err != nil {
		t.Fatal(err)
	}
	if held := k.switchRulesHeld(); len(held) != 5 || !uplinkSources(k.fakeKernel) {
		t.Fatalf("the whole pass left the switch's rules %v and 5405 or 5435 %v, want five and some", held, uplinkSources(k.fakeKernel))
	}
	return r, k
}

// refusalOf is the switch's rule at 5450 for link
func refusalOf(family Family, link string) Rule {
	return Rule{Family: family, Priority: priorityRefused, IIF: link, action: actionUnreachable}
}

// The switch reads holding only while each 5450 stands beside its chains, since without one main's default takes what the chains pass. A
// missing 5445 refuses more, so the state stays. Either is named and owed, 5405 and 5435 stay, since the chains go on dropping what they do
// not pass, and each change of the state is recorded once. A start refused then gives the pass's own error and says of the traffic what
// the chains bear out.
func TestSwitchDoesNotReadHoldingWithoutARefusalOfIt(t *testing.T) {
	refused := errors.New("the kernel refuses the rule")
	r, k := switchedHarness(t)
	recorded, said := switchEvents(r), logged(t)
	for _, gone := range k.switchRulesHeld() {
		want := FallbackHolding
		if gone.Priority == priorityRefused {
			want = FallbackNotHolding
			recorded = append(recorded, "holding to not holding", "not holding to holding")
		}
		delete(k.rules, gone)
		k.failAddRule[gone] = refused
		for n := 1; n <= 2; n++ {
			if err := r.reconcile(); !errors.Is(err, refused) {
				t.Errorf("pass %d without %s returned %v, want %v", n, gone, err, refused)
			}
			if status := r.Stats().Exit.Fallback; status.State != want || !strings.Contains(status.Fault, gone.String()) {
				t.Errorf("pass %d without %s reads the switch %s with %q, want %s with the rule named", n, gone, status.State, status.Fault, want)
			}
			if owed := r.Stats().Owed; !slices.Contains(owed, "install "+gone.String()) {
				t.Errorf("pass %d without %s owes %q, want the rule among them", n, gone, owed)
			}
		}
		if !uplinkSources(k.fakeKernel) {
			t.Errorf("without %s beside chains that hold 5405 and 5435 are out", gone)
		}
		if err := r.startUnverified(); err != nil {
			t.Errorf("without %s beside chains that hold a refused start names %v ahead of the pass's error, want that alone", gone, err)
		}
		if ways := r.waysPastRefusal(); !slices.Contains(ways, any(refusedDetail)) {
			t.Errorf("without %s beside chains that hold a refused start says %q, want %q among it", gone, ways, refusedDetail)
		}
		delete(k.failAddRule, gone)
		if err := r.reconcile(); err != nil {
			t.Fatal(err)
		}
		if status := r.Stats().Exit.Fallback; status.State != FallbackHolding || strings.Contains(status.Fault, gone.String()) {
			t.Errorf("with %s back the switch reads %s, %s, want %s", gone, status.State, status.Fault, FallbackHolding)
		}
	}
	if got := switchEvents(r); !slices.Equal(got, recorded) {
		t.Errorf("the passes recorded %v, want %v", got, recorded)
	}
	if got := said.String(); !strings.Contains(got, "does not hold, though its chains read back as written") || strings.Contains(got, "does not read back as written") {
		t.Errorf("the passes say of a switch whose chains read back as written\n%s", got)
	}
}

// A pass that cannot list the rules knows of 5450 what its own blind adds put in, so the switch reads holding while each of them lands and
// not holding once one does not
func TestSwitchDoesNotReadHoldingWhereARefusalIsNotKnownToStand(t *testing.T) {
	unlisted, refused, refusal := errors.New("the rules will not list"), errors.New("the kernel refuses the rule"), refusalOf(FamilyIPv6, linuxLoopback)
	r, k := switchedHarness(t)
	k.failRules = unlisted
	if err := r.reconcile(); !errors.Is(err, unlisted) {
		t.Errorf("the pass returned %v, want %v", err, unlisted)
	}
	if status := r.Stats().Exit.Fallback; status.State != FallbackHolding {
		t.Errorf("with each blind add landed the switch reads %s, %s, want %s", status.State, status.Fault, FallbackHolding)
	}
	k.failAddRule[refusal] = refused
	if err := r.reconcile(); !errors.Is(err, unlisted) || !errors.Is(err, refused) {
		t.Errorf("the pass returned %v, want %v and %v", err, unlisted, refused)
	}
	if status := r.Stats().Exit.Fallback; status.State != FallbackNotHolding || !strings.Contains(status.Fault, refusal.String()) {
		t.Errorf("with the blind add of %s refused the switch reads %s with %q, want %s with the rule named", refusal, status.State, status.Fault, FallbackNotHolding)
	}
}
