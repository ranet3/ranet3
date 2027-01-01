// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build (linux && !android) || (darwin && !ios)

package kernel

import (
	"errors"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/schema"
)

// the steps of the sourced part that end a pass: the removal of a key a refused reload left, ahead of all else, the protection of the
// key in force, ahead of the rules, and the withdrawal of its admission, past the listing of the rules
const (
	endsAtRemoval    = "ended at the removal"
	endsAtProtection = "ended at the protection"
	endsAtWithdrawal = "ended at the withdrawal"
)

var sourcedEnds = []string{endsAtRemoval, endsAtProtection, endsAtWithdrawal}

var errSourcedEnds = errors.New("the test's sourced part ends the pass")

// endingKernel is managedKernel whose sourced part ends each pass at end
type endingKernel struct {
	*managedKernel
	end string
}

func (k *endingKernel) endsAt(step string) error {
	if k.end == step {
		return errSourcedEnds
	}
	return nil
}

func (k *endingKernel) removeSourcedKey(*Reconciler) error { return k.endsAt(endsAtRemoval) }

func (k *endingKernel) standSourced(*Reconciler, passNetwork) error {
	return k.endsAt(endsAtProtection)
}

func (k *endingKernel) retireSourced(*Reconciler, []Route, bool) error {
	return k.endsAt(endsAtWithdrawal)
}

// endedHarness is switchedHarness whose next passes the sourced part ends at end
func endedHarness(t *testing.T, end string) (*Reconciler, *managedKernel) {
	t.Helper()
	r, k := switchedHarness(t)
	key := &Sourced{To: prefixes(prefix("2001:db8:80::/48")), ID: 201}
	if end == endsAtRemoval {
		r.sourcedCleanup = key
	} else {
		r.table.Sourced = key
	}
	r.use(&endingKernel{managedKernel: k, end: end})
	return r, k
}

// endPass runs a pass the sourced part ends, and returns the switch as the status has it then
func endPass(t *testing.T, r *Reconciler) FallbackStatus {
	t.Helper()
	if err := passOf(r); !errors.Is(err, errSourcedEnds) {
		t.Fatalf("the pass returned %v, want %v", err, errSourcedEnds)
	}
	exit := r.Stats().Exit
	if exit == nil || exit.Fallback == nil {
		t.Fatalf("the status carries no switch: %+v", exit)
	}
	return *exit.Fallback
}

// wholePass takes the sourced part away and runs a pass that nothing ends
func wholePass(t *testing.T, r *Reconciler, k *managedKernel) {
	t.Helper()
	r.table.Sourced, r.sourcedCleanup = nil, nil
	r.use(k)
	if err := passOf(r); err != nil {
		t.Fatal(err)
	}
}

// atUplinkSource is whether rule is one at 5405 or 5435, as maps.DeleteFunc asks it
func atUplinkSource(rule Rule, _ bool) bool {
	return rule.Priority == priorityUplinkSource || rule.Priority == priorityLinkSource
}

// staleOwn is a rule at 5445 to a prefix that is no longer this node's own
var staleOwn = Rule{Family: FamilyIPv4, Priority: priorityOwnPastMesh, To: schema.MustPrefix("198.18.0.0/24"), Table: schema.TableMain}

// While the switch's chains do not hold, 5405 and 5435 would send the host's traffic from the uplink's addresses out by main's default,
// so a pass the sourced part ends takes both out and moves no other rule. No such pass puts a lookup of main back, and the first whole
// one does. None warns of another writer's delete, since none was made.
func TestEndedPassTakesTheUplinkSourcesOutWhileTheChainsDoNotHold(t *testing.T) {
	for _, end := range sourcedEnds {
		for name, spoil := range map[string]func(*managedKernel){
			"another writer's change": func(k *managedKernel) { k.spoiled = "its set lan4 holds { }" },
			"no nf_tables":            func(k *managedKernel) { k.failFallback = errors.New("protocol not supported") },
		} {
			t.Run(end+"/"+name, func(t *testing.T) {
				said := logged(t)
				r, k := endedHarness(t, end)
				want := maps.Clone(k.rules)
				maps.DeleteFunc(want, atUplinkSource)
				spoil(k)
				if status := endPass(t, r); status.State != FallbackNotHolding {
					t.Errorf("with the chains not holding the switch reads %s, want %s", status.State, FallbackNotHolding)
				}
				if !maps.Equal(k.rules, want) {
					t.Errorf("with the chains not holding the pass left 5405 or 5435 %v among\n%v\nwant\n%v", uplinkSources(k.fakeKernel), k.rules, want)
				}
				k.spoiled, k.failFallback = "", nil
				if status := endPass(t, r); status.State != FallbackHolding {
					t.Errorf("with the chains back the switch reads %s, %s, want %s", status.State, status.Fault, FallbackHolding)
				}
				if !maps.Equal(k.rules, want) {
					t.Errorf("with the chains back a pass that ends early left\n%v\nwant\n%v", k.rules, want)
				}
				wholePass(t, r, k)
				if !uplinkSources(k.fakeKernel) {
					t.Error("the whole pass left 5405 and 5435 out")
				}
				if strings.Contains(said.String(), "another writer deleted") {
					t.Errorf("the passes blame another writer for the rules they took out:\n%s", said)
				}
			})
		}
	}
}

// A stop cut short, or a release whose take-back failed, leaves 5405 or 5435 beside the down set, for the next pass to take out with the
// rest that is not staged. One the sourced part ends ahead of that takes both out too while the chains do not hold, and adds nothing.
func TestEndedPassTakesTheUplinkSourcesOutBesideTheDownSet(t *testing.T) {
	for _, end := range []string{endsAtRemoval, endsAtProtection} {
		t.Run(end, func(t *testing.T) {
			r, k := endedHarness(t, end)
			delete(k.rules, refusalOf(FamilyIPv4, linuxLoopback))
			maps.DeleteFunc(k.rules, func(rule Rule, _ bool) bool { return stepOf(rule.Priority, true) == stepLate })
			down := r.downSet()
			for _, rule := range down {
				k.rules[rule] = true
			}
			want := maps.Clone(k.rules)
			maps.DeleteFunc(want, atUplinkSource)
			if len(down) == 0 || len(want) == len(k.rules) {
				t.Fatalf("setup: the down set %v stands beside %v, want one and 5405 or 5435", down, k.rules)
			}
			k.spoiled = "its set lan4 holds { }"
			if status := endPass(t, r); status.State != FallbackNotHolding {
				t.Errorf("with the chains not holding the switch reads %s, want %s", status.State, FallbackNotHolding)
			}
			if !maps.Equal(k.rules, want) {
				t.Errorf("beside the down set the pass left 5405 or 5435 %v among\n%v\nwant\n%v", uplinkSources(k.fakeKernel), k.rules, want)
			}
		})
	}
}

// A pass the sourced part ends puts back each rule of the switch another writer deleted and takes out one no longer derived, and moves
// no other rule
func TestEndedPassMendsTheSwitchsRules(t *testing.T) {
	for _, end := range sourcedEnds {
		t.Run(end, func(t *testing.T) {
			r, k := endedHarness(t, end)
			whole := maps.Clone(k.rules)
			for _, gone := range k.switchRulesHeld() {
				delete(k.rules, gone)
				k.rules[staleOwn] = true
				status := endPass(t, r)
				if !maps.Equal(k.rules, whole) {
					t.Fatalf("with %s deleted the pass left the switch's rules %v among\n%v\nwant\n%v", gone, k.switchRulesHeld(), k.rules, whole)
				}
				if status.State != FallbackHolding {
					t.Errorf("with %s put back the switch reads %s, %s, want %s", gone, status.State, status.Fault, FallbackHolding)
				}
			}
		})
	}
}

// 5450 without 5410 ahead of it refuses the LAN, and without 5400 and 5490 the mesh's own packets, so a pass the sourced part ends leaves
// it out in the family that lacks one of them and owes it, and the switch does not read holding, until a whole pass brings both
func TestEndedPassLeavesOutARefusalNothingStandsAheadOf(t *testing.T) {
	refusal, other := refusalOf(FamilyIPv4, linuxLoopback), refusalOf(FamilyIPv6, linuxLoopback)
	for _, end := range sourcedEnds {
		for name, priority := range map[string]uint32{
			"main's own routes": priorityMain, "the mesh's packets": priorityUnderlayPastMesh, "where those land": priorityMeshEnd,
		} {
			t.Run(end+"/"+name, func(t *testing.T) {
				r, k := endedHarness(t, end)
				whole := maps.Clone(k.rules)
				delete(k.rules, refusal)
				maps.DeleteFunc(k.rules, func(rule Rule, _ bool) bool { return rule.Family == FamilyIPv4 && rule.Priority == priority })
				want := maps.Clone(k.rules)
				if len(want) != len(whole)-2 {
					t.Fatalf("setup: %d rules of %d are left, want all but two", len(want), len(whole))
				}
				delete(k.rules, other)
				status := endPass(t, r)
				if !maps.Equal(k.rules, want) {
					t.Errorf("the pass left\n%v\nwant\n%v", k.rules, want)
				}
				if status.State != FallbackNotHolding || !strings.Contains(status.Fault, refusal.String()) {
					t.Errorf("without %s the switch reads %s with %q, want %s with the rule named", refusal, status.State, status.Fault, FallbackNotHolding)
				}
				if owed := r.Stats().Owed; !slices.Contains(owed, "install "+refusal.String()) {
					t.Errorf("the record owes %q, want %s among them", owed, refusal)
				}
				wholePass(t, r, k)
				if state := r.Stats().Exit.Fallback.State; !maps.Equal(k.rules, whole) || state != FallbackHolding {
					t.Errorf("the whole pass left the switch reading %s beside\n%v\nwant %s and\n%v", state, k.rules, FallbackHolding, whole)
				}
			})
		}
	}
}

// mainOpens is in the log where main's default can take the host's own lookups while the chains do not hold
const mainOpens = "main's default can take what a rule at 5450 would refuse"

// While the chains do not hold, main takes the host's own lookups only by its routes longer than /0, and by its default what a 5445 names,
// as long as each 5450 stands. Where one is missing and the pass may not write it, or is not known to stand, main's default can take them,
// and the log says that instead.
func TestEndedPassTellsWhatLeavesWithoutARefusal(t *testing.T) {
	const carved = "by its default only for the destinations of a rule at 5445"
	for _, end := range sourcedEnds {
		for name, c := range map[string]struct {
			lose  func(*managedKernel)
			opens bool
		}{
			"each stands, a 5445 among them": {func(*managedKernel) {}, false},
			"a 5445 alone is missing": {func(k *managedKernel) {
				delete(k.rules, Rule{Family: FamilyIPv4, Priority: priorityOwnPastMesh, To: schema.MustPrefix("203.0.113.0/24"), Table: schema.TableMain})
			}, false},
			"one is missing and may be written": {func(k *managedKernel) {
				delete(k.rules, refusalOf(FamilyIPv4, linuxLoopback))
			}, false},
			"one is missing and 5410 too": {func(k *managedKernel) {
				maps.DeleteFunc(k.rules, func(rule Rule, _ bool) bool {
					return rule == refusalOf(FamilyIPv4, linuxLoopback) || rule.Family == FamilyIPv4 && rule.Priority == priorityMain
				})
			}, true},
			"the rules do not list":        {func(k *managedKernel) { k.failRules = errors.New("the listing of the rules fails for the test") }, true},
			"another process manages them": {func(k *managedKernel) { k.elsewhere = true }, true},
		} {
			t.Run(end+"/"+name, func(t *testing.T) {
				r, k := endedHarness(t, end)
				k.spoiled = "its set lan4 holds { }"
				c.lose(k)
				said := logged(t)
				if status := endPass(t, r); status.State != FallbackNotHolding {
					t.Errorf("with the chains not holding the switch reads %s, want %s", status.State, FallbackNotHolding)
				}
				if long, all := strings.Contains(said.String(), fakeTableForm.unheld) && strings.Contains(said.String(), carved), strings.Contains(said.String(), mainOpens); long == c.opens || all != c.opens {
					t.Errorf("the log says that main takes its longer routes alone %v and that its default can take more %v, want %v and %v:\n%s", long, all, !c.opens, c.opens, said)
				}
			})
		}
	}
}

// Where the chains go on not holding with the same fault, the log tells once that main's default can take the host's own lookups since a
// pass that no longer knows the rules
func TestNextEndedPassTellsThatMainsDefaultCanLeave(t *testing.T) {
	r, k := endedHarness(t, endsAtProtection)
	k.spoiled = "its set lan4 holds { }"
	said := logged(t)
	first := endPass(t, r)
	if strings.Contains(said.String(), mainOpens) {
		t.Fatalf("setup: the pass that knows each 5450 to stand said\n%s", said)
	}
	k.elsewhere = true
	for range 2 {
		if next := endPass(t, r); next.State != first.State || next.Fault != first.Fault {
			t.Fatalf("setup: the switch reads %s with %q, want %s with %q as before", next.State, next.Fault, first.State, first.Fault)
		}
	}
	if n := strings.Count(said.String(), mainOpens); n != 1 {
		t.Errorf("the log tells %d times that main's default can take more, want once:\n%s", n, said)
	}
}

// keepingKernel is endingKernel that fails the delete of 5405 and 5435 while keeps
type keepingKernel struct {
	*endingKernel
	keeps bool
}

func (k *keepingKernel) DelRule(rule Rule) error {
	if k.keeps && isSourceRule(rule) {
		return errors.New("the delete of the rule fails for the test")
	}
	return k.endingKernel.DelRule(rule)
}

// Where the chains go on not holding with the same fault, the log tells once that the uplink's addresses no longer reach main's default,
// since a pass that deletes 5405 and 5435 behind one that could not
func TestNextEndedPassTellsThatTheUplinkSourcesWent(t *testing.T) {
	const reach = "a rule at 5405 or 5435 stands"
	r, k := endedHarness(t, endsAtProtection)
	keeping := &keepingKernel{endingKernel: &endingKernel{managedKernel: k, end: endsAtProtection}, keeps: true}
	r.use(keeping)
	k.spoiled = "its set lan4 holds { }"
	said := logged(t)
	first := endPass(t, r)
	if !uplinkSources(k.fakeKernel) || strings.Count(said.String(), reach) != 1 || strings.Contains(said.String(), fakeTableForm.unheld) {
		t.Fatalf("setup: the pass that cannot delete 5405 and 5435 left them %v and said\n%s", uplinkSources(k.fakeKernel), said)
	}
	keeping.keeps = false
	for range 2 {
		if next := endPass(t, r); uplinkSources(k.fakeKernel) || next.State != first.State || next.Fault != first.Fault {
			t.Fatalf("setup: the switch reads %s with %q and 5405 or 5435 stand %v, want %s with %q as before and none", next.State, next.Fault, uplinkSources(k.fakeKernel), first.State, first.Fault)
		}
	}
	if n := strings.Count(said.String(), fakeTableForm.unheld); n != 1 {
		t.Errorf("the log tells %d times what main takes without 5405 and 5435, want once:\n%s", n, said)
	}
}

// 5445 looks main up with its default, and a pass that ends at the protection of the key in force, or at the removal of one a refused reload
// left, shows no refusal of its destinations, so the pass puts none back whose prefix meets one of them, and names and owes it. While a
// reload that names others is on trial, that holds for those of the table it may go back to.
func TestEndedPassLeavesOutALookupOfASourcedDestination(t *testing.T) {
	const trial = "on trial of a reload that names others"
	for _, end := range append([]string{trial}, sourcedEnds...) {
		t.Run(end, func(t *testing.T) {
			at := end
			if end == trial {
				at = endsAtProtection
			}
			r, k := endedHarness(t, at)
			if end == trial {
				r.reloadPrevious = &accepted{table: r.table}
				r.table.Sourced = &Sourced{To: prefixes(prefix("2001:db8:90::/48")), ID: 201}
			}
			r.src.(*netstack.RouteTable).Set(netip.Prefix{}, prefix("2001:db8:80:1::/64"), netstack.Local)
			want := maps.Clone(k.rules)
			missing := Rule{Family: FamilyIPv6, Priority: priorityOwnPastMesh, To: schema.MustPrefix("2001:db8:80:1::/64"), Table: schema.TableMain}
			status := endPass(t, r)
			if !maps.Equal(k.rules, want) {
				t.Errorf("the pass left\n%v\nwant\n%v", k.rules, want)
			}
			if status.State != FallbackHolding || !strings.Contains(status.Fault, missing.String()) {
				t.Errorf("without %s the switch reads %s with %q, want %s with the rule named", missing, status.State, status.Fault, FallbackHolding)
			}
			if owed := r.Stats().Owed; !slices.Contains(owed, "install "+missing.String()) {
				t.Errorf("the record owes %q, want %s among them", owed, missing)
			}
		})
	}
}

// Behind a 5445 nothing but the chains stands for what main's default takes, so while they do not hold a pass the sourced part ends puts
// none back, and owes it until they do
func TestEndedPassLeavesOutAnOwnPrefixWhileTheChainsDoNotHold(t *testing.T) {
	own := Rule{Family: FamilyIPv4, Priority: priorityOwnPastMesh, To: schema.MustPrefix("203.0.113.0/24"), Table: schema.TableMain}
	for _, end := range sourcedEnds {
		t.Run(end, func(t *testing.T) {
			r, k := endedHarness(t, end)
			if !k.rules[own] {
				t.Fatalf("setup: the whole pass left %v, want %s among them", k.switchRulesHeld(), own)
			}
			delete(k.rules, own)
			k.spoiled = "its set lan4 holds { }"
			if endPass(t, r); k.rules[own] {
				t.Errorf("with the chains not holding the pass put %s in", own)
			}
			if owed := r.Stats().Owed; !slices.Contains(owed, "install "+own.String()) {
				t.Errorf("the record owes %q, want %s among them", owed, own)
			}
			k.spoiled = ""
			if endPass(t, r); !k.rules[own] {
				t.Errorf("with the chains back the pass left %s out", own)
			}
		})
	}
}

// A reload that begins to ask for the switch and is refused leaves it to the pass that puts the table before it back. Where the sourced part
// ends that pass too the switch goes all the same, its rules with its chains: a 5450 would refuse the host's traffic under a table that asks
// for no switch, and beside no chain a later start takes it for nobody's and leaves it.
func TestEndedPassTakesTheSwitchOfARefusedReloadAway(t *testing.T) {
	key, refusal := &Sourced{To: prefixes(prefix("2001:db8:80::/48")), ID: 201}, refusalOf(FamilyIPv4, linuxLoopback)
	for _, end := range sourcedEnds {
		for name, mode := range map[string]*ExitMode{"fallback uplink": {Fallback: FallbackUplink}, "no exit mode": nil} {
			t.Run(end+"/"+name, func(t *testing.T) {
				r, k := managedHarness(t, mode, false)
				if err := passOf(r); err != nil {
					t.Fatal(err)
				}
				before, old := maps.Clone(k.rules), r.table
				r.table = old.WithMode(&ExitMode{Fallback: FallbackNone, LAN: exitPassLAN}).Normalized()
				r.table.Sourced = key
				r.use(&endingKernel{managedKernel: k, end: endsAtProtection})
				if endPass(t, r); k.fallback == nil || !k.rules[refusal] {
					t.Fatalf("setup: the refused reload's pass left the chains %v and %s %v, want both", k.fallback != nil, refusal, k.rules[refusal])
				}
				if r.table = old; end == endsAtRemoval {
					r.sourcedCleanup = key
				} else {
					r.table.Sourced = key
				}
				r.use(&endingKernel{managedKernel: k, end: end})
				if err := passOf(r); !errors.Is(err, errSourcedEnds) {
					t.Fatalf("the pass that puts the table back returned %v, want %v", err, errSourcedEnds)
				}
				if k.fallback != nil || !maps.Equal(k.rules, before) {
					t.Errorf("the pass that puts the table back left the chains %v and\n%v\nwant none and\n%v", k.fallback != nil, k.rules, before)
				}
				if slices.Contains(r.DerivedRules(), refusal.dumped(DefaultProtocol)) {
					t.Errorf("behind the pass that puts the table back %s is still derived", refusal)
				}
				if exit := r.Stats().Exit; exit != nil && exit.Fallback != nil {
					t.Errorf("behind the pass that puts the table back the status reads the switch %+v, want none", exit.Fallback)
				}
			})
		}
	}
}

// A reload that asks for no switch and is refused takes none away: a pass the sourced part ends while the reload's table is on trial leaves
// the chains and the rules of the table before it, so no send of the host's gets out ahead of the pass that puts that table back
func TestEndedPassOnTrialLeavesTheSwitchOfTheTableBefore(t *testing.T) {
	for _, end := range []string{endsAtProtection, endsAtWithdrawal} {
		for name, mode := range map[string]*ExitMode{"fallback uplink": {Fallback: FallbackUplink}, "no exit mode": nil} {
			t.Run(end+"/"+name, func(t *testing.T) {
				r, k := endedHarness(t, end)
				before := maps.Clone(k.rules)
				r.reloadPrevious = &accepted{table: r.table, addresses: r.addresses, overlay: r.rt.Overlay, announced: r.rt.Announced}
				r.table = r.table.WithMode(mode)
				r.activeReload = make(chan error, 1)
				r.judgedReload = &accepted{table: r.table, addresses: r.addresses, overlay: r.rt.Overlay, announced: r.rt.Announced, done: r.activeReload}
				for _, pass := range []string{"the pass of the refused reload", "the pass that puts the table back"} {
					status := endPass(t, r)
					if k.fallback == nil || !maps.Equal(k.rules, before) {
						t.Errorf("%s left the chains %v and\n%v\nwant them there and\n%v", pass, k.fallback != nil, k.rules, before)
					}
					if status.State != FallbackHolding {
						t.Errorf("%s reads the switch %s, %s, want %s", pass, status.State, status.Fault, FallbackHolding)
					}
					r.restoreReload()
				}
			})
		}
	}
}

// A reload that asks for the switch, cannot write its chains and is refused takes 5405 and 5435 out only where the table before it asks for
// the switch too, and the log tells which. One that asks for none lets the host's traffic out by them, and where the sourced part ends the
// pass that puts it back as well, nothing would bring them in again.
func TestEndedPassOnTrialLeavesTheUplinkSourcesOfATableWithoutTheSwitch(t *testing.T) {
	none := &ExitMode{Fallback: FallbackNone, LAN: exitPassLAN}
	for _, end := range []string{endsAtProtection, endsAtWithdrawal} {
		for name, mode := range map[string]*ExitMode{"behind fallback uplink": {Fallback: FallbackUplink}, "behind fallback none": none} {
			t.Run(end+"/"+name, func(t *testing.T) {
				r, k := managedHarness(t, mode, false)
				if err := passOf(r); err != nil {
					t.Fatal(err)
				}
				before, stay := maps.Clone(k.rules), mode != none
				if !uplinkSources(k.fakeKernel) {
					t.Fatalf("setup: the whole pass left no 5405 and 5435 among\n%v", before)
				}
				r.table.Sourced = &Sourced{To: prefixes(prefix("2001:db8:80::/48")), ID: 201}
				r.use(&endingKernel{managedKernel: k, end: end})
				r.reloadPrevious = &accepted{table: r.table, addresses: r.addresses, overlay: r.rt.Overlay, announced: r.rt.Announced}
				r.table = r.table.WithMode(none)
				k.fallback, k.failWrite = nil, errors.New("the write of the switch fails for the test")
				said := logged(t)
				if status := endPass(t, r); status.State != FallbackNotHolding || uplinkSources(k.fakeKernel) != stay {
					t.Errorf("the pass of the refused reload reads the switch %s and left 5405 or 5435 %v, want %s and %v", status.State, uplinkSources(k.fakeKernel), FallbackNotHolding, stay)
				}
				if out, stand := strings.Contains(said.String(), fakeTableForm.unheld), strings.Contains(said.String(), "a rule at 5405 or 5435 stands"); out == stay || stand != stay {
					t.Errorf("the log says that 5405 and 5435 are out %v and that one stands %v, want %v and %v:\n%s", out, stand, !stay, stay, said)
				}
				r.restoreReload()
				if err := passOf(r); !errors.Is(err, errSourcedEnds) {
					t.Fatalf("the pass that puts the table back returned %v, want %v", err, errSourcedEnds)
				}
				if stay && !maps.Equal(k.rules, before) {
					t.Errorf("the pass that puts the table back left\n%v\nwant\n%v", k.rules, before)
				}
			})
		}
	}
}

// A refused reload without cap.exit can have taken the switch away and its status too, so the pass that puts the table before it back
// writes the switch again and publishes it, also where the sourced part ends that pass
func TestEndedPassPublishesASwitchItWritesAgain(t *testing.T) {
	for _, end := range sourcedEnds {
		t.Run(end, func(t *testing.T) {
			r, k := endedHarness(t, end)
			want, asks, cleanup := k.switchRulesHeld(), r.table, r.sourcedCleanup
			r.table, r.sourcedCleanup = asks.WithMode(nil), nil
			r.table.Sourced = nil
			r.use(k)
			if err := passOf(r); err != nil || k.fallback != nil || len(k.switchRulesHeld()) != 0 || r.Stats().Exit != nil {
				t.Fatalf("setup: the pass without cap.exit returned %v and left the chains %v, the switch's rules %v and the status %+v, want none",
					err, k.fallback != nil, k.switchRulesHeld(), r.Stats().Exit)
			}
			r.table, r.sourcedCleanup = asks, cleanup
			r.use(&endingKernel{managedKernel: k, end: end})
			status := endPass(t, r)
			if got := k.switchRulesHeld(); k.fallback == nil || !slices.Equal(got, want) {
				t.Errorf("the pass that puts the table back left the chains %v and the switch's rules %v, want them there and %v", k.fallback != nil, got, want)
			}
			if status.State != FallbackHolding {
				t.Errorf("the pass that puts the table back reads the switch %s, %s, want %s", status.State, status.Fault, FallbackHolding)
			}
		})
	}
}

// The chains alone say whose the rules of a switch are. A start that asks for none takes a marked switch away whole but leaves rules that stand
// without a chain, and a 5450 among them goes on refusing the host's traffic. So a pass that asks for no switch and cannot list the rules
// leaves the chains, whichever step ends it, and a start behind a run killed there takes both away.
func TestPassLeavesTheChainsOfRulesItCannotList(t *testing.T) {
	const whole = "a whole pass"
	unlisted := errors.New("the listing of the rules fails for the test")
	for _, end := range append([]string{whole}, sourcedEnds...) {
		for name, mode := range map[string]*ExitMode{"fallback uplink": {Fallback: FallbackUplink}, "no exit mode": nil} {
			t.Run(end+"/"+name, func(t *testing.T) {
				r, k := endedHarness(t, end)
				held := k.switchRulesHeld()
				r.table = r.table.WithMode(mode)
				if end == whole {
					r.table.Sourced = nil
					r.use(k)
				}
				k.failRules = unlisted
				if err := passOf(r); !errors.Is(err, unlisted) {
					t.Fatalf("the pass returned %v, want %v", err, unlisted)
				}
				if got := k.switchRulesHeld(); k.fallback == nil || !slices.Equal(got, held) {
					t.Errorf("the pass that cannot list the rules left the chains %v and the switch's rules %v, want them there and %v", k.fallback != nil, got, held)
				}
				k.failRules, k.managed = nil, false
				table := r.table
				table.Sourced = nil
				if err := passOf(newReconciler(table, r.rt, r.addresses, r.src, k)); err != nil {
					t.Fatal(err)
				}
				if got := k.switchRulesHeld(); k.fallback != nil || len(got) != 0 {
					t.Errorf("a start behind it left the chains %v and the switch's rules %v, want none", k.fallback != nil, got)
				}
			})
		}
	}
}

// A first pass that ends early or cannot list the tun publishes the switch it writes. On a host without a rule it does not hold, since
// nothing stands ahead of a 5450 yet, and no family is named as left out, since nobody has listed the tun.
func TestFirstPassPublishesTheSwitchItWrites(t *testing.T) {
	unlisted := errors.New("the link will not list")
	for name, fail := range map[string]func(*Reconciler, *managedKernel) error{
		endsAtProtection: func(r *Reconciler, k *managedKernel) error {
			r.table.Sourced = &Sourced{To: prefixes(prefix("2001:db8:80::/48")), ID: 201}
			r.use(&endingKernel{managedKernel: k, end: endsAtProtection})
			return errSourcedEnds
		},
		"the tun does not list": func(_ *Reconciler, k *managedKernel) error {
			k.failAddrs = unlisted
			return unlisted
		},
	} {
		t.Run(name, func(t *testing.T) {
			r, k := managedHarness(t, &ExitMode{Fallback: FallbackNone, LAN: exitPassLAN}, false)
			k.fallback = nil
			clear(k.rules)
			want := fail(r, k)
			for n := 1; n <= 2; n++ {
				if err := passOf(r); !errors.Is(err, want) {
					t.Fatalf("pass %d returned %v, want %v", n, err, want)
				}
				exit := r.Stats().Exit
				if exit == nil || exit.Fallback == nil {
					t.Fatalf("pass %d publishes no switch: %+v", n, exit)
				}
				if exit.Fallback.State != FallbackNotHolding || len(exit.Unaddressed) != 0 {
					t.Errorf("pass %d reads the switch %s and leaves out %v, want %s and no family", n, exit.Fallback.State, exit.Unaddressed, FallbackNotHolding)
				}
			}
			k.failAddrs = nil
			wholePass(t, r, k)
			if state := r.Stats().Exit.Fallback.State; state != FallbackHolding {
				t.Errorf("the whole pass reads the switch %s, want %s", state, FallbackHolding)
			}
		})
	}
}

// A link forward begins to match is refused in the pass that finds it, also where the sourced part ends that pass, and one it no longer
// matches is let go, and the derived rules a diagnostic compares the kernel's with and the links the status names follow
func TestEndedPassFollowsForward(t *testing.T) {
	bridge := []Rule{refusalOf(FamilyIPv4, "br-1"), refusalOf(FamilyIPv6, "br-1")}
	for _, end := range sourcedEnds {
		t.Run(end, func(t *testing.T) {
			r, k := endedHarness(t, end)
			before := maps.Clone(k.rules)
			derives := func(rule Rule) bool { return slices.Contains(r.DerivedRules(), rule.dumped(DefaultProtocol)) }
			r.rt.Network = func() NetworkState { return exitPassHost("br-1", "docker0") }
			endPass(t, r)
			for _, rule := range bridge {
				if !k.rules[rule] || !derives(rule) {
					t.Errorf("with br-1 up the kernel holds %s %v and it is derived %v, want both", rule, k.rules[rule], derives(rule))
				}
			}
			if got := r.Stats().Exit.Forwarded; !slices.Equal(got, []string{"br-1", "docker0"}) {
				t.Errorf("with br-1 up the status names %v as forwarded, want br-1 and docker0", got)
			}
			r.rt.Network = func() NetworkState { return exitPassHost("docker0") }
			endPass(t, r)
			if !maps.Equal(k.rules, before) || derives(bridge[0]) || derives(bridge[1]) {
				t.Errorf("with br-1 gone the kernel holds\n%v\nwant\n%v\nand no rule of br-1 derived", k.rules, before)
			}
		})
	}
}

// A pass the sourced part ends changes no rule of a switch it cannot tell to be its own, and says neither that such a switch holds nor that
// it lacks a rule that stands
func TestEndedPassLeavesTheRulesOfASwitchItDoesNotManage(t *testing.T) {
	for _, end := range sourcedEnds {
		for name, turn := range map[string]func(*managedKernel){
			"the read of the mark fails":      func(k *managedKernel) { k.failClaim = errors.New("the read of the mark fails for the test") },
			"an older version's chains stand": func(k *managedKernel) { k.lost = true },
		} {
			t.Run(end+"/"+name, func(t *testing.T) {
				r, k := endedHarness(t, end)
				delete(k.rules, refusalOf(FamilyIPv6, linuxLoopback))
				k.rules[staleOwn] = true
				want := k.switchRulesHeld()
				turn(k)
				for n := 1; n <= 2; n++ {
					status := endPass(t, r)
					if got := k.switchRulesHeld(); !slices.Equal(got, want) {
						t.Errorf("pass %d left the switch's rules %v, want %v", n, got, want)
					}
					if status.State != FallbackNotHolding {
						t.Errorf("pass %d reads the switch %s, want %s", n, status.State, FallbackNotHolding)
					}
					for _, rule := range want {
						if strings.Contains(status.Fault, rule.String()) {
							t.Errorf("pass %d says %q of the switch, which names %s as missing where it stands", n, status.Fault, rule)
						}
					}
				}
			})
		}
	}
}

// A pass that cannot list the tun's addresses judges no mode, and mends the switch under no sourced key either: the chains and the rules
// another writer deleted are back, and while the chains cannot be written 5405 and 5435 are out
func TestPassThatCannotListTheTunMendsTheSwitch(t *testing.T) {
	unlisted := errors.New("the link will not list")
	r, k := switchedHarness(t)
	whole := maps.Clone(k.rules)
	k.failAddrs = unlisted
	unjudged := func() FallbackStatus {
		t.Helper()
		if err := passOf(r); !errors.Is(err, unlisted) {
			t.Fatalf("the pass returned %v, want %v", err, unlisted)
		}
		return *r.Stats().Exit.Fallback
	}
	for _, gone := range k.switchRulesHeld() {
		delete(k.rules, gone)
		k.rules[staleOwn] = true
		k.fallback = nil
		status := unjudged()
		if k.fallback == nil || !maps.Equal(k.rules, whole) {
			t.Fatalf("with the chains and %s deleted the pass left the chains %v and the switch's rules %v among\n%v\nwant them there and\n%v",
				gone, k.fallback != nil, k.switchRulesHeld(), k.rules, whole)
		}
		if status.State != FallbackHolding {
			t.Errorf("with the chains and %s back the switch reads %s, %s, want %s", gone, status.State, status.Fault, FallbackHolding)
		}
	}
	k.failFallback = errors.New("protocol not supported")
	if status := unjudged(); uplinkSources(k.fakeKernel) || len(k.switchRulesHeld()) != 5 || status.State != FallbackNotHolding {
		t.Errorf("with the chains not holding the pass left 5405 or 5435 %v beside %v and the switch reading %s, want none, all five and %s",
			uplinkSources(k.fakeKernel), k.switchRulesHeld(), status.State, FallbackNotHolding)
	}
}

// A status that was read stays as it was, so a pass the sourced part ends reports the switch in one of its own
func TestEndedPassLeavesAStatusThatWasReadAlone(t *testing.T) {
	for _, end := range sourcedEnds {
		t.Run(end, func(t *testing.T) {
			r, k := endedHarness(t, end)
			read := r.Stats().Exit
			was := *read
			k.spoiled = "its set lan4 holds { }"
			if status := endPass(t, r); status.State != FallbackNotHolding {
				t.Errorf("the pass reads the switch %s, want %s", status.State, FallbackNotHolding)
			}
			if read.Fallback != was.Fallback || read.Fallback.State != FallbackHolding {
				t.Errorf("the status read ahead of the pass has the switch %+v now, want it as it was", read.Fallback)
			}
		})
	}
}
