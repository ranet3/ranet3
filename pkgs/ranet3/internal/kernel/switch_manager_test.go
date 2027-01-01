// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"syscall"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/schema"
)

// managedKernel is the fake whose switch one process at a time manages, this one unless elsewhere. It holds the switch's rules and
// lists them, and deletes the switch, only where this process manages it, as linux's platform does.
type managedKernel struct {
	*fakeKernel
	elsewhere bool
	// failClaim fails the claims of a process that asks for no switch, mends of them past the first spared, or each where mends is 0
	failClaim     error
	mends, spared int
	// failTake fails the claims of a process that asks for the switch, which then manages none
	failTake error
	// unmarks has the next delete find the switch without its mark and leave it
	unmarks bool
	// lost says an older version's chains stand in the switch's place. A write of the switch and a claim for none find them, and seen
	// says one has, from which on a claim for the switch finds them too. On linux only a process that holds the lock remembers them,
	// while seen is set for any.
	lost, seen bool
	// blurred has the look for the chains not tell that they are an older version's, as where they do not read or no socket owns the lock
	blurred bool
	// failLists fails that many of the next listings of the rules
	failLists int
	// reserved says a reload took the switch and no claim that asks for it has followed
	reserved bool
	managed  bool
	settled  int
	// unwatched counts the ends of the watch on the switch, which each delete is as well
	unwatched int
	// failDelRule fails the delete of each rule of the switch
	failDelRule error
	// hidden has another writer's rules stand ahead of the switch's, so no command deletes those
	hidden bool
	// turn runs once, as the next route goes
	turn func()
}

var errManagedElsewhere = errors.New("the test's other process manages the switch")

func (k *managedKernel) takeSwitch(bool) error {
	if k.elsewhere {
		return errManagedElsewhere
	}
	k.reserved = k.reserved || !k.managed
	k.managed = true
	return nil
}

func (k *managedKernel) claimSwitch(asked bool) (bool, error) {
	if asked {
		if k.failTake != nil {
			k.managed = false
			return false, k.failTake
		}
		err := k.takeSwitch(true)
		k.reserved = false
		k.seen = k.seen && k.lost
		k.managed = k.managed && !k.seen
		return err == nil && k.managed, nil
	}
	if err := k.failClaim; err != nil && k.spared > 0 {
		k.spared--
	} else if err != nil {
		if k.mends--; k.mends == 0 {
			k.failClaim = nil
		}
		return false, err
	}
	// a process without the lock takes it only where chains stand, and one that holds it for a reload manages the switch from here
	holds := k.managed || k.seen || k.fallback != nil
	k.seen, k.reserved = k.lost, false
	k.managed = holds && !k.elsewhere && !k.lost
	return k.managed, nil
}

var errLostMark = errors.New("the test's older version wrote the switch")

func (k *managedKernel) writeFallback(sets fallbackSets, remake bool) error {
	if k.lost {
		k.seen, k.managed = true, false
		return errLostMark
	}
	return k.fakeKernel.writeFallback(sets, remake)
}

func (k *managedKernel) switchReserved() bool { return k.reserved }

func (k *managedKernel) managesSwitch() bool { return k.managed && !k.reserved }

// ruleCommands stands for the commands that delete the switch's rules
const ruleCommands = "the test's commands delete the rules"

var errUnlisted = errors.New("the listing fails for the test")

// listFails is why the next listing of the rules fails, nil where it does not
func (k *managedKernel) listFails() error {
	if k.failLists > 0 {
		k.failLists--
		return errUnlisted
	}
	return k.failRules
}

func (k *managedKernel) standingSwitchRules() (rules, fix string, err error) {
	if err := k.listFails(); err != nil {
		return "", "", err
	}
	held := k.switchRulesHeld()
	switch {
	case len(held) == 0:
		return "", "", nil
	case k.hidden:
		return ruleNames(held), listRules, nil
	}
	return ruleNames(held), ruleCommands, nil
}

func (k *managedKernel) switchManagedElsewhere() bool { return k.elsewhere }

func (k *managedKernel) switchChains() (stand, older bool) {
	return k.fallback != nil, k.fallback != nil && k.lost && !k.blurred
}

func (k *managedKernel) DelRule(rule Rule) error {
	if err := k.failDelRule; err != nil && isSwitchRule(rule) {
		return err
	}
	return k.fakeKernel.DelRule(rule)
}

func (k *managedKernel) DelRoute(route Route) error {
	if turn := k.turn; turn != nil {
		k.turn = nil
		turn()
	}
	return k.fakeKernel.DelRoute(route)
}

func (k *managedKernel) settleSwitch() error {
	k.settled++
	k.managed = k.managesSwitch() && (k.fallback != nil || len(k.switchRulesHeld()) != 0)
	k.reserved = false
	return nil
}

func (k *managedKernel) unwatchFallback() error {
	k.unwatched++
	return nil
}

func (k *managedKernel) deleteFallback() error {
	k.unwatched++
	if managed, err := k.claimSwitch(false); err != nil || !managed {
		return err
	}
	if k.unmarks {
		k.lost, k.seen, k.managed = true, true, false
		return nil
	}
	return k.fakeKernel.deleteFallback()
}

func (k *managedKernel) Rules() ([]Rule, error) {
	if err := k.listFails(); err != nil {
		return nil, err
	}
	rules, err := k.fakeKernel.Rules()
	if !k.managesSwitch() {
		rules = slices.DeleteFunc(rules, isSwitchRule)
	}
	return rules, err
}

// standingSwitch is the switch's rules another process or an earlier run wrote
var standingSwitch = []Rule{
	{Family: FamilyIPv4, Priority: priorityOwnPastMesh, To: schema.MustPrefix("198.51.100.0/24"), Table: schema.TableMain},
	{Family: FamilyIPv4, Priority: priorityRefused, IIF: linuxLoopback, action: actionUnreachable},
	{Family: FamilyIPv6, Priority: priorityRefused, IIF: linuxLoopback, action: actionUnreachable},
}

// managedHarness is a reconciler of mode over a kernel that holds a switch and its rules, managed by another process where elsewhere
func managedHarness(t *testing.T, mode *ExitMode, elsewhere bool) (*Reconciler, *managedKernel) {
	t.Helper()
	network := &hostNetwork{state: exitPassHost("docker0")}
	tbl := Table{Addresses: prefixes(prefix("192.0.2.1/32"), prefix("3fff::1/128"))}.WithMode(mode).Normalized()
	rt := Runtime{Interface: "ranet3", Overlay: exitPassOverlay, Network: network.read, Sessions: func() int { return 1 }}
	k := &managedKernel{fakeKernel: newFakeKernel(t), elsewhere: elsewhere}
	k.fallback = &fallbackSets{}
	for _, rule := range standingSwitch {
		k.rules[rule] = true
	}
	return newReconciler(tbl, rt, tbl.Assigned(nil), netstack.NewRouteTable(), k), k
}

// passOf runs one turn of r's loop for its error alone
func passOf(r *Reconciler) error {
	_, err := r.reconcileTurn()
	return err
}

// stands is how many of standingSwitch the kernel holds
func (k *managedKernel) stands() (rules int) {
	for _, rule := range standingSwitch {
		if k.rules[rule] {
			rules++
		}
	}
	return rules
}

// The shapes derivedRules writes under fallback = "none" alone are the switch's, and a rule with anything beside them is not
func TestSwitchRulesAreTheExactShapesAlone(t *testing.T) {
	for _, rule := range standingSwitch {
		if !isSwitchRule(rule) {
			t.Errorf("%s is no rule of the switch, want it one", rule)
		}
	}
	marked, sourced, looked, unscoped, wider := standingSwitch[1], standingSwitch[0], standingSwitch[1], standingSwitch[1], standingSwitch[0]
	marked.FWMark = 1
	sourced.From = schema.MustPrefix("192.0.2.0/24")
	looked.action, looked.Table = 0, schema.TableMain
	unscoped.IIF = ""
	wider.To = schema.Prefix{}
	moved := standingSwitch[1]
	moved.Priority++
	for _, rule := range []Rule{marked, sourced, looked, unscoped, wider, moved} {
		if isSwitchRule(rule) {
			t.Errorf("%s is a rule of the switch, want it none", rule)
		}
	}
	for _, rule := range derivedRules(DefaultTable, exitPassOverlay, nil, exitView{}) {
		if isSwitchRule(rule) {
			t.Errorf("mode off derives %s, a rule of the switch", rule)
		}
	}
}

// Passes and the stop of a reconciler that asks for no switch delete one it manages with its rules, and leave whole one that another
// process manages
func TestReconcilerDeletesTheSwitchOnlyWhereItManagesIt(t *testing.T) {
	for name, elsewhere := range map[string]bool{"its own": false, "another process's": true} {
		t.Run(name, func(t *testing.T) {
			r, k := managedHarness(t, &ExitMode{Fallback: FallbackUplink}, elsewhere)
			check := func(when string) {
				t.Helper()
				if stands := k.stands(); (k.fallback != nil) != elsewhere || (stands == len(standingSwitch)) != elsewhere || !elsewhere && stands != 0 {
					t.Errorf("%s the switch stands %v with %d of its rules, want it whole %v", when, k.fallback != nil, stands, elsewhere)
				}
			}
			for range 3 {
				if err := passOf(r); err != nil {
					t.Fatal(err)
				}
				check("past a pass")
			}
			if err := r.withdraw(nil); err != nil {
				t.Fatal(err)
			}
			check("past the stop")
		})
	}
}

// A stop that finds the switch in the hands of another process says nothing of a kill switch it leaves, whatever ended it
func TestReconcilerStopNamesNoSwitchOfAnotherProcess(t *testing.T) {
	for _, cause := range []error{nil, errStopped, ErrMeshFailed, ErrStartRefused} {
		r, k := managedHarness(t, &ExitMode{Fallback: FallbackUplink}, true)
		said := logged(t)
		if err := r.withdraw(cause); err != nil {
			t.Errorf("the stop for %v: %v", cause, err)
		}
		if r.left != nil || strings.Contains(said.String(), "kill switch") {
			t.Errorf("the stop for %v answers that it leaves %v and logged\n%s\nwant no kill switch in either", cause, r.left, said)
		}
		if k.fallback == nil || k.stands() != len(standingSwitch) {
			t.Errorf("the stop for %v took the other process's switch", cause)
		}
	}
}

// The start of a node that is down finds the switch's rules without its chains. It deletes them where its exit asks for the switch, which
// it has taken by then, and leaves them otherwise, since no chain says who wrote them.
func TestStartOfANodeThatIsDownDeletesRulesWithoutChainsWhereItAsks(t *testing.T) {
	for _, c := range []struct {
		mode *ExitMode
		want int
	}{
		{&ExitMode{Fallback: FallbackNone, LAN: exitPassLAN}, 0},
		{&ExitMode{Fallback: FallbackUplink}, len(standingSwitch)},
	} {
		t.Run(string(c.mode.Fallback), func(t *testing.T) {
			r, k := managedHarness(t, c.mode, false)
			k.fallback = nil
			if r.table.writesFallback() {
				if err := k.takeSwitch(false); err != nil {
					t.Fatal(err)
				}
			}
			if err := r.setEnabled(false); err != nil {
				t.Fatal(err)
			}
			if err := r.withdraw(errStopped); err != nil {
				t.Fatal(err)
			}
			if stands := k.stands(); stands != c.want {
				t.Errorf("the start left %d of the %d rules, want %d", stands, len(standingSwitch), c.want)
			}
		})
	}
}

// A failure's stop under a capability that asks for the switch, which finds one it does not manage in its place, leaves it, answers that
// it may still stand, and never says that the switch is no longer asked for
func TestFailuresStopAnswersForASwitchItNoLongerManages(t *testing.T) {
	for _, cause := range []error{ErrMeshFailed, ErrStartRefused} {
		r, k := managedHarness(t, &ExitMode{Fallback: FallbackNone, LAN: exitPassLAN}, false)
		if err := passOf(r); err != nil || r.fallbackState == "" {
			t.Fatalf("the pass was answered %v with the switch %q, want a state", err, r.fallbackState)
		}
		k.elsewhere = true
		said := logged(t)
		if err := r.withdraw(cause); err != nil {
			t.Errorf("the stop for %v: %v", cause, err)
		}
		if r.left == nil || !strings.Contains(r.left.Error(), "does not manage may still stand, "+fakeTableForm.where) {
			t.Errorf("the stop for %v answers that it leaves %v, want a switch it does not manage", cause, r.left)
		}
		if strings.Contains(said.String(), "is no longer asked for") {
			t.Errorf("the stop for %v said the switch is no longer asked for under fallback = \"none\":\n%s", cause, said)
		}
		if k.fallback == nil {
			t.Errorf("the stop for %v deleted the switch it does not manage", cause)
		}
	}
}

// A stop that finds another process's switch as it begins leaves its chains with its rules, also where that process ends before the stop
// does, and so does the sweep behind it. It names the rules that stay with the commands that delete them, and a failure's stop answers
// that the switch may still stand.
func TestStopLeavesASwitchThatIsFreeAgainAsItEnds(t *testing.T) {
	for _, cause := range []error{nil, errStopped, ErrMeshFailed, ErrStartRefused} {
		r, k := managedHarness(t, &ExitMode{Fallback: FallbackNone, LAN: exitPassLAN}, false)
		if err := passOf(r); err != nil {
			t.Fatal(err)
		}
		k.elsewhere = true
		held := k.switchRulesHeld()
		k.turn = func() { k.elsewhere = false }
		said := logged(t)
		if err := r.withdraw(cause); err != nil {
			t.Errorf("the stop for %v: %v", cause, err)
		}
		if k.turn != nil {
			t.Fatalf("the stop for %v deleted no route", cause)
		}
		if k.unwatched == 0 {
			t.Errorf("the stop for %v goes on watching the switch it leaves", cause)
		}
		// a sweep of a node that is down
		if err := r.withdraw(errStopped); err != nil {
			t.Errorf("the sweep behind the stop for %v: %v", cause, err)
		}
		if got := k.switchRulesHeld(); k.fallback == nil || !slices.Equal(got, held) {
			t.Errorf("the stop for %v left the chains %v and the rules %v, want both with %v", cause, k.fallback != nil, got, held)
		}
		const names = "kernel is leaving the rules of a kill switch"
		if n := strings.Count(said.String(), names); n != 1 {
			t.Errorf("the stop for %v names the rules that stay %d times, want once:\n%s", cause, n, said)
		}
		// the next start keeps the host closed until it has the switch, so it stands ahead of the commands, which open the host
		_, ways, _ := strings.Cut(said.String(), names)
		for _, way := range []string{"start RANet3 again", "to open the host by hand", ruleCommands, fakeTableForm.fix} {
			_, behind, found := strings.Cut(ways, way)
			if !found {
				t.Errorf("the stop for %v does not give %q in its place:\n%s", cause, way, said)
			}
			ways = behind
		}
		_, leaves := StopLeaves(cause)
		if (r.left != nil) != leaves || leaves && !strings.Contains(r.left.Error(), "does not manage may still stand, "+fakeTableForm.where) {
			t.Errorf("the stop for %v answers that it leaves %v, want a switch it does not manage %v", cause, r.left, leaves)
		}
	}
}

// leavesAll fails t unless r's stop for cause is answered with the commands that delete the switch's rules it leaves, and changes no chain,
// rule or route
func leavesAll(t *testing.T, r *Reconciler, k *managedKernel, cause error) {
	t.Helper()
	rules, routes, chains := maps.Clone(k.rules), maps.Clone(k.routes), k.fallback
	if !slices.ContainsFunc(slices.Collect(maps.Keys(rules)), func(rule Rule) bool { return !isDownRule(rule) && !isSwitchRule(rule) }) || len(routes) == 0 {
		t.Fatalf("precondition: ahead of the stop for %v only down rules and the switch's stand, %v, or no route does", cause, rules)
	}
	err := r.withdraw(cause)
	if err == nil || !strings.Contains(err.Error(), "no process is known to manage any kill switch there, "+fakeTableForm.where) || !strings.Contains(err.Error(), ruleCommands) {
		t.Errorf("the stop for %v was answered %v, want the rules it leaves with the commands that delete them", cause, err)
	}
	if !maps.Equal(k.rules, rules) || !maps.Equal(k.routes, routes) || k.fallback != chains {
		t.Errorf("the stop for %v left the rules %v and the routes %v with the chains changed %v, want all as it stood, %v and %v",
			cause, k.rules, k.routes, k.fallback != chains, rules, routes)
	}
}

// A stop beside an older version's switch that stands in the place of this process's own leaves everything, whatever ended it, since
// without 5410 ahead of it a 5450 that stays would refuse the LAN. So does the sweep behind it, until the chains carry this version's mark
// again or are gone. The process still holds the lock then, so that sweep takes the switch and the rest away.
func TestStopBesideAnOlderVersionsSwitchLeavesAll(t *testing.T) {
	for name, turn := range map[string]func(*managedKernel){
		"whose mark is this version's again": func(k *managedKernel) { k.lost = false },
		"whose chains go":                    func(k *managedKernel) { k.fallback, k.lost = nil, false },
	} {
		for _, cause := range []error{nil, errStopped, ErrMeshFailed, ErrStartRefused} {
			t.Run(fmt.Sprintf("%s, stopped for %v", name, cause), func(t *testing.T) {
				r, k := managedHarness(t, &ExitMode{Fallback: FallbackNone, LAN: exitPassLAN}, false)
				if err := passOf(r); err != nil {
					t.Fatal(err)
				}
				k.lost = true
				leavesAll(t, r, k, cause)
				leavesAll(t, r, k, errStopped)
				turn(k)
				if err := r.withdraw(errStopped); err != nil {
					t.Errorf("the sweep that finds the switch this process's: %v", err)
				}
				if left := slices.DeleteFunc(slices.Collect(maps.Keys(k.rules)), isDownRule); k.fallback != nil || len(left) != 0 {
					t.Errorf("the sweep that finds the switch this process's left the chains %v and the rules %v, want neither", k.fallback != nil, left)
				}
			})
		}
	}
}

// One rule that the stop would take is enough for it to leave everything, of whatever priority and in one family alone. So is a listing
// that fails, also where the next one shows the rules.
func TestStopBesideAnOlderVersionsSwitchLeavesTheOneRuleLeft(t *testing.T) {
	harness := func() (*Reconciler, *managedKernel) {
		r, k := managedHarness(t, &ExitMode{Fallback: FallbackNone, LAN: exitPassLAN}, false)
		if err := passOf(r); err != nil {
			t.Fatal(err)
		}
		k.lost = true
		return r, k
	}
	_, whole := harness()
	for rule := range whole.rules {
		if isSwitchRule(rule) || isDownRule(rule) {
			continue
		}
		r, k := harness()
		maps.DeleteFunc(k.rules, func(other Rule, _ bool) bool { return other != rule && !isSwitchRule(other) })
		leavesAll(t, r, k, errStopped)
	}
	for n := 1; n <= 4; n++ {
		r, k := harness()
		k.failLists = n
		rules, routes, addresses := maps.Clone(k.rules), maps.Clone(k.routes), len(k.addrs)
		if err := r.withdraw(errStopped); err == nil || !strings.Contains(err.Error(), fakeTableForm.fix) {
			t.Errorf("the stop whose first %d listings fail was answered %v, want an error with the commands that delete the chains", n, err)
		}
		if !maps.Equal(k.rules, rules) || !maps.Equal(k.routes, routes) || len(k.addrs) != addresses || k.fallback == nil {
			t.Errorf("the stop whose first %d listings fail left the rules %v, the routes %v, %d addresses and the chains %v, want %v, %v, %d and the chains",
				n, k.rules, k.routes, len(k.addrs), k.fallback != nil, rules, routes, addresses)
		}
	}
}

// A stop that a sourced failure ends ahead of a switch this process does not manage never calls that switch its own: not another
// process's ahead of the first pass, nor an older version's that stands in the place of its own. The older one's ends the stop ahead of
// the sourced part, which would fail.
func TestStopThatASourcedFailureEndsCallsNoOtherSwitchItsOwn(t *testing.T) {
	for name, elsewhere := range map[string]bool{"another process's": true, "an older version's": false} {
		for _, cause := range []error{nil, errStopped, ErrMeshFailed, ErrStartRefused} {
			mode := &ExitMode{Fallback: FallbackNone, LAN: exitPassLAN}
			if elsewhere {
				mode = &ExitMode{Fallback: FallbackUplink}
			}
			r, k := managedHarness(t, mode, elsewhere)
			if !elsewhere {
				if err := passOf(r); err != nil {
					t.Fatal(err)
				}
				k.lost = true
			}
			// the fake has no sourced part, so the withdrawal ends there
			r.table.Sourced = &Sourced{To: prefixes(prefix("2001:db8:80::/48"))}
			said := logged(t)
			if !elsewhere {
				leavesAll(t, r, k, cause)
			} else if err := r.withdraw(cause); err == nil || !strings.Contains(err.Error(), "sourced withdrawal is unavailable") {
				t.Errorf("beside %s switch the stop for %v returned %v, want the sourced failure", name, cause, err)
			}
			if r.left != nil || strings.Contains(said.String(), "its kill switch") {
				t.Errorf("beside %s switch the stop for %v answers that it leaves %v and calls the switch its own:\n%s", name, cause, r.left, said)
			}
			if k.fallback == nil {
				t.Errorf("the stop for %v deleted %s switch", cause, name)
			}
		}
	}
}

// A stop that cannot read who manages the switch, and finds no rule of it, never calls that switch its own. Its answer names the switch
// first, with ways out that promise no takeover, and on the same line the sourced failure that ends the stop, where one does.
func TestStopThatCannotReadWhoManagesTheSwitchCallsItNobodys(t *testing.T) {
	unread := errors.New("the claim fails for the test")
	for _, sourced := range []bool{false, true} {
		for _, cause := range []error{nil, errStopped, ErrMeshFailed, ErrStartRefused} {
			r, k := managedHarness(t, &ExitMode{Fallback: FallbackNone, LAN: exitPassLAN}, false)
			if err := passOf(r); err != nil {
				t.Fatal(err)
			}
			for _, rule := range k.switchRulesHeld() {
				delete(k.rules, rule)
			}
			k.failClaim = unread
			wants := []string{unread.Error(), "start RANet3 again, which takes the switch over", "or says why it leaves it", "since no rule of it stands under protocol 155: " + fakeTableForm.fix}
			if sourced {
				// the fake has no sourced part, so the withdrawal ends there
				r.table.Sourced = &Sourced{To: prefixes(prefix("2001:db8:80::/48"))}
				wants = append(wants, "sourced withdrawal is unavailable")
			}
			said := logged(t)
			err := r.withdraw(cause)
			if err == nil {
				t.Fatalf("the stop for %v, sourced %v, was answered nothing", cause, sourced)
			}
			first, _, _ := strings.Cut(err.Error(), "\n")
			for _, want := range wants {
				if !strings.Contains(first, want) {
					t.Errorf("the stop for %v, sourced %v, was answered %q first, want it to hold %q", cause, sourced, first, want)
				}
			}
			if r.left != nil || strings.Contains(said.String(), "its kill switch") {
				t.Errorf("the stop for %v, sourced %v, answers that it leaves %v and calls the switch its own:\n%s", cause, sourced, r.left, said)
			}
			if k.fallback == nil {
				t.Errorf("the stop for %v, sourced %v, deleted the switch", cause, sourced)
			}
		}
	}
}

// turnedKernel is managedKernel with a sourced part that ends well, and turned runs on its way
type turnedKernel struct {
	*managedKernel
	turned func()
}

func (k turnedKernel) withdrawSourcedAdmission(*Reconciler) (bool, error) {
	k.turned()
	return true, nil
}

// A stop that cannot read who manages the switch does not know it to its end, also where the read works again behind the sourced part,
// so it leaves the chains and the switch's rules. A 5450 another writer has put there by then keeps every rule and route as well, since
// without the others it would refuse the LAN, and the answer gives the commands for it. One that stood before keeps the sourced part too.
func TestStopLooksForTheRulesOfAnUnreadSwitchAgain(t *testing.T) {
	unread := errors.New("the claim fails for the test")
	for _, c := range []struct {
		name        string
		stood, came bool
	}{{"a 5450 stood", true, false}, {"a 5450 came", false, true}, {"the read works again", false, false}} {
		t.Run(c.name, func(t *testing.T) {
			r, k := managedHarness(t, &ExitMode{Fallback: FallbackNone, LAN: exitPassLAN}, false)
			if err := passOf(r); err != nil {
				t.Fatal(err)
			}
			for _, rule := range k.switchRulesHeld() {
				delete(k.rules, rule)
			}
			if c.stood {
				k.rules[standingSwitch[1]] = true
			}
			route := Route{Destination: prefix("2001:db8:7::/48")}
			k.routes[route] = true
			k.failClaim = unread
			rules := maps.Clone(k.rules)
			r.use(turnedKernel{k, func() {
				if c.stood {
					t.Error("the stop withdrew the sourced part")
				}
				if c.came {
					k.rules[standingSwitch[1]] = true
				} else {
					k.failClaim = nil
				}
				rules = maps.Clone(k.rules)
			}})
			r.table.Sourced = &Sourced{To: prefixes(prefix("2001:db8:80::/48"))}
			err, whole := r.withdraw(errStopped), c.stood || c.came
			if !errors.Is(err, unread) || strings.Contains(err.Error(), ruleCommands) != whole {
				t.Errorf("the stop was answered %v, want %v and the commands for a rule %v", err, unread, whole)
			}
			if k.fallback == nil {
				t.Error("the stop deleted the switch")
			}
			if maps.Equal(k.rules, rules) != whole || k.routes[route] != whole {
				t.Errorf("the stop left the rules %v and the route %v, want all of %v and the route %v", k.rules, k.routes[route], rules, whole)
			}
		})
	}
}

// indebtedKernel is managedKernel with a sourced part that lets the rest of a stop follow with something left behind, and whose protection
// does not stand again
type indebtedKernel struct{ *managedKernel }

var (
	errSourcedDebt    = errors.New("the test's sourced part leaves something behind")
	errSourcedUnstood = errors.New("the test's sourced protection does not stand again")
)

func (indebtedKernel) withdrawSourcedAdmission(*Reconciler) (bool, error) {
	return true, errSourcedDebt
}

func (indebtedKernel) standSourced(*Reconciler, passNetwork) error { return errSourcedUnstood }

// The command shows the first line of an error alone, so a stop that cannot read who manages the switch names that first, ahead of what
// the sourced part left behind and of protection that does not stand again, and leaves neither of the two out
func TestStopNamesAnUnreadSwitchAheadOfItsSourcedErrors(t *testing.T) {
	unread := errors.New("the claim fails for the test")
	stop := func(r *Reconciler) error { return r.withdraw(errStopped) }
	for _, c := range []struct {
		name string
		// spared is how many looks at the switch read who manages it, and ruled is whether its rules stand
		spared int
		ruled  bool
		stop   func(*Reconciler) error
		behind error
	}{
		{"unread at the first look", 0, false, stop, errSourcedDebt},
		{"unread at the second look", 1, true, stop, errSourcedDebt},
		{"unread behind protection that does not stand", 0, true, func(r *Reconciler) error { return r.holdStopped(errStopped) }, errSourcedUnstood},
	} {
		t.Run(c.name, func(t *testing.T) {
			r, k := managedHarness(t, &ExitMode{Fallback: FallbackNone, LAN: exitPassLAN}, false)
			if err := passOf(r); err != nil {
				t.Fatal(err)
			}
			r.use(indebtedKernel{k})
			r.table.Sourced = &Sourced{To: prefixes(prefix("2001:db8:80::/48"))}
			for _, rule := range k.switchRulesHeld() {
				if !c.ruled {
					delete(k.rules, rule)
				}
			}
			k.failClaim, k.spared = unread, c.spared
			err := c.stop(r)
			if !errors.Is(err, unread) || !errors.Is(err, c.behind) {
				t.Fatalf("the stop was answered %v, want both %v and %v", err, unread, c.behind)
			}
			if first, _, _ := strings.Cut(err.Error(), "\n"); !strings.Contains(first, unread.Error()) {
				t.Errorf("the stop was answered %q first, want it to hold %q", first, unread)
			}
		})
	}
}

// A claim that fails leaves the switch and its rules, fails the pass, and is tried again by the next
func TestReconcilerTriesAFailedClaimAgain(t *testing.T) {
	r, k := managedHarness(t, &ExitMode{Fallback: FallbackUplink}, false)
	k.failClaim = errors.New("the claim fails for the test")
	if err := passOf(r); !errors.Is(err, k.failClaim) {
		t.Errorf("the pass whose claim fails returned %v, want the claim's error", err)
	}
	if k.fallback == nil || k.stands() != len(standingSwitch) {
		t.Error("the pass whose claim fails took the switch")
	}
	k.failClaim = nil
	if err := passOf(r); err != nil {
		t.Fatal(err)
	}
	if k.fallback != nil || k.stands() != 0 {
		t.Errorf("the next pass left the switch %v and %d of its rules, want neither", k.fallback != nil, k.stands())
	}
}

// A pass that asks for the switch and cannot take it says why, also where the chains read back as written, so nothing writes them and meets
// the same. It leaves the switch and its rules, and the next pass that takes the switch ends well.
func TestPassThatCannotTakeTheSwitchSaysWhy(t *testing.T) {
	r, k := managedHarness(t, &ExitMode{Fallback: FallbackNone, LAN: exitPassLAN}, false)
	if err := passOf(r); err != nil {
		t.Fatal(err)
	}
	rules, chains := maps.Clone(k.rules), k.fallback
	k.failTake = errors.New("the take fails for the test")
	if err := passOf(r); !errors.Is(err, k.failTake) {
		t.Errorf("the pass that cannot take the switch returned %v, want the take's error", err)
	}
	if !maps.Equal(k.rules, rules) || k.fallback != chains {
		t.Errorf("the pass that cannot take the switch left the rules %v and the chains changed %v, want %v and the chains as they stood", k.rules, k.fallback != chains, rules)
	}
	k.failTake = nil
	if err := passOf(r); err != nil || !k.managed || !maps.Equal(k.rules, rules) {
		t.Errorf("the next pass returned %v with the switch managed %v and the rules %v, want it managed with %v", err, k.managed, k.rules, rules)
	}
}

// A pass in mode off leaves 5405 and 5435, by which the host answers from its uplink's addresses, for as long as rules of a switch it
// leaves alone stand behind them, whose 5450 would refuse those answers. It deletes them once no such rule stands.
func TestPassWithoutExitLeavesTheUplinksSourcesAheadOfASwitchItLeaves(t *testing.T) {
	for name, leave := range map[string]func(*managedKernel){
		"an older version's switch":   func(k *managedKernel) { k.lost = true },
		"another process's switch":    func(k *managedKernel) { k.elsewhere = true },
		"the rules of a switch alone": func(k *managedKernel) { k.fallback = nil },
		"no switch":                   nil,
	} {
		t.Run(name, func(t *testing.T) {
			exit, before := managedHarness(t, &ExitMode{Fallback: FallbackNone, LAN: exitPassLAN}, false)
			if err := passOf(exit); err != nil {
				t.Fatal(err)
			}
			r, k := managedHarness(t, nil, false)
			sources := map[Rule]bool{}
			for rule := range before.rules {
				if isSourceRule(rule) {
					sources[rule], k.rules[rule] = true, true
				}
			}
			if len(sources) == 0 {
				t.Fatalf("precondition: a run under cap.exit wrote the rules %v, none at 5405 or 5435", before.rules)
			}
			passes := func(when string, want map[Rule]bool) {
				t.Helper()
				for range 3 {
					if err := passOf(r); err != nil {
						t.Fatal(err)
					}
				}
				left := maps.Clone(k.rules)
				maps.DeleteFunc(left, func(rule Rule, _ bool) bool { return !isSourceRule(rule) })
				if !maps.Equal(left, want) {
					t.Errorf("%s the rules at 5405 and 5435 are %v, want %v", when, left, want)
				}
			}
			gone := func() {
				k.fallback, k.lost, k.elsewhere = nil, false, false
				maps.DeleteFunc(k.rules, func(rule Rule, _ bool) bool { return isSwitchRule(rule) })
			}
			if leave != nil {
				leave(k)
				passes("beside the switch", sources)
				if stands := k.stands(); stands != len(standingSwitch) {
					t.Errorf("%d of the switch's rules stand, want all %d", stands, len(standingSwitch))
				}
			}
			gone()
			passes("with no switch", map[Rule]bool{})
		})
	}
}

// The chains go last, as at a stop, so a pass whose delete finds that the switch lost its mark leaves them behind rules that went under
// the claim ahead of them. The next pass leaves the rules the older version puts back.
func TestPassLeavesASwitchThatLosesItsMarkAheadOfItsDelete(t *testing.T) {
	r, k := managedHarness(t, &ExitMode{Fallback: FallbackUplink}, false)
	k.unmarks = true
	if err := passOf(r); err != nil {
		t.Fatal(err)
	}
	if k.fallback == nil || k.stands() != 0 {
		t.Errorf("the pass left the chains %v and %d of the switch's rules, want the chains alone", k.fallback != nil, k.stands())
	}
	for _, rule := range standingSwitch {
		k.rules[rule] = true
	}
	if err := passOf(r); err != nil {
		t.Fatal(err)
	}
	if k.fallback == nil || k.stands() != len(standingSwitch) {
		t.Errorf("the next pass left the switch %v and %d of its rules, want it whole with %d", k.fallback != nil, k.stands(), len(standingSwitch))
	}
}

// besideKernel is managedKernel beside an older version that runs already and knows nothing of who manages the switch. A pass of that
// version lists the rules, writes the chains and then adds each rule of the switch its listing lacked. One that fails ahead of its rules
// writes the chains alone.
type besideKernel struct {
	*managedKernel
	// whole is the switch's rules the older version derives
	whole []Rule
	// lists and writes number the calls of this process ahead of which the older version lists the rules and writes the chains, and lists
	// is 0 for a pass that never comes to its rules
	lists, writes int
	listed        []Rule
	// calls is each call of this process that looks who manages the switch, lists the rules, or reads or changes the chains or a rule at
	// 5450, the first numbered 1
	calls []string
}

func (k *besideKernel) call(kind string) {
	k.calls = append(k.calls, kind)
	k.older(len(k.calls))
}

// older runs what the older version does ahead of call n
func (k *besideKernel) older(n int) {
	if n == k.lists {
		k.listed = k.switchRulesHeld()
	}
	if n != k.writes {
		return
	}
	k.fallback, k.lost = &fallbackSets{}, true
	for _, rule := range k.whole {
		if k.lists != 0 && !slices.Contains(k.listed, rule) {
			k.rules[rule] = true
		}
	}
}

func (k *besideKernel) claimSwitch(asked bool) (bool, error) {
	if !asked {
		k.call("look")
	}
	return k.managedKernel.claimSwitch(asked)
}

func (k *besideKernel) Rules() ([]Rule, error) {
	k.call("list")
	return k.managedKernel.Rules()
}

func (k *besideKernel) AddRule(rule Rule) error {
	if rule.Priority == priorityRefused {
		k.call("add")
	}
	return k.managedKernel.AddRule(rule)
}

func (k *besideKernel) DelRule(rule Rule) error {
	if rule.Priority == priorityRefused {
		k.call("delete")
	}
	return k.managedKernel.DelRule(rule)
}

func (k *besideKernel) readFallback(sets fallbackSets) (fallbackRead, error) {
	k.call("read")
	return k.managedKernel.readFallback(sets)
}

func (k *besideKernel) writeFallback(sets fallbackSets, remake bool) error {
	k.call("write")
	return k.managedKernel.writeFallback(sets, remake)
}

func (k *besideKernel) deleteFallback() error {
	k.call("clear")
	return k.managedKernel.deleteFallback()
}

// refusals is how many rules at 5450 of whole the kernel holds
func (k *besideKernel) refusals() (rules int) {
	for _, rule := range k.whole {
		if rule.Priority == priorityRefused && k.rules[rule] {
			rules++
		}
	}
	return rules
}

// A pass that takes the switch away leaves an older version's chains without a refusal of the switch only where that version writes them
// behind the pass's last look and does not put that refusal back behind the pass's last delete of it. That holds as well where the pass
// keeps its own chains for a later one, while a reload is judged or a newer table waits. A reload refused behind such a pass adds none
// beside the older chains, and no pass deletes them.
func TestOlderChainsLackARefusalOnlyPastTheLastLook(t *testing.T) {
	logged(t)
	for name, how := range map[string]struct{ refused, waits bool }{
		"a pass that asks for no switch":    {},
		"a reload refused behind its pass":  {refused: true},
		"a pass behind which a table waits": {waits: true},
	} {
		t.Run(name, func(t *testing.T) {
			begin := func() (*Reconciler, *besideKernel) {
				r, k := managedHarness(t, &ExitMode{Fallback: FallbackNone, LAN: exitPassLAN}, false)
				if err := passOf(r); err != nil {
					t.Fatal(err)
				}
				beside := &besideKernel{managedKernel: k, whole: k.switchRulesHeld()}
				r.use(beside)
				return r, beside
			}
			// play is the pass and, where its chains stay, the next one, under the file before where that puts it back. It gives the calls of the
			// first
			play := func(r *Reconciler, k *besideKernel) (int, error) {
				before := r.table
				if how.refused {
					r.activeReload = make(chan error, 1)
				}
				r.table = before.WithMode(&ExitMode{Fallback: FallbackUplink}).Normalized()
				if how.waits {
					r.next.Store(&accepted{table: r.table})
				}
				err := passOf(r)
				first := len(k.calls)
				r.next.Store(nil)
				if how.refused {
					r.table = before
				}
				if how.refused || how.waits {
					err = errors.Join(err, passOf(r))
				}
				return first, err
			}
			r, k := begin()
			all := k.refusals()
			first, err := play(r, k)
			if err != nil {
				t.Fatal(err)
			}
			calls := k.calls
			if (how.refused || how.waits) && slices.Contains(calls[:first], "clear") {
				t.Fatalf("the first pass made the calls %q, want its own chains kept", calls[:first])
			}
			// ahead numbers the last call of kind among the first n, 0 where there is none
			ahead := func(n int, kind string) int {
				for n > 0 && calls[n-1] != kind {
					n--
				}
				return n
			}
			look, listed := ahead(max(slices.Index(calls, "delete"), 0), "look"), slices.Index(calls, "list")+1
			if all == 0 || listed == 0 || look <= listed {
				t.Fatalf("beside %d refusals the pass made the calls %q, want a look between its listing of the rules and its first delete", all, calls)
			}
			// behind each delete the pass lists the rules again, and deletes a refusal that is back by then
			deleted, relisted := ahead(first, "delete"), ahead(first, "list")
			// the pass of the file before puts the refusals back where its own look finds no older chains
			back := len(calls) + 1
			if how.refused {
				back = ahead(first+max(slices.Index(calls[first:], "add"), 0), "look")
				if back <= first {
					t.Fatalf("the pass of the file before made the calls %q, want a look ahead of the first refusal it adds", calls[first:])
				}
			}
			for writes := 1; writes <= len(calls)+1; writes++ {
				for lists := 0; lists <= writes; lists++ {
					r, k := begin()
					k.lists, k.writes = lists, writes
					// a pass beside an older version's chains can fail
					_, _ = play(r, k)
					if writes > len(calls) {
						k.older(writes)
					}
					added := lists > deleted && writes > relisted
					want := writes > look && writes <= back && !added
					if held := k.refusals(); (held < all) != want {
						t.Errorf("an older version that lists the rules ahead of call %d and writes the chains ahead of call %d of %q left %d of %d refusals, want fewer %v",
							lists, writes, calls, held, all, want)
					}
					if k.fallback == nil {
						t.Errorf("the chains an older version wrote ahead of call %d of %q are gone", writes, calls)
					}
				}
			}
		})
	}
}

// A pass that asks for no switch and fails ahead of its rules leaves the chains while a rule of the switch stands behind it or may, since a
// later start takes a switch by the mark of its chains alone, and does not report them deleted. Without such a rule the chains go at once,
// as on a kernel without policy rules, which never lists any.
func TestPassThatFailsAheadOfItsRulesLeavesTheChainsBesideThem(t *testing.T) {
	unlisted := errors.New("the listing fails for the test")
	for _, c := range []struct {
		name string
		// addrs and rules fail the listing of either
		addrs, rules error
		// unstood has the sourced protection fail
		unstood bool
		// unruled takes the switch's rules away ahead of the pass
		unruled bool
		// lives has this process make the next pass, in place of a start behind its end
		lives bool
		// mends has the failed pass take the switch away itself, as one the sourced part ends does where the rules list
		mends bool
	}{
		{name: "the addresses do not list", addrs: unlisted},
		{name: "the addresses do not list and this process lives", addrs: unlisted, lives: true},
		{name: "neither the addresses nor the rules list", addrs: unlisted, rules: unlisted},
		{name: "the addresses do not list and no rule stands", addrs: unlisted, unruled: true},
		{name: "the kernel has no policy rules", rules: syscall.EOPNOTSUPP, unruled: true},
		{name: "the sourced protection does not stand", unstood: true, mends: true},
		{name: "the sourced protection does not stand and no rule does", unstood: true, unruled: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			r, k := managedHarness(t, &ExitMode{Fallback: FallbackUplink}, false)
			uplink, want := r.table, len(standingSwitch)
			if c.unruled {
				want = 0
				for _, rule := range standingSwitch {
					delete(k.rules, rule)
				}
			}
			if c.unstood {
				r.use(indebtedKernel{k})
				r.table = uplink.WithMode(nil)
				r.table.Sourced = &Sourced{To: prefixes(prefix("2001:db8:80::/48"))}
			}
			k.failAddrs, k.failRules = c.addrs, c.rules
			report, err := r.reconcileTurn()
			if failure := cmp.Or(c.addrs, c.rules, errSourcedUnstood); !errors.Is(err, failure) {
				t.Fatalf("the pass was answered %v, want %v", err, failure)
			}
			gone := c.unruled || c.mends
			if c.mends {
				want = 0
			}
			if stands := k.stands(); (k.fallback != nil) == gone || stands != want {
				t.Errorf("the failed pass left the chains %v and %d of the switch's rules, want the chains %v and %d", k.fallback != nil, stands, !gone, want)
			}
			if deleted := report.Switch == ExitSwitchDeleted; deleted != gone {
				t.Errorf("the failed pass reports the switch %q, want it deleted %v", report.Switch, gone)
			}
			k.failAddrs, k.failRules = nil, nil
			next := r
			if !c.lives {
				// this process ends there without a stop, and the next start finds what stands
				k.managed = false
				next = newReconciler(uplink, r.rt, uplink.Assigned(nil), netstack.NewRouteTable(), k)
			}
			if err := passOf(next); err != nil {
				t.Fatal(err)
			}
			if k.fallback != nil || k.stands() != 0 {
				t.Errorf("the next pass left the chains %v and %d of the switch's rules, want neither", k.fallback != nil, k.stands())
			}
		})
	}
}

// A pass that asks for no switch and judged its rules leaves the chains too where the delete of a rule of the switch failed, since without
// them a start that finds the rule leaves it. Once the delete lands, the next pass takes both, that of a start behind this process's end
// too. Where another rule's write failed and no rule of the switch stands, the chains go at once.
func TestPassWithAFailedRuleWriteLeavesTheChainsBesideTheSwitchsRulesAlone(t *testing.T) {
	failure := errors.New("the write fails for the test")
	for _, c := range []struct {
		name string
		// stays is the priority of the rules of the switch that stand and do not delete, 0 for none and another rule that is not added
		stays uint32
		// lives has this process make the next pass, in place of a start behind its end
		lives bool
	}{
		{"a 5450 stays", priorityRefused, true},
		{"a 5450 stays and this process ends", priorityRefused, false},
		{"a 5445 stays", priorityOwnPastMesh, true},
		{"a 5445 stays and this process ends", priorityOwnPastMesh, false},
		{"another rule is missing", 0, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			r, k := managedHarness(t, &ExitMode{Fallback: FallbackUplink}, false)
			maps.DeleteFunc(k.rules, func(rule Rule, _ bool) bool { return rule.Priority != c.stays })
			stay := k.stands()
			if keeps := c.stays != 0; keeps != (stay != 0) {
				t.Fatalf("%d rules of the switch stand at %d", stay, c.stays)
			}
			if stay != 0 {
				k.failDelRule = failure
			} else {
				k.failAddRule = map[Rule]error{{Family: FamilyIPv4, Priority: priorityMain, Table: schema.TableMain, suppress: SuppressUpTo(0)}: failure}
			}
			report, err := r.reconcileTurn()
			if !errors.Is(err, failure) || !report.RulesJudged || report.RuleError == "" || k.stands() != stay {
				t.Fatalf("the pass was answered %v, with its rules judged %v and the error %q, and left %d of the switch's rules, want %v, judged and %d",
					err, report.RulesJudged, report.RuleError, k.stands(), failure, stay)
			}
			if kept := k.fallback != nil; kept != (stay != 0) || kept == (report.Switch == ExitSwitchDeleted) {
				t.Errorf("beside %d rules of the switch the pass left the chains %v and reports the switch %q, want them kept %v", stay, kept, report.Switch, stay != 0)
			}
			k.failDelRule, k.failAddRule = nil, nil
			next := r
			if !c.lives {
				// this process ends there without a stop, and the next start finds what stands
				k.managed = false
				next = newReconciler(r.table, r.rt, r.table.Assigned(nil), netstack.NewRouteTable(), k)
			}
			if err := passOf(next); err != nil {
				t.Fatal(err)
			}
			if k.fallback != nil || k.stands() != 0 {
				t.Errorf("the next pass left the chains %v and %d of the switch's rules, want neither", k.fallback != nil, k.stands())
			}
		})
	}
}

// switchRulesHeld is each rule of the switch the kernel holds, sorted by its text
func (k *managedKernel) switchRulesHeld() []Rule {
	k.mu.Lock()
	defer k.mu.Unlock()
	var held []Rule
	for rule := range k.rules {
		if isSwitchRule(rule) {
			held = append(held, rule)
		}
	}
	slices.SortFunc(held, func(a, b Rule) int { return strings.Compare(a.String(), b.String()) })
	return held
}

// A pass that asks for the switch and finds an older version's in its place changes none of the switch's rules: it adds none that is
// missing and deletes none its file no longer derives, whether it lists the rules or cannot, runs or starts out of the down set. Once
// the older switch is gone the next pass brings the rules to the file again.
func TestPassLeavesTheRulesOfASwitchThatLostItsMark(t *testing.T) {
	unlisted := errors.New("the listing of the rules fails for the test")
	for _, c := range []struct {
		name string
		// down stops the node ahead of the older version's write, and blind has no pass beside it list the rules
		down, blind bool
	}{
		{name: "a node that runs"},
		{name: "a node that runs and cannot list the rules", blind: true},
		{name: "a node brought up again", down: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			r, k := managedHarness(t, &ExitMode{Fallback: FallbackNone, LAN: exitPassLAN}, false)
			if err := passOf(r); err != nil {
				t.Fatal(err)
			}
			whole := k.switchRulesHeld()
			if len(whole) == 0 {
				t.Fatal("the first pass wrote no rule of the switch")
			}
			if c.down {
				if err := r.withdraw(errStopped); err != nil {
					t.Fatal(err)
				}
			}
			// another writer deletes a refusal, and a rule stands that the file does not derive
			missing := Rule{Family: FamilyIPv6, Priority: priorityRefused, IIF: linuxLoopback, action: actionUnreachable}
			stale := Rule{Family: FamilyIPv4, Priority: priorityOwnPastMesh, To: schema.MustPrefix("198.18.0.0/24"), Table: schema.TableMain}
			delete(k.rules, missing)
			k.rules[stale] = true
			k.fallback, k.lost, k.spoiled = &fallbackSets{}, true, "its lines are an older version's"
			if c.blind {
				k.failRules = unlisted
			}
			want := k.switchRulesHeld()
			for n := 1; n <= 3; n++ {
				if err := passOf(r); !errors.Is(err, errLostMark) {
					t.Errorf("pass %d beside the older switch was answered %v, want %v", n, err, errLostMark)
				}
				if got := k.switchRulesHeld(); !slices.Equal(got, want) {
					t.Errorf("pass %d beside the older switch left the rules %v, want %v", n, got, want)
				}
				owed := strings.Join(r.routePass.Owed, " ")
				if r.fallbackState != FallbackNotHolding || strings.Contains(owed, "5450") || strings.Contains(owed, "5445") {
					t.Errorf("pass %d reports the switch %q and owes %q, want it not holding and none of its rules owed", n, r.fallbackState, r.routePass.Owed)
				}
			}
			k.fallback, k.lost, k.spoiled, k.failRules = nil, false, "", nil
			for range 2 {
				if err := passOf(r); err != nil {
					t.Fatal(err)
				}
			}
			if got := k.switchRulesHeld(); !slices.Equal(got, whole) {
				t.Errorf("once the older switch is gone the rules are %v, want %v", got, whole)
			}
		})
	}
}

// A pass that read its switch back as written reads the mark again ahead of the switch's rules. Where that read fails, or finds an older
// version's chains, the pass fails, changes none of those rules, also behind a delete that has it list the rules again, and moves no
// route. The next pass that finds the switch its own brings the rules to the file.
func TestPassReadsTheMarkAgainAheadOfTheSwitchsRules(t *testing.T) {
	unread := errors.New("the read of the mark fails for the test")
	for name, turn := range map[string]func(*managedKernel){
		"the read fails":                  func(k *managedKernel) { k.failClaim = unread },
		"an older version's chains stand": func(k *managedKernel) { k.lost = true },
	} {
		t.Run(name, func(t *testing.T) {
			r, k := managedHarness(t, &ExitMode{Fallback: FallbackNone, LAN: exitPassLAN}, false)
			if err := passOf(r); err != nil {
				t.Fatal(err)
			}
			whole, writes := k.switchRulesHeld(), k.fallbackWrites
			missing := Rule{Family: FamilyIPv6, Priority: priorityRefused, IIF: linuxLoopback, action: actionUnreachable}
			stale := Rule{Family: FamilyIPv4, Priority: priorityOwnPastMesh, To: schema.MustPrefix("198.18.0.0/24"), Table: schema.TableMain}
			other := Rule{Family: FamilyIPv4, Priority: priorityOverlay, To: schema.MustPrefix("198.18.1.0/24"), Table: DefaultTable}
			delete(k.rules, missing)
			k.rules[stale], k.rules[other] = true, true
			want := k.switchRulesHeld()
			turn(k)
			err := passOf(r)
			if err == nil || !strings.Contains(err.Error(), "leave the kill switch's rules as they are") || !strings.Contains(err.Error(), "leave routes unchanged") {
				t.Errorf("the pass was answered %v, want that it leaves the switch's rules and the routes", err)
			}
			if got := k.switchRulesHeld(); !slices.Equal(got, want) || k.rules[other] {
				t.Errorf("the pass left the switch's rules %v and the stale rule of the mesh %v, want %v and none", got, k.rules[other], want)
			}
			k.failClaim, k.lost = nil, false
			if err := passOf(r); err != nil {
				t.Fatal(err)
			}
			if got := k.switchRulesHeld(); !slices.Equal(got, whole) || k.fallbackWrites != writes {
				t.Errorf("the next pass left the rules %v after %d writes of the switch, want %v after %d", got, k.fallbackWrites, whole, writes)
			}
		})
	}
}

// Whichever read of the mark fails in a pass that asks for no switch, that pass keeps the chains beside a rule of the switch that stands,
// the next one deletes what it left, the rules too, and the switch is let go
func TestPassPastAFailedReadOfTheMarkTakesTheWholeSwitch(t *testing.T) {
	uplink, unread := &ExitMode{Fallback: FallbackUplink}, errors.New("the read of the mark fails for the test")
	for name, begin := range map[string]func(*testing.T) (*Reconciler, *managedKernel){
		"the first pass of a start": func(t *testing.T) (*Reconciler, *managedKernel) { return managedHarness(t, uplink, false) },
		"the first pass of a start out of the down set": func(t *testing.T) (*Reconciler, *managedKernel) {
			r, k := managedHarness(t, uplink, false)
			for _, rule := range r.downSet() {
				k.rules[rule] = true
			}
			return r, k
		},
		"the pass of a reload": func(t *testing.T) (*Reconciler, *managedKernel) {
			r, k := managedHarness(t, &ExitMode{Fallback: FallbackNone, LAN: exitPassLAN}, false)
			if err := passOf(r); err != nil {
				t.Fatal(err)
			}
			r.table = r.table.WithMode(uplink).Normalized()
			return r, k
		},
	} {
		t.Run(name, func(t *testing.T) {
			for n := 1; ; n++ {
				r, k := begin(t)
				k.failClaim, k.mends, k.spared = unread, 1, n-1
				_ = passOf(r)
				r.letSwitchGo()
				if k.failClaim != nil {
					if n < 4 {
						t.Errorf("the pass read the mark %d times, want it read ahead of the rules as well", n-1)
					}
					break
				}
				if left := k.switchRulesHeld(); len(left) != 0 && k.fallback == nil {
					t.Errorf("the pass whose read %d failed deleted the chains beside the rules %v, want the chains kept", n, left)
				}
				if err := passOf(r); err != nil {
					t.Errorf("the pass past the one whose read %d failed: %v", n, err)
				}
				r.letSwitchGo()
				if k.fallback != nil || len(k.switchRulesHeld()) != 0 || k.managed {
					t.Errorf("past the failed read %d the next pass left the switch %v with the rules %v and the lock held %v, want none", n, k.fallback != nil, k.switchRulesHeld(), k.managed)
				}
			}
		})
	}
}

// A stop that cannot read who manages the switch deletes neither its chains nor its rules, fails, and names what stands with the
// commands that take it away. Where a rule of the switch stands, or the rules do not list, it leaves every other rule, route and address
// too, and otherwise it takes those. The next stop whose claim is answered takes everything.
func TestStopThatCannotReadWhoManagesTheSwitchLeavesItWhole(t *testing.T) {
	unread, unlisted := errors.New("the claim fails for the test"), errors.New("the listing of the rules fails for the test")
	for _, c := range []struct {
		name string
		// alone has the switch's chains stand without a rule of the switch's, and blind has the rules not list
		alone, blind bool
	}{
		{name: "with its rules"},
		{name: "with rules that do not list", blind: true},
		{name: "without its rules", alone: true},
	} {
		for _, cause := range []error{nil, errStopped, ErrMeshFailed} {
			r, k := managedHarness(t, &ExitMode{Fallback: FallbackNone, LAN: exitPassLAN}, false)
			if err := passOf(r); err != nil {
				t.Fatal(err)
			}
			if c.alone {
				for _, rule := range k.switchRulesHeld() {
					delete(k.rules, rule)
				}
			}
			if c.blind {
				k.failRules = unlisted
			}
			k.failClaim = unread
			rules, routes, addresses := maps.Clone(k.rules), len(k.routes), len(k.addrs)
			err := r.withdraw(cause)
			if !errors.Is(err, unread) || !strings.Contains(err.Error(), fakeTableForm.where) || !strings.Contains(err.Error(), fakeTableForm.fix) {
				t.Errorf("%s: the stop for %v was answered %v, want the claim's error with the chains and the commands that delete them", c.name, cause, err)
			}
			if k.fallback == nil {
				t.Errorf("%s: the stop for %v deleted the switch's chains", c.name, cause)
			}
			switch {
			case c.alone:
				if len(k.routes) != 0 || slices.ContainsFunc(slices.Collect(maps.Keys(k.rules)), func(rule Rule) bool { return !isDownRule(rule) }) {
					t.Errorf("%s: the stop for %v left %d routes and the rules %v, want none but the down set", c.name, cause, len(k.routes), k.rules)
				}
			case !maps.Equal(k.rules, rules) || len(k.routes) != routes || len(k.addrs) != addresses:
				t.Errorf("%s: the stop for %v left the rules %v, %d routes and %d addresses, want %v, %d and %d", c.name, cause, k.rules, len(k.routes), len(k.addrs), rules, routes, addresses)
			case !c.blind && (!strings.Contains(err.Error(), "priority 5450") || !strings.Contains(err.Error(), ruleCommands)):
				t.Errorf("%s: the stop for %v was answered %v, want the switch's rules in it and the commands that delete them", c.name, cause, err)
			}
			k.failClaim, k.failRules = nil, nil
			if err := r.withdraw(nil); err != nil {
				t.Errorf("%s: the stop past the one for %v: %v", c.name, cause, err)
			}
			if k.fallback != nil || len(k.switchRulesHeld()) != 0 || len(k.routes) != 0 {
				t.Errorf("%s: the stop past the one for %v left the switch %v, its rules %v and %d routes, want none", c.name, cause, k.fallback != nil, k.switchRulesHeld(), len(k.routes))
			}
		}
	}
}

// Beside a node that is down and still holds the switch, an older version's chains and rules stay through each withdrawal and the stop,
// and the log names the rules
func TestDownNodeLeavesAnOlderVersionsSwitch(t *testing.T) {
	r, k := managedHarness(t, &ExitMode{Fallback: FallbackNone, LAN: exitPassLAN}, false)
	if err := errors.Join(passOf(r), r.withdraw(errStopped)); err != nil {
		t.Fatal(err)
	}
	if k.fallback != nil || len(k.switchRulesHeld()) != 0 || !k.managed {
		t.Fatalf("the down left the switch %v, its rules %v and the lock held %v, want the lock alone", k.fallback != nil, k.switchRulesHeld(), k.managed)
	}
	k.fallback, k.lost = &fallbackSets{}, true
	for _, rule := range standingSwitch {
		k.rules[rule] = true
	}
	said := logged(t)
	for n, cause := range []error{errStopped, errStopped, nil} {
		if err := r.withdraw(cause); err != nil {
			t.Error(err)
		}
		if k.fallback == nil || k.stands() != len(standingSwitch) {
			t.Errorf("withdrawal %d left the older version's switch %v and %d of its rules, want it whole with %d", n+1, k.fallback != nil, k.stands(), len(standingSwitch))
		}
	}
	if !strings.Contains(said.String(), "kernel is leaving the rules of a kill switch") {
		t.Errorf("the log does not name the rules that stay:\n%s", said)
	}
}

// Each stop that leaves a rule of the switch and withdraws the rest says so once with the commands that delete it, behind them those for
// the chains where any stands, and how to find the rules where they do not list. A retry of a stop over the control socket does not say it
// again, the daemon's own stop behind it does, and a stop that leaves no such rule says nothing of any.
func TestStopNamesTheSwitchsRulesItLeaves(t *testing.T) {
	const left, unlisted = "kernel is leaving the rules of a kill switch", "kernel could not list the rules of a kill switch"
	const find = "read ip rule and ip -6 rule whole first, since a delete takes the first rule it matches, and stop where another rule of the same priority and " +
		"protocol stands ahead of one of these: delete each at 5450 that reads from all iif LINK unreachable proto 155, and then each at 5445 that " +
		"reads from all to PREFIX lookup main proto 155, and no other rule"
	for _, c := range []struct {
		name  string
		leave func(*managedKernel)
		// says is the warning's text and ways its commands, and chains has those for the chains come behind them
		says, ways string
		chains     bool
	}{
		{name: "none", leave: func(*managedKernel) {}},
		{name: "another process's chains, which ends", leave: func(k *managedKernel) {
			k.elsewhere, k.turn = true, func() { k.elsewhere = false }
		}, says: left, ways: ruleCommands, chains: true},
		{name: "a rule that stays", leave: func(k *managedKernel) { k.failDelRule = errors.New("the delete fails for the test") }, says: left, ways: ruleCommands},
		{name: "rules that do not list", leave: func(k *managedKernel) { k.failRules = errors.New("the listing fails for the test") }, says: unlisted, ways: find},
	} {
		t.Run(c.name, func(t *testing.T) {
			r, k := managedHarness(t, &ExitMode{Fallback: FallbackNone, LAN: exitPassLAN}, false)
			if err := passOf(r); err != nil {
				t.Fatal(err)
			}
			c.leave(k)
			said := logged(t)
			names := func(when string, want int) {
				t.Helper()
				if c.says == "" {
					want = 0
				}
				if got := strings.Count(said.String(), left) + strings.Count(said.String(), unlisted); got != want {
					t.Errorf("%s the log names the switch's rules %d times, want %d:\n%s", when, got, want, said)
				}
			}
			for range 2 {
				_ = r.withdraw(errStopped)
			}
			names("past a stop over the control socket and its retry", 1)
			for line := range strings.Lines(said.String()) {
				if !strings.Contains(line, left) && !strings.Contains(line, unlisted) {
					continue
				}
				ways, chains := strings.Index(line, c.ways), strings.Index(line, fakeTableForm.fix)
				if !strings.Contains(line, c.says) || ways < 0 || chains >= 0 != c.chains || c.chains && chains < ways {
					t.Errorf("the stop said\n%s\nwant %q with %q, and the commands for the chains behind it %v", line, c.says, c.ways, c.chains)
				}
			}
			_ = r.withdraw(nil)
			names("past the daemon's own stop", 2)
		})
	}
}

// A node that is down and let the switch go for a reload that asks for none leaves the switch another process left since, and its stop
// names the rules
func TestStopNamesTheRulesOfASwitchLeftSinceItLetItsOwnGo(t *testing.T) {
	r, k := managedHarness(t, &ExitMode{Fallback: FallbackNone, LAN: exitPassLAN}, false)
	if err := errors.Join(passOf(r), r.withdraw(errStopped)); err != nil {
		t.Fatal(err)
	}
	r.table = r.table.WithMode(&ExitMode{Fallback: FallbackUplink}).Normalized()
	if r.letSwitchGo(); k.managed {
		t.Fatal("the node that is down holds the switch past the reload that asks for none")
	}
	k.fallback = &fallbackSets{}
	for _, rule := range standingSwitch {
		k.rules[rule] = true
	}
	said := logged(t)
	if err := r.withdraw(nil); err != nil {
		t.Error(err)
	}
	if k.fallback == nil || k.stands() != len(standingSwitch) {
		t.Errorf("the stop left the other process's switch %v and %d of its rules, want it whole with %d", k.fallback != nil, k.stands(), len(standingSwitch))
	}
	if n := strings.Count(said.String(), "kernel is leaving the rules of a kill switch"); n != 1 {
		t.Errorf("the stop named the rules it leaves %d times, want once:\n%s", n, said)
	}
}

// A stop right behind the pass that deleted the switch and let it go leaves every rule and route beside a switch another process left since,
// as a stop past a later pass does, and names that switch's rules
func TestStopBehindThePassThatLetTheSwitchGoLeavesOneLeftSince(t *testing.T) {
	for _, cause := range []error{nil, errStopped, ErrMeshFailed, ErrStartRefused} {
		r, k := managedHarness(t, &ExitMode{Fallback: FallbackUplink}, false)
		if err := passOf(r); err != nil {
			t.Fatal(err)
		}
		if r.letSwitchGo(); k.managed || k.fallback != nil || k.stands() != 0 {
			t.Fatalf("setup: the pass left the switch %v with %d of its rules and the lock held %v, want none", k.fallback != nil, k.stands(), k.managed)
		}
		k.fallback = &fallbackSets{}
		for _, rule := range standingSwitch {
			k.rules[rule] = true
		}
		rules, routes := maps.Clone(k.rules), maps.Clone(k.routes)
		if !uplinkSources(k.fakeKernel) || len(routes) == 0 {
			t.Fatalf("setup: the pass left %d routes and the rules\n%v\nwant a route and 5405 and 5435", len(routes), rules)
		}
		if err := r.withdraw(cause); err == nil || !strings.Contains(err.Error(), "priority 5450") || !strings.Contains(err.Error(), ruleCommands) {
			t.Errorf("the stop for %v was answered %v, want the switch's rules in it and the commands that delete them", cause, err)
		}
		if k.fallback == nil || !maps.Equal(k.rules, rules) || !maps.Equal(k.routes, routes) {
			t.Errorf("the stop for %v left the chains %v, %d routes and the rules\n%v\nwant the chains, %d routes and\n%v", cause, k.fallback != nil, len(k.routes), k.rules, len(routes), rules)
		}
	}
}

// A stopped pass that leaves everything counts the pairs of the down set its listing shows, and where the rules do not list it says the
// count is not known rather than 0. The next one that lists them counts them.
func TestStopThatLeavesEverythingCountsByItsListingAlone(t *testing.T) {
	unread, unlisted := errors.New("the claim fails for the test"), errors.New("the listing of the rules fails for the test")
	stray := Rule{Family: FamilyIPv4, Priority: priorityOverlay, To: schema.MustPrefix("198.18.1.0/24"), Table: DefaultTable}
	for _, c := range []struct {
		name string
		// never has the node find no switch, and asks has the file go on asking for one
		never, asks bool
		// unread has the claim fail, blind has the rules not list, and left has another process's switch stand beside a rule of the mesh
		unread, blind, left bool
	}{
		{name: "a node that let its switch go, with rules that do not list", blind: true},
		{name: "a node that never had one, with rules that do not list", never: true, blind: true},
		{name: "a claim that fails, with rules that do not list", asks: true, unread: true, blind: true},
		{name: "a claim that fails beside another process's switch", asks: true, unread: true, left: true},
		{name: "a node that let its switch go, beside another process's", left: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			uplink := &ExitMode{Fallback: FallbackUplink}
			mode := &ExitMode{Fallback: FallbackNone, LAN: exitPassLAN}
			if c.never {
				mode = uplink
			}
			r, k := managedHarness(t, mode, false)
			if c.never {
				k.fallback = nil
				maps.DeleteFunc(k.rules, func(rule Rule, _ bool) bool { return isSwitchRule(rule) })
			}
			if err := errors.Join(passOf(r), r.withdraw(errStopped)); err != nil {
				t.Fatal(err)
			}
			if !c.asks {
				r.table = r.table.WithMode(uplink).Normalized()
				r.letSwitchGo()
			}
			pairs := r.routePass.Held
			if pairs == 0 || r.routePass.HeldUnknown || k.managed != c.asks {
				t.Fatalf("setup: the down counted %d held, unknown %v, with the lock held %v, want the down set counted and the lock held %v", pairs, r.routePass.HeldUnknown, k.managed, c.asks)
			}
			if c.left {
				k.fallback, k.rules[stray] = &fallbackSets{}, true
				for _, rule := range standingSwitch {
					k.rules[rule] = true
				}
			}
			if c.unread {
				k.failClaim = unread
			}
			if c.blind {
				k.failRules = unlisted
			}
			want, rules := pairs, maps.Clone(k.rules)
			if c.blind {
				want = 0
			}
			// as the loop begins each stopped pass
			r.routePass = Stats{Stopped: true}
			if err := r.withdraw(errStopped); err == nil || !maps.Equal(k.rules, rules) {
				t.Errorf("the stopped pass was answered %v and left the rules\n%v\nwant an error and\n%v", err, k.rules, rules)
			}
			if r.routePass.Held != want || r.routePass.HeldUnknown != c.blind {
				t.Errorf("the stopped pass counted %d held, unknown %v, want %d and %v", r.routePass.Held, r.routePass.HeldUnknown, want, c.blind)
			}
			if c.left {
				return
			}
			k.failClaim, k.failRules, r.routePass = nil, nil, Stats{Stopped: true}
			if err := r.withdraw(errStopped); err != nil || r.routePass.Held != pairs || r.routePass.HeldUnknown {
				t.Errorf("the next stopped pass was answered %v and counted %d held, unknown %v, want %d", err, r.routePass.Held, r.routePass.HeldUnknown, pairs)
			}
		})
	}
}

// A stop asks more than once who manages the switch, so one that is answered at its last try takes everything
func TestStopAsksAgainWhoManagesTheSwitch(t *testing.T) {
	r, k := managedHarness(t, &ExitMode{Fallback: FallbackNone, LAN: exitPassLAN}, false)
	if err := passOf(r); err != nil {
		t.Fatal(err)
	}
	k.failClaim, k.mends = errors.New("the claim fails for the test"), stopClaims-1
	if err := r.withdraw(nil); err != nil {
		t.Error(err)
	}
	if k.fallback != nil || len(k.switchRulesHeld()) != 0 {
		t.Errorf("the stop left the switch %v and its rules %v, want neither", k.fallback != nil, k.switchRulesHeld())
	}
}

// A reload that starts to ask for the switch is refused where another process manages it, and hands the loop nothing. Where the
// switch is free it is taken before the reload is answered.
func TestReloadThatAsksForTheSwitchTakesItFirst(t *testing.T) {
	for name, elsewhere := range map[string]bool{"free": false, "another process's": true} {
		t.Run(name, func(t *testing.T) {
			r, k := managedHarness(t, &ExitMode{Fallback: FallbackUplink}, elsewhere)
			asks := r.Table().WithMode(&ExitMode{Fallback: FallbackNone, LAN: exitPassLAN})
			_, err := r.SetTable(asks, exitPassOverlay, nil)
			if errors.Is(err, errManagedElsewhere) != elsewhere || !elsewhere && err != nil {
				t.Errorf("the reload was answered %v, want it refused %v", err, elsewhere)
			}
			if handed := r.next.Load() != nil; handed == elsewhere || k.managed == elsewhere {
				t.Errorf("the reload is handed to the loop %v with the switch taken %v, want both %v", handed, k.managed, !elsewhere)
			}
		})
	}
}

// runWhileDown is downRun, and fails t where the loop ends with an error
func runWhileDown(t *testing.T, r *Reconciler, ended bool) {
	t.Helper()
	if err := downRun(r, ended); err != nil {
		t.Error(err)
	}
}

// downRun runs r's loop on a node that is down, through its first withdrawal or, where ended, not even to it, and through its stop, whose
// answer it returns
func downRun(r *Reconciler, ended bool) error {
	r.enabled.Store(false)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if ended {
		cancel()
	}
	stopped := make(chan error, 1)
	go func() { stopped <- r.Run(ctx) }()
	if !ended {
		<-r.FirstPass()
	}
	cancel()
	return <-stopped
}

// reloadThatWaits is a node that asked for no switch and found none, with a reload that asks for one handed over beside the switch a
// process that ended left
func reloadThatWaits(t *testing.T) (*Reconciler, *managedKernel) {
	t.Helper()
	r, k := managedHarness(t, &ExitMode{Fallback: FallbackUplink}, false)
	k.fallback = nil
	clear(k.rules)
	if err := passOf(r); err != nil {
		t.Fatal(err)
	}
	r.letSwitchGo()
	k.fallback = &fallbackSets{}
	for _, rule := range standingSwitch {
		k.rules[rule] = true
	}
	if _, err := r.SetTable(r.Table().WithMode(&ExitMode{Fallback: FallbackNone, LAN: exitPassLAN}), exitPassOverlay, nil); err != nil {
		t.Fatal(err)
	}
	return r, k
}

// A down that comes between a reload's adoption and its first pass deletes the switch the reload took from a process that ended, and its
// rules, as the start of a node that is down does
func TestDownAheadOfAReloadsPassTakesItsSwitchAway(t *testing.T) {
	r, k := reloadThatWaits(t)
	if !r.adopt() || !k.reserved {
		t.Fatalf("the reload is adopted with the lock waiting for its pass %v, want it waiting", k.reserved)
	}
	runWhileDown(t, r, false)
	if k.fallback != nil || len(k.switchRulesHeld()) != 0 {
		t.Errorf("past the down the switch stands %v with the rules %v, want neither", k.fallback != nil, k.switchRulesHeld())
	}
}

// A reload the loop of a node that is down takes up only as it ends takes over no switch, so the one of a process that ended stays whole,
// and with it everything the node holds
func TestReloadTakenUpAsTheLoopEndsLeavesTheSwitchWhole(t *testing.T) {
	r, k := reloadThatWaits(t)
	rules, routes := maps.Clone(k.rules), maps.Clone(k.routes)
	if err := downRun(r, true); err == nil || !strings.Contains(err.Error(), ruleCommands) {
		t.Errorf("the loop ended with %v, want the rules it leaves with the commands that delete them", err)
	}
	for rule := range rules {
		if !k.rules[rule] {
			t.Errorf("the loop's end deleted the rule %s, want none deleted ahead of a 5450 that stays", rule)
		}
	}
	if !maps.Equal(k.routes, routes) {
		t.Errorf("the loop's end left the routes %v, want %v", k.routes, routes)
	}
	if r.next.Load() != nil || !r.table.writesFallback() {
		t.Fatal("the loop ended without the reload")
	}
	if k.fallback == nil || k.stands() != len(standingSwitch) {
		t.Errorf("past the loop's end the switch stands %v with %d of its rules, want it whole with %d", k.fallback != nil, k.stands(), len(standingSwitch))
	}
}

// Beside a node that is down, an older version's rules stay while its chains are gone, as between another writer's flush of the tables
// and that version's next write
func TestDownNodeLeavesAnOlderVersionsRulesWhileItsChainsAreGone(t *testing.T) {
	r, k := managedHarness(t, &ExitMode{Fallback: FallbackNone, LAN: exitPassLAN}, false)
	if err := errors.Join(passOf(r), r.withdraw(errStopped)); err != nil {
		t.Fatal(err)
	}
	k.fallback, k.lost = &fallbackSets{}, true
	for _, rule := range standingSwitch {
		k.rules[rule] = true
	}
	if err := r.withdraw(errStopped); err != nil || k.managed {
		t.Fatalf("beside the older version's chains the withdrawal was answered %v with the switch managed %v, want it left", err, k.managed)
	}
	k.fallback, k.lost = nil, false
	runWhileDown(t, r, false)
	if k.stands() != len(standingSwitch) {
		t.Errorf("while its chains are gone the node that is down left %d of the older version's rules, want %d", k.stands(), len(standingSwitch))
	}
}

// A pass that asks for the switch and fails, its write of the switch too, has taken over the one that stands, so the next pass that asks
// for none deletes it with its rules
func TestSwitchTakenOverByAFailedPassIsDeletedOnceNothingAsksForIt(t *testing.T) {
	r, k := managedHarness(t, &ExitMode{Fallback: FallbackUplink}, false)
	if err := passOf(r); err != nil || k.fallback != nil {
		t.Fatalf("the first pass was answered %v and left the switch %v, want it deleted", err, k.fallback != nil)
	}
	k.fallback = &fallbackSets{}
	for _, rule := range standingSwitch {
		k.rules[rule] = true
	}
	none := r.table
	r.table = r.table.WithMode(&ExitMode{Fallback: FallbackNone, LAN: exitPassLAN}).Normalized()
	k.failAddrs, k.failWrite = errors.New("the listing of the addresses fails for the test"), errors.New("the write of the switch fails for the test")
	if err := passOf(r); !errors.Is(err, k.failAddrs) || !errors.Is(err, k.failWrite) || k.fallback == nil || k.fallbackWrites != 0 {
		t.Fatalf("the pass that asks was answered %v with the switch there %v after %d writes, want both errors and no write", err, k.fallback != nil, k.fallbackWrites)
	}
	k.failAddrs, k.failWrite = nil, nil
	r.table = none
	if err := passOf(r); err != nil {
		t.Fatal(err)
	}
	if k.fallback != nil || k.stands() != 0 {
		t.Errorf("the pass that asks for none again left the switch %v and %d of its rules, want neither", k.fallback != nil, k.stands())
	}
}

// A pass under a writer's reservation keeps the switch the writer's final table took, and the release has a pass look again
func TestReservationKeepsTheSwitchOfItsFinalTable(t *testing.T) {
	r, k := managedHarness(t, &ExitMode{Fallback: FallbackUplink}, false)
	release, _, err := r.ReserveTable()
	if err != nil {
		t.Fatal(err)
	}
	asks := r.Table().WithMode(&ExitMode{Fallback: FallbackNone, LAN: exitPassLAN})
	if _, err := r.PrepareFinalTable(asks, exitPassOverlay, nil); err != nil || !k.managed {
		t.Fatalf("the final table was answered %v with the switch taken %v, want it taken", err, k.managed)
	}
	if r.letSwitchGo(); k.settled != 0 {
		t.Error("a pass let the switch go ahead of the final table")
	}
	release()
	select {
	case <-r.reload:
	default:
		t.Error("the release woke no pass")
	}
	if r.letSwitchGo(); k.settled != 1 {
		t.Errorf("behind the release the switch was let go %d times, want once", k.settled)
	}
}

// A writer that discards its final table has taken the switch for nothing where the table in force asks for none. No pass may be due
// then, so the release wakes one, which lets the switch go. It wakes none for a switch that the table in force asks for, nor for a final
// table that asks for none.
func TestReleaseBehindADiscardedFinalTableHasItsSwitchGo(t *testing.T) {
	uplink, none := &ExitMode{Fallback: FallbackUplink}, &ExitMode{Fallback: FallbackNone, LAN: exitPassLAN}
	for _, c := range []struct {
		name         string
		force, final *ExitMode
		wakes        bool
	}{
		{"the final table alone asks", uplink, none, true},
		{"both ask", none, none, false},
		{"neither asks", uplink, uplink, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			r, k := managedHarness(t, c.force, false)
			if err := passOf(r); err != nil {
				t.Fatal(err)
			}
			r.letSwitchGo()
			held := k.managed
			release, _, err := r.ReserveTable()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := r.PrepareFinalTable(r.Table().WithMode(c.final), exitPassOverlay, nil); err != nil || k.reserved != c.wakes {
				t.Fatalf("the final table was answered %v with the switch taken for it %v, want it taken %v", err, k.reserved, c.wakes)
			}
			release()
			woken := false
			select {
			case <-r.reload:
				woken = true
				r.letSwitchGo()
			default:
			}
			if woken != c.wakes || k.managed != held {
				t.Errorf("the release woke a pass %v and this process holds the switch %v, want %v and %v", woken, k.managed, c.wakes, held)
			}
		})
	}
}

// A command saves its choice between the check of its table and the handoff, so a switch this process took for that check and still holds
// refuses the handoff no more, and a pass tells of what came to stand meanwhile. A reload's first table that is owed an answer parks the
// reservation, under which a pass can let the switch go, so its second table takes the switch again.
func TestFinalTableIsNotRefusedForASwitchStillHeld(t *testing.T) {
	for _, parked := range []bool{false, true} {
		r, k := managedHarness(t, &ExitMode{Fallback: FallbackUplink}, false)
		release, _, err := r.ReserveTable()
		if err != nil {
			t.Fatal(err)
		}
		asks := r.Table().WithMode(&ExitMode{Fallback: FallbackNone, LAN: exitPassLAN}).WithExitChange(7)
		offer, err := r.PrepareFinalTable(asks, exitPassOverlay, nil)
		if err != nil || !k.managed {
			t.Fatalf("the final table was answered %v with the switch taken %v, want it taken", err, k.managed)
		}
		if parked {
			close(r.firstPass)
			r.judging = true
			if _, err := r.SetTable(r.Table(), exitPassOverlay, nil); err != nil || r.parked == nil {
				t.Fatalf("the first table was answered %v with the reservation parked %v, want it parked", err, r.parked != nil)
			}
			first := r.next.Swap(nil)
			r.judged()
			r.answerTable(first, nil)
		}
		k.elsewhere = true
		_, err = offer()
		next := r.next.Load()
		if refused := errors.Is(err, errManagedElsewhere); refused != parked || (next == nil) != parked {
			t.Fatalf("with the reservation parked in between %t the handoff was answered %v", parked, err)
		}
		if next != nil {
			k.elsewhere, k.lost, r.table = false, true, next.table
			report, _ := r.reconcileTurn()
			if report.Change = 7; report.Stands() || report.Settles(7, true) || !strings.Contains(report.SwitchError, errLostMark.Error()) {
				t.Errorf("beside chains that came to stand meanwhile the pass reports %+v, want %v", report, errLostMark)
			}
		}
		release()
	}
}

// The switch is let go behind a pass of a capability that asks for none, unless a reload that asks for it waits
func TestReconcilerLetsTheSwitchGoOnceNothingAsksForIt(t *testing.T) {
	asks := Table{}.WithMode(&ExitMode{Fallback: FallbackNone, LAN: exitPassLAN}).Normalized()
	none := Table{}.WithMode(&ExitMode{Fallback: FallbackUplink}).Normalized()
	for _, c := range []struct {
		name  string
		mode  *ExitMode
		next  *accepted
		freed bool
	}{
		{"the table in force asks", &ExitMode{Fallback: FallbackNone, LAN: exitPassLAN}, nil, false},
		{"nothing asks", &ExitMode{Fallback: FallbackUplink}, nil, true},
		{"a reload that asks waits", &ExitMode{Fallback: FallbackUplink}, &accepted{table: asks}, false},
		{"one that asks waits ahead of another", &ExitMode{Fallback: FallbackUplink}, &accepted{table: none, first: &accepted{table: asks}}, false},
		{"a reload that asks for none waits", &ExitMode{Fallback: FallbackUplink}, &accepted{table: none}, true},
	} {
		r, k := managedHarness(t, c.mode, false)
		if c.next != nil {
			r.next.Store(c.next)
		}
		r.letSwitchGo()
		if freed := k.settled != 0; freed != c.freed {
			t.Errorf("%s: the switch is let go %v, want %v", c.name, freed, c.freed)
		}
	}
}
