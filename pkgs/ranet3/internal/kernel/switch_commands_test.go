// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"cmp"
	"errors"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/netstack"
)

var chainCommand = regexp.MustCompile(`nft delete chain inet ranet3 (\w+)`)

// byHand reads the commands for the switch out of text, in the order text gives them, each to run on k. Those of a listing (ruleCommands)
// and each of words, which tell how to find the rules, stand for one delete of each rule that stands, every 5450 first.
func byHand(k *managedKernel, text string, words ...string) []func() {
	type part struct {
		at  int
		run []func()
	}
	var parts []part
	for _, said := range append(words, ruleCommands) {
		if at := strings.Index(text, said); at >= 0 {
			var run []func()
			for _, rule := range withdrawOrder(k.switchRulesHeld()) {
				run = append(run, func() { delete(k.rules, rule) })
			}
			parts = append(parts, part{at, run})
		}
	}
	// the fake holds the chains as one, which stand until the last is gone, as one marked chain is a marked switch
	chains := map[string]bool{"fallback": true, "output": true, "routed": true}
	for _, at := range chainCommand.FindAllStringSubmatchIndex(text, -1) {
		name := text[at[2]:at[3]]
		parts = append(parts, part{at[0], []func(){func() {
			if delete(chains, name); len(chains) == 0 {
				k.fallback, k.lost = nil, false
			}
		}}})
	}
	slices.SortFunc(parts, func(a, b part) int { return cmp.Compare(a.at, b.at) })
	var run []func()
	for _, part := range parts {
		run = append(run, part.run...)
	}
	return run
}

// keepingKernel is managedKernel whose switch a start refused before its first pass can leave, as linux's is
type keepingKernel struct{ *managedKernel }

func (keepingKernel) keepFallback(now fallbackSets) (fallbackSets, []string, error) {
	return now, nil, nil
}

// handedSwitch is a switch that stands beside a text with the ways past it
type handedSwitch struct {
	name string
	// stands makes the switch anew and answers with the text
	stands func(*testing.T) (*Reconciler, *managedKernel, string)
	// keeps is in the way that keeps the host closed, which the text gives ahead of the one that opens it, empty for a process that is to
	// leave the host open, whose text sends nobody to another start
	keeps string
	// older says the chains are an older version's, which no start takes, and bare that only rules stand, which a start that asks for no
	// switch leaves
	older, bare bool
}

// stopsBehindEach runs the commands of each way of left's text in their order and stops behind each, and ahead of the first. The next start
// then takes what stands, whether it asks for the switch or for none, but for what no start takes, which it leaves. The way that keeps the
// host closed has chains or a 5450 stand throughout and ends in a start that has the switch whole. The one that opens it leaves nothing of
// the switch.
func stopsBehindEach(t *testing.T, left handedSwitch, words ...string) {
	uplink, none := &ExitMode{Fallback: FallbackUplink}, &ExitMode{Fallback: FallbackNone, LAN: exitPassLAN}
	fresh, asks := managedHarness(t, none, false)
	if err := passOf(fresh); err != nil {
		t.Fatal(err)
	}
	asked := asks.switchRulesHeld()
	refuses := func(rule Rule) bool { return rule.Priority == priorityRefused && rule.IIF == linuxLoopback }
	stops := func(t *testing.T, opens bool, ran int, mode *ExitMode) (all int) {
		t.Helper()
		r, k, text := left.stands(t)
		way, open, says := strings.Cut(text, "o open the host")
		if !says || !strings.Contains(way, left.keeps) || left.keeps == "" && (len(byHand(k, way, words...)) != 0 || strings.Contains(way, "start RANet3 again")) {
			t.Fatalf("the text does not say which commands open the host, with the way %q alone ahead of them:\n%s", left.keeps, text)
		}
		if command := strings.Index(way, "nft delete"); command >= 0 && !strings.Contains(way[:command], "the rest leaves by the host's routes") {
			t.Fatalf("the way that keeps the host closed does not say ahead of its first command what leaves behind it:\n%s", text)
		}
		if opens {
			way = open
		}
		// the process that said so has ended, and what failed for it does not fail for the next
		// and what it knew of an older version's chains or held for a reload ends with it
		k.failClaim, k.failRules, k.failDelRule, k.managed, k.elsewhere, k.seen, k.reserved = nil, nil, nil, false, false, false, false
		commands, stand := byHand(k, way, words...), len(k.switchRulesHeld())
		if k.fallback != nil {
			stand += 3
		}
		if all = len(commands); opens && all != stand {
			t.Fatalf("the way that opens the host has %d commands, want one for each of the %d rules and chains that stand:\n%s", all, stand, text)
		}
		for _, run := range commands[:ran] {
			run()
		}
		rules := k.switchRulesHeld()
		if opens && ran == all && (k.fallback != nil || len(rules) != 0) {
			t.Errorf("all %d commands leave the chains %t and the rules %v, want neither:\n%s", all, k.fallback != nil, rules, text)
		}
		if !opens && k.fallback == nil && (!slices.ContainsFunc(rules, func(rule Rule) bool { return refuses(rule) && rule.Family == FamilyIPv4 }) ||
			!slices.ContainsFunc(rules, func(rule Rule) bool { return refuses(rule) && rule.Family == FamilyIPv6 })) {
			t.Errorf("%d of %d commands leave the host without chains and with the rules %v, want both families closed:\n%s", ran, all, rules, text)
		}
		older := left.older && k.fallback != nil
		next := newReconciler(r.table.WithMode(mode).Normalized(), r.rt, r.table.Assigned(nil), netstack.NewRouteTable(), k)
		err := passOf(next)
		rules = k.switchRulesHeld()
		switch {
		case older:
			if k.fallback == nil {
				t.Errorf("behind %d of %d commands the start under %q deleted an older version's chains", ran, all, mode.Fallback)
			}
		case err != nil:
			t.Errorf("behind %d of %d commands the start under %q: %v", ran, all, mode.Fallback, err)
		case mode == uplink && left.bare && ran < all:
		case mode == uplink && (k.fallback != nil || len(rules) != 0):
			t.Errorf("behind %d of %d commands the start that asks for no switch left the chains %t and the rules %v, want neither:\n%s", ran, all, k.fallback != nil, rules, text)
		case mode == none && (k.fallback == nil || next.fallbackState == FallbackNotHolding || !slices.Equal(rules, asked)):
			t.Errorf("behind %d of %d commands the start that asks for the switch has it %q with the rules %v, want it whole with %v:\n%s", ran, all, next.fallbackState, rules, asked, text)
		}
		return all
	}
	t.Run(left.name, func(t *testing.T) {
		if left.keeps != "" {
			for ran, all := 0, 0; ran <= all; ran++ {
				all = stops(t, false, ran, none)
			}
		}
		for ran, all := 0, 0; ran <= all; ran++ {
			for _, mode := range []*ExitMode{uplink, none} {
				all = stops(t, true, ran, mode)
			}
		}
	})
}

// saidOf is the last line with words of what do logs
func saidOf(t *testing.T, words string, do func()) (line string) {
	t.Helper()
	said := logged(t)
	do()
	for each := range strings.Lines(said.String()) {
		if strings.Contains(each, words) {
			line = each
		}
	}
	if line == "" {
		t.Fatalf("nothing said %q:\n%s", words, said)
	}
	return line
}

// Each text for a switch that a process which asks for it leaves gives the way that keeps the host closed first, but for one whose node is
// taken down, since a start of such a node does not go on with rules without chains. The way that opens the host
// has the commands for the rules ahead of those for the chains, so whoever stops behind any of them leaves nothing that the next start does
// not take, but for an older version's chains and for rules without chains. A start refused before its first pass says both of what it leaves.
func TestWaysPastTheSwitchCanStopBehindAnyCommand(t *testing.T) {
	const again = "start RANet3 again"
	fails := errors.New("it fails for the test")
	// runs is a node that asks for the switch and has it
	runs := func(t *testing.T) (*Reconciler, *managedKernel) {
		t.Helper()
		r, k := managedHarness(t, &ExitMode{Fallback: FallbackNone, LAN: exitPassLAN}, false)
		if err := passOf(r); err != nil {
			t.Fatal(err)
		}
		return r, k
	}
	pass := func(fault func(*managedKernel)) func(*testing.T) (*Reconciler, *managedKernel, string) {
		return func(t *testing.T) (*Reconciler, *managedKernel, string) {
			r, k := managedHarness(t, &ExitMode{Fallback: FallbackUplink}, false)
			fault(k)
			return r, k, saidOf(t, warnsOfLeft, func() { _, _ = passOf(r), passOf(r) })
		}
	}
	answer := func(fault func(*managedKernel)) func(*testing.T) (*Reconciler, *managedKernel, string) {
		return func(t *testing.T) (*Reconciler, *managedKernel, string) {
			r, k := runs(t)
			fault(k)
			err := r.withdraw(nil)
			if err == nil {
				t.Fatal("the stop was answered nothing")
			}
			return r, k, err.Error()
		}
	}
	stop := func(words string, cause error, fault func(*managedKernel)) func(*testing.T) (*Reconciler, *managedKernel, string) {
		return func(t *testing.T) (*Reconciler, *managedKernel, string) {
			r, k := runs(t)
			fault(k)
			return r, k, saidOf(t, words, func() { _ = r.withdraw(cause) })
		}
	}
	const (
		named  = "kernel is leaving the rules of a kill switch"
		early  = " after a start refused before its first pass"
		leaves = "kernel is leaving its kill switch" + early
		unsure = "kernel could not leave its kill switch whole" + early
	)
	stays := func(k *managedKernel) { k.failDelRule = fails }
	// refused is a start that is refused before its first pass over what SIGKILL and fault left of a switch
	refused := func(words string, fault func(*managedKernel)) func(*testing.T) (*Reconciler, *managedKernel, string) {
		return func(t *testing.T) (*Reconciler, *managedKernel, string) {
			killed, k := runs(t)
			k.managed = false
			fault(k)
			r := newReconciler(killed.table, killed.rt, killed.table.Assigned(nil), netstack.NewRouteTable(), keepingKernel{k})
			said := saidOf(t, words, func() {
				if err := r.LeaveSwitch(); err == nil {
					t.Error("the refused start answers nothing of its kill switch")
				}
			})
			k.failTake, k.failWrite = nil, nil
			return r, k, said
		}
	}
	unruled := func(k *managedKernel) {
		for _, rule := range k.switchRulesHeld() {
			delete(k.rules, rule)
		}
	}
	for _, left := range []handedSwitch{
		{name: "a pass that cannot claim it", stands: pass(func(k *managedKernel) { k.failClaim = fails })},
		{name: "a pass that can neither claim it nor list the rules", stands: pass(func(k *managedKernel) { k.failClaim, k.failRules = fails, fails })},
		{name: "a stop that cannot claim it", keeps: again, stands: answer(func(k *managedKernel) { k.failClaim = fails })},
		{name: "a stop that can neither claim it nor list the rules", keeps: again, stands: answer(func(k *managedKernel) { k.failClaim, k.failRules = fails, fails })},
		{name: "a stop that cannot claim its chains, with no rule", keeps: again, stands: answer(func(k *managedKernel) {
			k.failClaim = fails
			unruled(k)
		})},
		{name: "a stop beside an older version's", keeps: "delete its chains alone and " + again, older: true, stands: answer(func(k *managedKernel) { k.lost = true })},
		{name: "a stop beside another process's, which ends", keeps: again, stands: stop(named, nil, func(k *managedKernel) {
			k.elsewhere, k.turn = true, func() { k.elsewhere = false }
		})},
		{name: "a stop that cannot delete the rules", keeps: again, bare: true, stands: stop(named, nil, stays)},
		{name: "a failed mesh's stop that cannot delete the rules", keeps: again, stands: stop(named, ErrMeshFailed, stays)},
		{name: "a refused start's stop that cannot delete the rules", keeps: again, stands: stop(named, ErrStartRefused, stays)},
		{name: "a stop of a node taken down that cannot delete the rules", bare: true, stands: func(t *testing.T) (*Reconciler, *managedKernel, string) {
			r, k := runs(t)
			stays(k)
			if err := r.setEnabled(false); err != nil {
				t.Fatal(err)
			}
			return r, k, saidOf(t, named, func() { _ = r.withdraw(errStopped) })
		}},
		{name: "a disable that cannot delete the rules", keeps: again + ", which takes these rules over unless the node is down", bare: true, stands: func(t *testing.T) (*Reconciler, *managedKernel, string) {
			r, k := runs(t)
			stays(k)
			r.DropHold()
			if err := r.setEnabled(false); err != nil {
				t.Fatal(err)
			}
			return r, k, saidOf(t, named, func() { _ = r.withdraw(errStopped) })
		}},
		{name: "a stop beside an older version's that does not read as one", keeps: again + ", which takes the switch over, deletes it where its file asks for none or the node is down, or says why it leaves it",
			older: true, stands: answer(func(k *managedKernel) { k.lost, k.blurred = true, true })},
		{name: "a refused start's stop, of the chains", keeps: "start again", stands: stop(refusedLeftLine, ErrStartRefused, func(*managedKernel) {})},
		{name: "a refused start's stop that cannot delete the rules, of the chains", keeps: "start again", stands: stop(refusedLeftLine, ErrStartRefused, stays)},
		{name: "a start refused before its first pass over a whole switch", keeps: again, stands: refused(leaves, func(*managedKernel) {})},
		{name: "one over a whole switch whose rules do not list", keeps: again, stands: refused(leaves, func(k *managedKernel) { k.failRules = fails })},
		{name: "one over rules without chains, which it writes", keeps: again, stands: refused(leaves, func(k *managedKernel) { k.fallback = nil })},
		{name: "one over nothing, which writes the chains", keeps: again, stands: refused(leaves, func(k *managedKernel) {
			k.fallback = nil
			unruled(k)
		})},
		{name: "one that cannot claim a whole switch", keeps: again, stands: refused(unsure, func(k *managedKernel) { k.failTake = fails })},
		{name: "one that cannot write the chains beside the rules", keeps: again, bare: true, stands: refused(unsure, func(k *managedKernel) {
			k.fallback, k.failWrite = nil, fails
		})},
	} {
		stopsBehindEach(t, left, unlistedRules(DefaultProtocol))
	}
}

// Where a stop leaves rules alone that no command deletes, since another writer's stand ahead of them, its warning lists them, behind the
// start that takes them where the next one does, and does not say that this opens the host
func TestWaysPastRulesWithoutACommandDoNotSayTheyOpenTheHost(t *testing.T) {
	for _, c := range []struct {
		name, start   string
		dropped, down bool
		cause         error
	}{
		{name: "a stop", start: "start RANet3 again, which takes these rules over, or "},
		{name: "a disable", start: "start RANet3 again, which takes these rules over unless the node is down, or ", dropped: true, down: true, cause: errStopped},
		{name: "a stop of a node taken down", down: true, cause: errStopped},
	} {
		t.Run(c.name, func(t *testing.T) {
			r, k := managedHarness(t, &ExitMode{Fallback: FallbackNone, LAN: exitPassLAN}, false)
			if err := passOf(r); err != nil {
				t.Fatal(err)
			}
			k.failDelRule, k.hidden = errors.New("it fails for the test"), true
			if c.dropped {
				r.DropHold()
			}
			if c.down {
				if err := r.setEnabled(false); err != nil {
					t.Fatal(err)
				}
			}
			line := saidOf(t, "kernel is leaving the rules of a kill switch", func() { _ = r.withdraw(c.cause) })
			if want := `fix="` + c.start + listRules + `"`; !strings.Contains(line, want) {
				t.Errorf("the stop said\n%s\nwant %s", line, want)
			}
		})
	}
}

// A pass that asks for no switch and cannot delete the chains has deleted the switch's rules by then, so its warning gives the commands for
// the chains alone
func TestPassThatCannotDeleteTheChainsHasDeletedTheRules(t *testing.T) {
	r, k := managedHarness(t, &ExitMode{Fallback: FallbackUplink}, false)
	k.failFallback = syscall.EBUSY
	line := saidOf(t, warnsOfLeft, func() { _ = passOf(r) })
	if rules := k.switchRulesHeld(); k.fallback == nil || len(rules) != 0 {
		t.Errorf("the pass left the chains %t and the rules %v, want the chains alone", k.fallback != nil, rules)
	}
	if want := `fix="` + openByHand + fakeTableForm.fix + `"`; !strings.Contains(line, want) {
		t.Errorf("the pass said\n%s\nwant %s", line, want)
	}
}
