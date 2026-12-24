// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"slices"
	"testing"

	"golang.org/x/sys/unix"
	"hegel.dev/go/hegel"

	"ranet3.com/pkgs/ranet3/internal/netlink"
	"ranet3.com/pkgs/ranet3/internal/pbt"
	"ranet3.com/pkgs/ranet3/schema"
)

// reservedPriorities are the priorities the sourced rules alone take in IPv6
var reservedPriorities = []uint32{prioritySourcedTun, prioritySourcedMain, prioritySourcedGuard, prioritySourcedPeer, prioritySourcedRefused}

// ordinaryRules draws an owned rule that is no sourced one, so none of IPv6 at
// a reserved priority, which Rules leaves to SourcedRules
func ordinaryRules() hegel.Generator[Rule] {
	return hegel.Filter(ownedRules(), func(rule Rule) bool {
		return rule.Family != FamilyIPv6 || !slices.Contains(reservedPriorities, rule.Priority)
	})
}

// Every ordinary rule the reconciler writes reads back from its own message as
// itself, whichever action and selectors it carries. One that did not would be
// deleted and installed again on every pass, with a window each time in which
// the traffic it steers follows another table, and one the readback drops would
// never be withdrawn.
func TestEveryOwnedRuleReadsBackFromItsOwnMessage(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		rule := hegel.Draw(ht, ordinaryRules())
		plat, conn := writePlatform(t)
		conn.replies = []netlink.Message{{Kind: unix.RTM_NEWRULE, Data: plat.ruleMessage(rule)}}
		got, err := plat.Rules()
		if err != nil {
			ht.Fatal(err)
		}
		if len(got) != 1 || got[0] != rule {
			ht.Fatalf("%s read back from its own message as %v", rule, got)
		}
	})
}

// An IPv6 rule of the reconciler's own at a reserved priority reads back from
// SourcedRules alone. From Rules a pass would take it for an ordinary rule that
// is no longer wanted and delete it. The same rule of IPv4 reads back from
// Rules, and so does an IPv6 rule at an ordinary priority among the reserved
// ones or right past them.
func TestRulesLeavesOutIPv6RulesAtTheReservedPriorities(t *testing.T) {
	read := func(t *testing.T, rule Rule) (ordinary []Rule, sourced []DumpedRule) {
		t.Helper()
		plat, conn := writePlatform(t)
		conn.replies = []netlink.Message{{Kind: unix.RTM_NEWRULE, Data: plat.ruleMessage(rule)}}
		ordinary, err := plat.Rules()
		if err != nil {
			t.Fatal(err)
		}
		if sourced, err = plat.SourcedRules(); err != nil {
			t.Fatal(err)
		}
		return ordinary, sourced
	}
	for _, priority := range reservedPriorities {
		rule := Rule{Family: FamilyIPv6, Priority: priority, Table: schema.TableMain}
		if ordinary, sourced := read(t, rule); len(ordinary) != 0 || len(sourced) != 1 || sourced[0].Priority != priority {
			t.Errorf("%s read back as the ordinary rules %v and the sourced rules %v, want it among the sourced alone", rule, ordinary, sourced)
		}
		rule.Family = FamilyIPv4
		if ordinary, _ := read(t, rule); !slices.Equal(ordinary, []Rule{rule}) {
			t.Errorf("%s read back as the ordinary rules %v, want the rule itself", rule, ordinary)
		}
	}
	for _, priority := range []uint32{priorityUnderlayPastMesh, priorityUplinkSource} {
		rule := Rule{Family: FamilyIPv6, Priority: priority, Table: schema.TableMain}
		if ordinary, _ := read(t, rule); !slices.Equal(ordinary, []Rule{rule}) {
			t.Errorf("%s read back as the ordinary rules %v, want the rule itself", rule, ordinary)
		}
	}
}
