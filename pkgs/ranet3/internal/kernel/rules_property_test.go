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

// Every ordinary rule the reconciler writes, so none of IPv6 at a priority of
// the sourced rules, reads back from its own message as itself, whichever
// action and selectors it carries. One that did not would be deleted and
// installed again on every pass, with a window each time in which the traffic
// it steers follows another table, and one the readback drops would never be
// withdrawn.
func TestEveryOwnedRuleReadsBackFromItsOwnMessage(t *testing.T) {
	ordinary := hegel.Filter(ownedRules(), func(rule Rule) bool {
		return rule.Family != FamilyIPv6 || !sourcedPriority(rule.Priority)
	})
	pbt.Check(t, func(ht *hegel.T) {
		rule := hegel.Draw(ht, ordinary)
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

// An IPv6 rule at a priority of the sourced rules reads back from SourcedRules
// alone. From Rules a pass would take it for an ordinary rule nothing wants and
// delete it. The same rule of IPv4, and a rule of either family at the ordinary
// priorities beside the sourced ones, reads back from Rules.
func TestRulesLeavesOutIPv6RulesAtTheSourcedPriorities(t *testing.T) {
	sourced := []uint32{prioritySourcedTun, prioritySourcedMain, prioritySourcedGuard, prioritySourcedPeer, prioritySourcedRefused}
	for _, priority := range append(slices.Clone(sourced), priorityUnderlayPastMesh, priorityUplinkSource) {
		for _, family := range []Family{FamilyIPv4, FamilyIPv6} {
			rule := Rule{Family: family, Priority: priority, Table: schema.TableMain}
			plat, conn := writePlatform(t)
			conn.replies = []netlink.Message{{Kind: unix.RTM_NEWRULE, Data: plat.ruleMessage(rule)}}
			ordinary, err := plat.Rules()
			if err != nil {
				t.Fatal(err)
			}
			var want []Rule
			if family == FamilyIPv4 || !slices.Contains(sourced, priority) {
				want = []Rule{rule}
			}
			if !slices.Equal(ordinary, want) {
				t.Errorf("%s read back as the ordinary rules %v, want %v", rule, ordinary, want)
			}
			all, err := plat.SourcedRules()
			if err != nil {
				t.Fatal(err)
			}
			if len(all) != 1 || all[0].Family != family || all[0].Priority != priority {
				t.Errorf("%s read back from SourcedRules as %v, want the rule itself", rule, all)
			}
		}
	}
}
