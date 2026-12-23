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
)

// Every rule the reconciler writes reads back from its own message as itself,
// whichever action and selectors it carries. One that did not would be deleted
// and installed again on every pass, with a window each time in which the
// traffic it steers follows another table, and one the readback drops would
// never be withdrawn. An IPv6 rule at a priority the sourced rules reserve is
// left out, whatever it carries.
func TestEveryOwnedRuleReadsBackFromItsOwnMessage(t *testing.T) {
	reserved := []uint32{prioritySourcedTun, prioritySourcedMain, prioritySourcedGuard, prioritySourcedPeer, prioritySourcedRefused}
	pbt.Check(t, func(ht *hegel.T) {
		rule := hegel.Draw(ht, ownedRules())
		if hegel.Draw(ht, hegel.Booleans()) {
			rule.Priority = hegel.Draw(ht, hegel.SampledFrom(reserved))
			if rule.action == actionGoto {
				rule.target = max(rule.target, rule.Priority+1)
			}
		}
		want := []Rule{rule}
		if rule.Family == FamilyIPv6 && slices.Contains(reserved, rule.Priority) {
			want = nil
		}
		plat, conn := writePlatform(t)
		conn.replies = []netlink.Message{{Kind: unix.RTM_NEWRULE, Data: plat.ruleMessage(rule)}}
		got, err := plat.Rules()
		if err != nil {
			ht.Fatal(err)
		}
		if !slices.Equal(got, want) {
			ht.Fatalf("%s read back from its own message as %v, want %v", rule, got, want)
		}
	})
}
