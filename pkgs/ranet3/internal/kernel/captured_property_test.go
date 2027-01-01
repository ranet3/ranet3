// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build (linux && !android) || (darwin && !ios)

package kernel

import (
	"fmt"
	"net/netip"
	"slices"
	"testing"

	"hegel.dev/go/hegel"

	"ranet3.com/pkgs/ranet3/internal/pbt"
	"ranet3.com/pkgs/ranet3/schema"
)

// Over passes that take and leave entries, and whatever one add the kernel refuses, no lookup of an entry stands without the rules of
// every node that it rests on or beside an empty table, nothing but the host's own sends is led, and an address an entry holds before
// and behind a pass goes on into the tun. A pass that meets nothing leads what the entries hold and no more.
func TestCapturedEntriesHoldWhateverOnePassMeets(t *testing.T) {
	// each entry with an address that the longer one inside it does not hold
	choices := []struct {
		entry  CapturedEntry
		inside netip.Addr
	}{
		{CapturedEntry{To: prefix("203.0.113.0/24")}, addr("203.0.113.129")},
		{CapturedEntry{To: prefix("203.0.113.0/25")}, addr("203.0.113.1")},
		{CapturedEntry{To: prefix("198.51.100.0/24")}, addr("198.51.100.1")},
		{CapturedEntry{To: prefix("2001:db8:c::/48")}, addr("2001:db8:c:8000::1")},
		{CapturedEntry{To: prefix("2001:db8:c::/49")}, addr("2001:db8:c::1")},
		{CapturedEntry{To: prefix("2001:db8:d::/48")}, addr("2001:db8:d::1")},
	}
	foreign := map[Family]netip.Addr{FamilyIPv4: addr("203.0.113.200"), FamilyIPv6: addr("2001:db8:9::9")}
	holds := func(entries []CapturedEntry, inside netip.Addr) bool {
		return slices.ContainsFunc(entries, func(entry CapturedEntry) bool { return entry.To.Contains(inside) })
	}
	pbt.Check(t, func(ht *hegel.T) {
		c := newCapturedCase(t, leadAddresses)
		var alone []string
		c.k.watch = func(after string) {
			held := c.k.heldNow()
			for _, family := range []Family{FamilyIPv4, FamilyIPv6} {
				if !looksSteerUp(held, family) {
					continue
				}
				for _, priority := range []uint32{priorityUnderlayPastMesh, priorityMain, priorityMeshEnd} {
					if !slices.ContainsFunc(held, func(rule Rule) bool { return rule.Family == family && rule.Priority == priority }) {
						alone = append(alone, fmt.Sprintf("after %s an %s lookup stands without a rule at %d", after, family, priority))
					}
				}
				if !c.k.steer.routes[steeredIn(family)] {
					alone = append(alone, fmt.Sprintf("after %s an %s lookup stands beside an empty table", after, family))
				}
			}
		}
		for range hegel.Draw(ht, hegel.Integers(2, 6)) {
			before := c.captured.Entries
			led := map[netip.Addr]bool{}
			var entries []CapturedEntry
			for _, choice := range choices {
				led[choice.inside] = c.k.leads(choice.inside)
				if hegel.Draw(ht, hegel.Booleans()) {
					entries = append(entries, choice.entry)
				}
			}
			c.take(entries...)
			standing := c.k.heldNow()
			missing := slices.DeleteFunc(capturedSet(entries), func(rule Rule) bool { return slices.Contains(standing, rule) })
			met := "nothing"
			if len(missing) != 0 && hegel.Draw(ht, hegel.Booleans()) {
				refused := hegel.Draw(ht, hegel.SampledFrom(missing))
				met = "a refusal of " + refused.String()
				c.k.refuse(refused)
			}
			_, err := c.r.reconcileTurn()
			c.k.refuse()
			if met == "nothing" && err != nil {
				ht.Fatalf("a pass that met nothing failed: %v", err)
			}
			held := c.k.heldNow()
			if len(alone) != 0 {
				ht.Fatalf("from %v to %v, met %s: %v", before, entries, met, alone)
			}
			for _, choice := range choices {
				family, leads, want := familyOf(choice.inside), c.k.leads(choice.inside), holds(entries, choice.inside)
				if met == "nothing" && leads != want || want && led[choice.inside] && holds(before, choice.inside) && !leads {
					ht.Fatalf("from %v to %v, met %s: a connect to %s is led %t\n%s", before, entries, met, choice.inside, leads, rulesText(held))
				}
				for name, send := range map[string]flowSend{
					"a marked datagram":                         {"lo", netip.Addr{}, schema.UnderlayMark, protocolUDP, 40000, 53},
					"a segment from an address not this node's": {"lo", foreign[family], 0, protocolTCP, 40000, 443},
					"a forwarded segment":                       {"eth0", foreign[family], 0, protocolTCP, 40000, 443},
				} {
					if flowEndsTo(family, choice.inside, send, held) == capturedTable {
						ht.Fatalf("from %v to %v, met %s: %s to %s is led\n%s", before, entries, met, name, choice.inside, rulesText(held))
					}
				}
			}
		}
	})
}
