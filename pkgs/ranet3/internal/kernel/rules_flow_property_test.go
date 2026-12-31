// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build (linux && !android) || (darwin && !ios)

package kernel

import (
	"errors"
	"maps"
	"net/netip"
	"slices"
	"testing"

	"hegel.dev/go/hegel"

	"ranet3.com/pkgs/ranet3/internal/pbt"
)

// What can go wrong in one pass of an exit that takes, leaves or keeps a path
const (
	flowWhole = iota
	// another writer deletes a kind of rule ahead of the pass
	flowTaken
	// and the kernel takes none of that kind back
	flowRefused
	// the kernel deletes none of a kind of rule
	flowStays
	flowNoPorts
	flowNoRules
)

// Over passes that choose, leave or keep a path while the host's range moves, and whatever one pass meets, nothing that others send is
// led to the path's defaults, a connect that one lookup leads there is led there by the next, and a pass that meets nothing leads
// every new flow of the exit's own there while the path is chosen
func TestExitPathHoldsWhateverOnePassMeets(t *testing.T) {
	fault := errors.New("refused")
	pbt.Check(t, func(ht *hegel.T) {
		c := newFlowCase(t, flowDefaults)
		path := false
		for range hegel.Draw(ht, hegel.Integers(2, 6)) {
			if hegel.Draw(ht, hegel.Booleans()) {
				path = !path
				c.choose(t, path, flowDefaults)
			}
			// none holds 22, from which the service of apartKernel answers
			c.ports = hegel.Draw(ht, hegel.SampledFrom([]Ports{flowPorts, {1024, 65534}, {1, 21}}))
			meets := hegel.Draw(ht, pbt.Spanning(flowWhole, flowNoRules))
			priority := hegel.Draw(ht, hegel.SampledFrom([]uint32{priorityUnderlayPastMesh, priorityHostPastMesh, priorityOwn, priorityLinkSource, priorityCatchAll, priorityMeshEnd}))
			family := hegel.Draw(ht, hegel.SampledFrom([]Family{FamilyIPv4, FamilyIPv6}))
			proto := hegel.Draw(ht, hegel.SampledFrom([]uint8{0, protocolTCP, protocolUDP}))
			kind := func(rule Rule) bool {
				return rule.Priority == priority && rule.Family == family && (proto == 0 || rule.flow.Proto == proto)
			}
			c.portsErr, c.k.failRules, c.k.refuse, c.k.watching = nil, nil, nil, true
			switch meets {
			case flowTaken, flowRefused:
				// what the other writer's delete leads astray until the pass is not the reconciler's
				c.k.watching = false
				c.k.mu.Lock()
				maps.DeleteFunc(c.k.rules, func(rule Rule, _ bool) bool { return kind(rule) })
				c.k.mu.Unlock()
			case flowNoPorts:
				c.portsErr = fault
			case flowNoRules:
				c.k.failRules = fault
			}
			refused := map[int]string{flowRefused: "add", flowStays: "delete"}[meets]
			c.k.refuse = func(op string, rule Rule) error {
				if op == refused && kind(rule) {
					return fault
				}
				return nil
			}
			_, err := c.r.reconcileTurn()
			if meets == flowWhole && err != nil {
				ht.Fatalf("a pass that met nothing failed: %v", err)
			}
			c.k.watching = true
			c.k.look("the pass")
			if len(c.k.led) != 0 {
				ht.Fatalf("path %v from %s, met %d at %d of %s and protocol %d: the rules led %v", path, c.ports, meets, priority, family, proto, c.k.led)
			}
			rules := slices.Collect(maps.Keys(c.k.heldRules()))
			defaults := c.k.heldDefaults()
			for _, family := range []Family{FamilyIPv4, FamilyIPv6} {
				own, _, _ := flowSources(family)
				led := slices.ContainsFunc(defaults, func(route Route) bool { return familyOf(route.Destination.Addr()) == family })
				for _, proto := range []uint8{protocolTCP, protocolUDP} {
					first := flowEnds(family, flowSend{"lo", netip.Addr{}, 0, proto, c.ports.First, 443}, rules) == DefaultTable && led
					next := flowEnds(family, flowSend{"lo", own, 0, proto, c.ports.First, 443}, rules) == DefaultTable && led
					// a range that moved can leave a goto of the old one whose delete was refused
					if first && !next && meets != flowStays {
						ht.Fatalf("path %v from %s, met %d at %d: a %s send of protocol %d is led with no source and not from its own\n%s", path, c.ports, meets, priority, family, proto, rulesText(rules))
					}
					if meets == flowWhole && (first != path || next != path) {
						ht.Fatalf("path %v from %s: a %s send of protocol %d is led %v with no source and %v from its own\n%s", path, c.ports, family, proto, first, next, rulesText(rules))
					}
				}
			}
		}
		c.portsErr, c.k.failRules, c.k.refuse = nil, nil, nil
	})
}
