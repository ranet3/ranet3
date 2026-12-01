// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"net/netip"
	"testing"

	"golang.org/x/sys/unix"
)

// heldLookupFamily is one family's addresses for the membership hold's lookup:
// mesh and other are the two utuns' own, held a signed host address outside
// the overlay, and wide a route of the host's on the other utun covering it
type heldLookupFamily struct {
	name        string
	mesh, other netip.Prefix
	wide        netip.Prefix
	held        netip.Addr
}

var heldLookupFamilies = []heldLookupFamily{
	{name: "ipv4", mesh: prefix("198.51.100.1/24"), other: prefix("192.0.2.1/24"), wide: prefix("203.0.113.0/24"), held: addr("203.0.113.9")},
	{name: "ipv6", mesh: prefix("2001:db8:bb::1/64"), other: prefix("2001:db8:aa::1/64"), wide: prefix("2001:db8:ffff::/48"), held: addr("2001:db8:ffff::9")},
}

// A membership hold at a signed host address outside the overlay goes in
// apart, unscoped on lo0 in the rejects' shape, so an unbound send to the
// address ends at it with the host's default in place and with a longer route
// of the host's on another interface covering the address. The same hold
// without the membership hold goes in scoped to the utun, as any other hold
// outside the overlay does, and the unbound send then leaves by the other
// interface, which shows the probe sees that path. A family whose host has no
// default leaves the default's cell unverified.
// Each cell is logged as `cell <family> <setting> unbound: ...` for a script to read.
func TestDarwinMembershipHoldRefusesBesideTheHostDefaultAndAnotherInterface(t *testing.T) {
	requireNetTest(t)
	meshName, meshFD := createUTUNWithFD(t)
	setInterfaceUp(t, meshName)
	otherName, otherFD := createUTUNWithFD(t)
	setInterfaceUp(t, otherName)
	mesh := testTUNPlatform(t, meshName)
	other := testTUNPlatform(t, otherName)
	for _, family := range heldLookupFamilies {
		if err := mesh.AddAddr(family.mesh); err != nil {
			t.Fatalf("assign %s to %s: %v", family.mesh, meshName, err)
		}
		if err := other.AddAddr(family.other); err != nil {
			t.Fatalf("assign %s to %s: %v", family.other, otherName, err)
		}
	}
	waitHoleDAD(t, meshName)
	waitHoleDAD(t, otherName)

	for _, family := range heldLookupFamilies {
		t.Run(family.name, func(t *testing.T) {
			key := netip.PrefixFrom(family.held, family.held.BitLen())
			hold := Route{Destination: key, Unreachable: true}
			apart := routeWant{prefix: key, device: "lo0", flags: unix.RTF_REJECT}
			send := func(setting string) scopeLookupCell {
				payload := []byte("membership " + family.name + " " + setting)
				drainTUN(meshFD)
				drainTUN(otherFD)
				cell := scopeLookupCell{errno: sendTo(t, family.held, netip.Addr{}, 0, payload)}
				if cell.errno == 0 {
					cell.utun = carriedOut(meshFD, family.held, payload)
					if !cell.utun {
						cell.other = carriedOut(otherFD, family.held, payload)
					}
				}
				t.Logf("cell %s %s unbound: %s %s", family.name, setting, cell, lookUpRoute(t, family.held, 0).fields(""))
				return cell
			}
			before := lookUpRoute(t, family.held, 0)
			hostDefault := before.name != "" && before.prefix.Bits() == 0
			t.Logf("%s: before the hold the unscoped lookup of %s answers %s", family.name, family.held, before.fields(""))

			// registered ahead of the hold's own cleanup, so a failure that
			// leaves the hold installed deletes it from lo0 before the
			// membership hold ends
			t.Cleanup(func() { mesh.holdApart(nil) })
			mesh.holdApart(hostKeys([]netip.Addr{family.held}))
			installRoute(t, mesh, hold)
			if answer := lookUpRoute(t, family.held, 0); !apart.matches(answer) {
				t.Errorf("default: the unscoped lookup of %s answers %s, want %s", family.held, answer.fields(""), apart)
			}
			switch cell := send("default"); {
			case cell.utun || cell.other:
				t.Errorf("default: an unbound send to the held %s left by a utun: %s", family.held, cell)
			case !hostDefault:
				t.Logf("default: unverified in %s, whose host holds no default", family.name)
			case cell.errno == 0:
				t.Errorf("default: an unbound send to the held %s went out by the host's default", family.held)
			}

			wide := Route{Destination: family.wide}
			installRoute(t, other, wide)
			if answer := lookUpRoute(t, family.held, 0); !apart.matches(answer) {
				t.Errorf("other: the unscoped lookup of %s answers %s, want %s ahead of %s on %s", family.held, answer.fields(""), apart, family.wide, otherName)
			}
			if cell := send("other"); cell.errno == 0 || cell.utun || cell.other {
				t.Errorf("other: an unbound send to the held %s passed the hold: %s", family.held, cell)
			}

			// the scope a route goes in with is read at its withdrawal, so the
			// hold leaves before the membership hold ends
			withdrawRoute(t, mesh, hold)
			mesh.holdApart(nil)
			installRoute(t, mesh, hold)
			scoped := routeWant{prefix: key, device: meshName, flags: unix.RTF_REJECT | unix.RTF_IFSCOPE}
			if answer := lookUpRoute(t, family.held, mesh.index); !scoped.matches(answer) {
				t.Errorf("scoped: the lookup of %s scoped to the utun answers %s, want %s", family.held, answer.fields(""), scoped)
			}
			if cell := send("scoped"); !cell.other {
				t.Errorf("scoped: an unbound send to %s past a scoped hold measured %s, want it out of %s, so the cells above show nothing", family.held, cell, otherName)
			}
			withdrawRoute(t, mesh, hold)
			withdrawRoute(t, other, wide)
		})
	}
}
