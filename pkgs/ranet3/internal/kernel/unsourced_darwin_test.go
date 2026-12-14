// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build darwin && !ios

package kernel

import (
	"net"
	"net/netip"
	"slices"
	"testing"

	"ranet3.com/pkgs/ranet3/schema"
)

// ownedSource is the prefix of killOverlay holding M's IPv6 address
var ownedSource = prefix("2001:db8:bb::/48")

// defaultFrom makes rig's IPv6 default one from source
func defaultFrom(rig *killRig, source netip.Prefix) {
	rig.table.Remove(netip.Prefix{}, ipv6Zero)
	rig.table.Set(source, ipv6Zero, nil)
}

// membersOn reports whether M holds every member of the IPv6 cover unscoped, and whether it holds any, scoped or not
func membersOn(t *testing.T, index int) (every, any bool) {
	t.Helper()
	rows := modeRowsOn(t, index)
	every = true
	for _, member := range zeroFreeCover[false] {
		every = every && modeHolds(rows, member, false)
		any = any || modeHolds(rows, member, false) || modeHolds(rows, member, true)
	}
	return every, any
}

// readdress has rig adopt its table with addresses and run a pass
func readdress(t *testing.T, rig *killRig, step string, addresses []schema.Prefix) {
	t.Helper()
	next := rig.reconcile.Table()
	next.Addresses = addresses
	if err := rig.reconcile.SetTable(next, killOverlay, nil); err != nil {
		t.Fatal(err)
	}
	if !rig.reconcile.adopt() {
		t.Fatalf("%s: the reload was not taken", step)
	}
	rig.pass(t, step)
}

// In mode 2 a default from the prefix holding M's address goes in as the cover's members, unscoped, so an unbound
// datagram takes M's address and comes out of M, and the stop takes every member out
func TestDarwinDefaultFromOwnedSourceGoesInAsCover(t *testing.T) {
	requireNetTest(t)
	rig := newKillRig(t, killRigOptions{fallback: FallbackUplink, live: 1})
	defaultFrom(rig, ownedSource)
	rig.pass(t, "the first pass")
	waitHoleDAD(t, rig.name)
	if every, _ := membersOn(t, rig.index); !every {
		t.Error("M lacks a member of the IPv6 cover unscoped")
	}
	rows := modeRowsOn(t, rig.index)
	for _, scoped := range []bool{false, true} {
		if modeHolds(rows, ipv6Zero, scoped) {
			t.Errorf("M holds ::/0, scoped %v", scoped)
		}
	}
	target := killTargets[1]
	conn, err := net.DialUDP("udp6", nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(target, killPort)))
	if err != nil {
		t.Fatalf("an unbound socket to %s: %v", target, err)
	}
	if got, want := conn.LocalAddr().(*net.UDPAddr).AddrPort().Addr(), killAddresses[1].Addr(); got != want {
		t.Errorf("an unbound socket to %s takes %s as its source, want %s", target, got, want)
	}
	_ = conn.Close()
	if !arrivesUnbound(t, rig.fd, target) {
		t.Errorf("an unbound datagram to %s did not come out of M", target)
	}
	rig.stop(t)
	if _, any := membersOn(t, rig.index); any {
		t.Error("after the stop M holds a member of the IPv6 cover")
	}
}

// A reload that assigns M an address inside the default's source puts the members in with that pass, and one that takes
// the address away takes them out
func TestDarwinAddressMovesIntoDefaultsSourceAndOut(t *testing.T) {
	requireNetTest(t)
	rig := newKillRig(t, killRigOptions{fallback: FallbackUplink, live: 1})
	defaultFrom(rig, prefix("2001:db8:bd::/48"))
	rig.pass(t, "the first pass")
	if _, any := membersOn(t, rig.index); any {
		t.Error("with no address of M inside the source M holds a member of the IPv6 cover")
	}
	readdress(t, rig, "the reload into the source", append(slices.Clone(killAddresses), schema.PrefixFrom(prefix("2001:db8:bd::1/128"))))
	waitHoleDAD(t, rig.name)
	if every, _ := membersOn(t, rig.index); !every {
		t.Error("after the reload into the source M lacks a member of the IPv6 cover unscoped")
	}
	readdress(t, rig, "the reload out of the source", killAddresses)
	if _, any := membersOn(t, rig.index); any {
		t.Error("after the reload out of the source M holds a member of the IPv6 cover")
	}
	rig.stop(t)
}

// Under fallback = "none" the same default stands as the halves of each member at the rejects' keys and the switch
// passes with no note, or with one for an address of M outside the prefix. macOS installs none from another prefix,
// which the note says beside the IPv4 default, and the stop leaves no reject.
func TestDarwinSwitchPassesForDefaultFromOwnedSource(t *testing.T) {
	requireNetTest(t)
	killLeavesTheHost(t, slices.Concat(overlayKeys(killOverlay), rejectKeys)...)
	rig := newKillRig(t, killRigOptions{fallback: FallbackNone, live: 1})
	defaultFrom(rig, ownedSource)
	rig.pass(t, "the first pass")
	waitHoleDAD(t, rig.name)
	killHalvesOn(t, rig.index, true)
	wantSwitch(t, rig.reconcile, "the first pass", FallbackPassing)
	readdress(t, rig, "an address outside the prefix", append(slices.Clone(killAddresses), schema.PrefixFrom(prefix("2001:db8:bd::1/128"))))
	wantSwitch(t, rig.reconcile, "an address outside the prefix", FallbackPassing, noteStray)
	readdress(t, rig, "the address gone", killAddresses)
	rig.table.Remove(ownedSource, ipv6Zero)
	rig.table.Set(prefix("2001:db8:be::/48"), ipv6Zero, nil)
	rig.pass(t, "a default from another prefix")
	if _, any := membersOn(t, rig.index); any {
		t.Error("for a default from another prefix M holds a member of the IPv6 cover")
	}
	wantSwitch(t, rig.reconcile, "a default from another prefix", FallbackPassing, noteNo6)
	rig.stop(t)
	if rows := loopbackRejects(t, rejectKeys...); len(rows) > 0 {
		t.Errorf("after the stop lo0 holds %v", rows)
	}
}
