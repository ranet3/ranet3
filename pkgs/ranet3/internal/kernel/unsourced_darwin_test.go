// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build darwin && !ios

package kernel

import (
	"bytes"
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"time"

	"golang.org/x/sys/unix"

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
	if err := rig.reconcile.setTable(next, killOverlay, nil); err != nil {
		t.Fatal(err)
	}
	if !rig.reconcile.adopt() {
		t.Fatalf("%s: the reload was not taken", step)
	}
	rig.pass(t, step)
}

// splitKeys is the halves of each of keys, at which a member goes in beside its reject
func splitKeys(keys []netip.Prefix) []netip.Prefix {
	var out []netip.Prefix
	for _, key := range keys {
		out = append(out, halves(key)...)
	}
	return out
}

// unboundFrom sends one datagram of its own to target from a socket bound to no address, and answers the source that
// datagram carries out of the utun at tun, and whether it came out there
func unboundFrom(t *testing.T, tun int, target netip.Addr) (netip.Addr, bool) {
	t.Helper()
	fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatalf("open a udp socket: %v", err)
	}
	defer unix.Close(fd)
	drainTUN(tun)
	payload := fmt.Appendf(nil, "unbound probe %d", time.Now().UnixNano())
	if err := unix.Sendto(fd, payload, 0, &unix.SockaddrInet6{Addr: target.As16(), Port: killPort}); err != nil {
		t.Logf("sendto %s: %v", target, err)
		return netip.Addr{}, false
	}
	buf := make([]byte, 2048)
	for deadline := time.Now().Add(coverProbeWait); time.Now().Before(deadline); {
		n, err := unix.Read(tun, buf)
		if err != nil || n < 4+48 {
			time.Sleep(killPoll)
			continue
		}
		// the utun puts a four byte address family ahead of the packet
		packet := buf[4:n]
		if packet[0]>>4 == 6 && packet[6] == unix.IPPROTO_UDP && netip.AddrFrom16([16]byte(packet[24:40])) == target && bytes.HasSuffix(packet, payload) {
			return netip.AddrFrom16([16]byte(packet[8:24])), true
		}
	}
	return netip.Addr{}, false
}

// In mode 2 a default from the prefix holding M's address goes in as the cover's members, unscoped, so an unbound
// datagram takes M's address and comes out of M, and the stop takes every member out
func TestDarwinDefaultFromOwnedSourceGoesInAsCover(t *testing.T) {
	requireNetTest(t)
	killLeavesTheHost(t, slices.Concat(overlayKeys(killOverlay), rejectKeys)...)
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
	if from, out := unboundFrom(t, rig.fd, target); !out || from != killAddresses[1].Addr() {
		t.Errorf("an unbound datagram to %s came out of M %v from %s, want from %s", target, out, from, killAddresses[1].Addr())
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
	killLeavesTheHost(t, slices.Concat(overlayKeys(killOverlay), rejectKeys)...)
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
// no IPv6 half among them, which the note says beside the IPv4 default, and the stop leaves no reject.
func TestDarwinSwitchPassesForDefaultFromOwnedSource(t *testing.T) {
	requireNetTest(t)
	killLeavesTheHost(t, slices.Concat(overlayKeys(killOverlay), rejectKeys, splitKeys(rejectKeys))...)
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
	// the IPv4 halves stay with their default
	rows := modeRowsOn(t, rig.index)
	for family, want := range map[bool]bool{true: true, false: false} {
		for _, half := range splitKeys(zeroFreeCover[family]) {
			for _, scoped := range []bool{false, true} {
				if got := modeHolds(rows, half, scoped); got != (want && !scoped) {
					t.Errorf("for a default from another prefix M holds the half %s, scoped %v: %v", half, scoped, got)
				}
			}
		}
	}
	wantSwitch(t, rig.reconcile, "a default from another prefix", FallbackPassing, noteNo6)
	rig.stop(t)
	if rows := loopbackRejects(t, rejectKeys...); len(rows) > 0 {
		t.Errorf("after the stop lo0 holds %v", rows)
	}
}
