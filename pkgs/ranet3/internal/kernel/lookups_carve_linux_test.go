// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"net/netip"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/schema"
)

// inside a link's own network the kernel answers an address another link or the
// tun holds ahead of every rule, on a link that is down too, so a pass asks
// past it and reads the link's connected route, or another program's table
// where a rule takes the network. Where the link holds every host address of
// its network the broadcast address alone is left, which local answers too,
// and the pass asks the link's own address, past one a link that is down or
// another link holds
func TestNetlinkCarveOutLookupPassesOverEachHeldAddress(t *testing.T) {
	const device, lan, idle, other = "ranetcarve0", "ranetlan0", "ranetidle0", "ranetother0"
	overlay4, overlay6 := prefix("198.51.100.0/24"), prefix("3fff::/20")
	reconciler, plat, conn := heldRig(t, device, overlay4, overlay6)
	indexes := map[string]uint32{device: plat.index}
	for _, name := range []string{lan, idle, other} {
		if err := createLink(conn, name, "dummy"); err != nil {
			t.Fatalf("create the dummy %s: %v", name, err)
		}
		link, err := conn.link(0, name)
		if err != nil {
			t.Fatal(err)
		}
		if name != idle {
			setLinkFlags(t, conn, link.index, unix.IFF_UP)
		}
		indexes[name] = link.index
	}
	if err := foreignTable(conn, 300, indexes[other]).AddRoute(Route{Destination: overlay4}); err != nil {
		t.Fatalf("install table 300's route: %v", err)
	}
	ahead := otherRule{rule: Rule{Family: FamilyIPv4, To: schema.PrefixFrom(overlay4), Priority: 1000, Table: 300}, action: unix.FR_ACT_TO_TBL, pref: true}

	for _, test := range []struct {
		name string
		// own is the link's addresses, and held the one address of another link, on
		own     []netip.Prefix
		held    netip.Prefix
		on      string
		rule    bool
		carve   netip.Prefix
		asked   netip.Addr
		batches int
		taken   bool
	}{
		{name: "an address on a link that is down", own: []netip.Prefix{prefix("198.51.100.5/25")}, held: prefix("198.51.100.1/32"), on: idle,
			carve: prefix("198.51.100.0/25"), asked: addr("198.51.100.2"), batches: 1},
		{name: "an IPv6 address on a link that is down", own: []netip.Prefix{prefix("3fff:0:1::5/64")}, held: prefix("3fff:0:1::1/128"), on: idle,
			carve: prefix("3fff:0:1::/64"), asked: addr("3fff:0:1::2"), batches: 1},
		{name: "an address on the tun", own: []netip.Prefix{prefix("198.51.100.5/25")}, held: prefix("198.51.100.1/32"), on: device,
			carve: prefix("198.51.100.0/25"), asked: addr("198.51.100.2"), batches: 1},
		{name: "an address on the tun under a rule that takes the network", own: []netip.Prefix{prefix("198.51.100.5/25")}, held: prefix("198.51.100.1/32"), on: device, rule: true,
			carve: prefix("198.51.100.0/25"), asked: addr("198.51.100.2"), batches: 1, taken: true},
		{name: "every host address on the link", own: []netip.Prefix{prefix("198.51.100.1/30"), prefix("198.51.100.2/30")},
			carve: prefix("198.51.100.0/30"), asked: addr("198.51.100.1"), batches: 2},
		{name: "the first host address on a link that is down and the second on the link", own: []netip.Prefix{prefix("198.51.100.2/30")}, held: prefix("198.51.100.1/32"), on: idle,
			carve: prefix("198.51.100.0/30"), asked: addr("198.51.100.2"), batches: 2},
		{name: "the first host address on another link that is up and the second on the link", own: []netip.Prefix{prefix("198.51.100.2/30")}, held: prefix("198.51.100.1/32"), on: other,
			carve: prefix("198.51.100.0/30"), asked: addr("198.51.100.2"), batches: 2},
	} {
		t.Run(test.name, func(t *testing.T) {
			for _, own := range test.own {
				assignHeld(t, conn, indexes[lan], own)
			}
			if test.held.IsValid() {
				assignHeld(t, conn, indexes[test.on], test.held)
			}
			if test.rule {
				writeOtherRule(t, conn, unix.RTM_NEWRULE, ahead)
				t.Cleanup(func() { writeOtherRule(t, conn, unix.RTM_DELRULE, ahead) })
			}
			batches, err := batchesOf(reconciler)
			lookups := reconciler.Stats().Lookups
			t.Logf("the pass returned %v and published %+v", err, lookups)
			if (err != nil) != test.taken || batches != test.batches {
				t.Errorf("the pass returned %v after %d batches, want an error %v after %d", err, batches, test.taken, test.batches)
			}
			if lookup := overlayLookupOf(t, lookups, test.carve); lookup.Address != test.asked || lookup.Taken != test.taken {
				t.Errorf("the pass asked %s of %s, answered %q and taken %v, want %s and %v", lookup.Address, test.carve, lookup.Answer, lookup.Taken, test.asked, test.taken)
			}
		})
	}
	if err := reconciler.withdraw(nil); err != nil {
		t.Fatal(err)
	}
}

// two links of the host's own carve the halves of an overlay prefix, and the
// kernel answers inside each by the link's route in main until another
// program's rule ahead of the mesh's takes the whole prefix to its table
func TestNetlinkCarvedHoldFindsAnotherProgramsRuleAhead(t *testing.T) {
	const device, other = "ranetcarve0", "ranetother0"
	lans := []string{"ranetlan0", "ranetlan1"}
	halves := []netip.Prefix{prefix("198.51.100.1/25"), prefix("198.51.100.129/25")}
	plat := rootRulePlatform(t, device)
	conn, err := dialNetlink()
	if err != nil {
		t.Fatalf("dial rtnetlink: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	setLinkFlags(t, conn, plat.index, unix.IFF_UP)
	indexes := map[string]uint32{}
	for _, name := range append([]string{other}, lans...) {
		if err := createLink(conn, name, "dummy"); err != nil {
			t.Fatalf("create the dummy %s: %v", name, err)
		}
		link, err := conn.link(0, name)
		if err != nil {
			t.Fatal(err)
		}
		setLinkFlags(t, conn, link.index, unix.IFF_UP)
		indexes[name] = link.index
	}
	for i, lan := range lans {
		if _, err := conn.execute(unix.RTM_NEWADDR, unix.NLM_F_CREATE|unix.NLM_F_EXCL|unix.NLM_F_ACK, hostAddrMessage(indexes[lan], halves[i])); err != nil {
			t.Fatalf("assign %s to %s: %v", halves[i], lan, err)
		}
	}
	tbl, rt := platformFor(device)
	tbl.Addresses = prefixes(prefix("192.0.2.1/32"))
	tbl = tbl.Normalized()
	rt.Overlay = prefixes(prefix("198.51.100.0/24"))
	rt.Network = func() NetworkState {
		return NetworkState{IPv4: NetworkFamily{Links: []Link{{Name: lans[0], Prefixes: halves[:1]}, {Name: lans[1], Prefixes: halves[1:]}}}}
	}
	addresses, err := resolveAddresses(tbl, nil)
	if err != nil {
		t.Fatal(err)
	}
	reconciler := newReconciler(tbl, rt, addresses, netstack.NewRouteTable(), plat)
	if err := reconciler.reconcile(); err != nil {
		t.Fatalf("with the links' own routes the pass failed: %v", err)
	}
	if lookups := reconciler.Stats().Lookups; len(lookups) != 2 || lookups[0].Taken || lookups[1].Taken {
		t.Fatalf("with the links' own routes the pass published %+v, want a lookup inside each half and neither taken", lookups)
	}

	if err := foreignTable(conn, 300, indexes[other]).AddRoute(Route{Destination: prefix("198.51.100.0/24")}); err != nil {
		t.Fatalf("install table 300's route: %v", err)
	}
	ahead := otherRule{rule: Rule{Family: FamilyIPv4, To: schema.MustPrefix("198.51.100.0/24"), Priority: 1000, Table: 300}, action: unix.FR_ACT_TO_TBL, pref: true}
	writeOtherRule(t, conn, unix.RTM_NEWRULE, ahead)
	err = reconciler.reconcile()
	lookups := reconciler.Stats().Lookups
	if err == nil || !strings.Contains(err.Error(), "is taken by 198.51.100.0/24 dev "+other+" table 300") {
		t.Errorf("with another program's rule ahead the pass returned %v, want the lookup taken by table 300", err)
	}
	if len(lookups) != 2 || !lookups[0].Taken || !lookups[1].Taken {
		t.Errorf("with another program's rule ahead the pass published %+v, want both lookups taken", lookups)
	}
}
