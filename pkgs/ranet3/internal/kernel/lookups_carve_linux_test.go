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
	if _, err := reconciler.reconcileTurn(); err != nil {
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
	_, err = reconciler.reconcileTurn()
	lookups := reconciler.Stats().Lookups
	if err == nil || !strings.Contains(err.Error(), "is taken by table 300 dev "+other) {
		t.Errorf("with another program's rule ahead the pass returned %v, want the lookup taken by table 300", err)
	}
	if len(lookups) != 2 || !lookups[0].Taken || !lookups[1].Taken {
		t.Errorf("with another program's rule ahead the pass published %+v, want both lookups taken", lookups)
	}
}
