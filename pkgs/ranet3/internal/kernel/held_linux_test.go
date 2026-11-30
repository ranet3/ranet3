// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"errors"
	"net/netip"
	"os"
	"slices"
	"testing"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/netnstest"
	"ranet3.com/pkgs/ranet3/schema"
)

// The held pair reads back as written, and a lookup of a held address ends
// unreachable against a main route longer than /0 covering it and from an
// uplink source 5405 would send to main, with the hold's route in the mesh's
// table and with it deleted, which is the probe of Part C2 item 5 in the
// kernel the reconciler writes
func TestNetlinkHeldPairRefusesTheAddressAheadOfMain(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the real netlink path needs root on linux")
	}
	netnstest.EnterEmpty(t)
	const device = "ranettest0"
	createTUN(t, device)
	tbl, rt := platformFor(device)
	opened, err := newPlatform(tbl, rt)
	if err != nil {
		t.Fatalf("open the netlink platform: %v", err)
	}
	t.Cleanup(func() { _ = opened.Close() })
	plat := opened.(*netlinkPlatform)
	link, err := netnstest.OpenNetlink()
	if err != nil {
		t.Fatal(err)
	}
	defer link.Close()
	// a second tun stands for the uplink, and a platform on main writes its routes there
	createTUN(t, "up0")
	if err := netnstest.BringUp("up0"); err != nil {
		t.Fatal(err)
	}
	opened, err = newPlatform(Table{ID: schema.TableMain, Proto: DefaultProtocol}, Runtime{Interface: "up0"})
	if err != nil {
		t.Fatalf("open a platform on main: %v", err)
	}
	t.Cleanup(func() { _ = opened.Close() })
	mainTable := opened.(*netlinkPlatform)
	uplink := map[Family]netip.Prefix{FamilyIPv4: netip.MustParsePrefix("198.51.100.10/24"), FamilyIPv6: netip.MustParsePrefix("2001:db8:5::10/64")}
	if err := link.AddAddresses("up0", uplink[FamilyIPv4], uplink[FamilyIPv6]); err != nil {
		t.Fatal(err)
	}
	held := map[Family]netip.Addr{FamilyIPv4: netip.MustParseAddr("192.0.2.9"), FamilyIPv6: netip.MustParseAddr("2001:db8:9::9")}
	cover := map[Family]netip.Prefix{FamilyIPv4: netip.MustParsePrefix("192.0.2.0/24"), FamilyIPv6: netip.MustParsePrefix("2001:db8:9::/48")}
	for _, family := range []Family{FamilyIPv4, FamilyIPv6} {
		floor := schema.MinSubnetBits4 - 1
		if family == FamilyIPv6 {
			floor = schema.MinSubnetBits6 - 1
		}
		for _, rule := range []Rule{
			{Family: family, Priority: priorityUplinkSource, From: schema.PrefixFrom(netip.PrefixFrom(uplink[family].Addr(), uplink[family].Addr().BitLen())), IIF: linuxLoopback, Table: schema.TableMain},
			{Family: family, Priority: priorityMain, Table: schema.TableMain, suppress: SuppressUpTo(0)},
			{Family: family, Priority: priorityMesh, Table: DefaultTable, suppress: SuppressUpTo(floor)},
		} {
			if err := plat.AddRule(rule); err != nil {
				t.Fatalf("install %s: %v", rule, err)
			}
		}
		if err := mainTable.AddRoute(Route{Destination: cover[family]}); err != nil {
			t.Fatalf("route %s by the uplink in main: %v", cover[family], err)
		}
		hold := Route{Destination: netip.PrefixFrom(held[family], held[family].BitLen()), Unreachable: true}
		if err := plat.AddRoute(hold); err != nil {
			t.Fatalf("install the hold %s: %v", hold.Destination, err)
		}
		uplinkSource := uplink[family].Addr()
		bypassed := func() string {
			for _, src := range []netip.Addr{{}, uplinkSource} {
				if matched, err := routeGet(src, held[family], ""); err == nil {
					return "a lookup from " + src.String() + " ended at " + matched.Type + " " + matched.Prefix.String()
				} else if !errors.Is(err, unix.EHOSTUNREACH) && !errors.Is(err, unix.ENETUNREACH) {
					return "a lookup from " + src.String() + " failed otherwise: " + err.Error()
				}
			}
			return ""
		}
		if bypassed() == "" {
			t.Fatalf("ipv%s: main answered no lookup before the pair, so the probe shows nothing", family)
		}
		pair := heldRules(DefaultTable, []netip.Addr{held[family]})
		for _, rule := range pair {
			if err := plat.AddRule(rule); err != nil {
				t.Fatalf("install %s: %v", rule, err)
			}
		}
		rules, err := plat.Rules()
		if err != nil {
			t.Fatal(err)
		}
		for _, rule := range pair {
			if !slices.Contains(rules, rule) {
				t.Fatalf("%s did not read back among %v", rule, rules)
			}
		}
		if how := bypassed(); how != "" {
			t.Fatalf("ipv%s with the pair: %s", family, how)
		}
		// the hold's unreachable route answers at 5397 ahead of the rule at 5398
		for _, src := range []netip.Addr{{}, uplinkSource} {
			if _, err := routeGet(src, held[family], ""); !errors.Is(err, unix.EHOSTUNREACH) {
				t.Fatalf("ipv%s: a lookup from %s with the hold standing failed with %v, want EHOSTUNREACH from the mesh's table", family, src, err)
			}
		}
		if err := plat.DelRoute(hold); err != nil {
			t.Fatal(err)
		}
		if how := bypassed(); how != "" {
			t.Fatalf("ipv%s with the hold route deleted: %s", family, how)
		}
		if _, err := routeGet(netip.Addr{}, held[family], ""); !errors.Is(err, unix.ENETUNREACH) {
			t.Fatalf("ipv%s: the pair alone failed the lookup with %v, want ENETUNREACH from 5398", family, err)
		}
	}
}
