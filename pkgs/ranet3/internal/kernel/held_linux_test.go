// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"errors"
	"fmt"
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
// table and with it deleted, in the kernel the reconciler writes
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
			t.Fatalf("%s: main answered no lookup before the pair, so the probe shows nothing", family)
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
			t.Fatalf("%s with the pair: %s", family, how)
		}
		// the hold's unreachable route answers at 5397 ahead of the rule at 5398
		for _, src := range []netip.Addr{{}, uplinkSource} {
			if _, err := routeGet(src, held[family], ""); !errors.Is(err, unix.EHOSTUNREACH) {
				t.Fatalf("%s: a lookup from %s with the hold standing failed with %v, want EHOSTUNREACH from the mesh's table", family, src, err)
			}
		}
		if err := plat.DelRoute(hold); err != nil {
			t.Fatal(err)
		}
		if how := bypassed(); how != "" {
			t.Fatalf("%s with the hold route deleted: %s", family, how)
		}
		if _, err := routeGet(netip.Addr{}, held[family], ""); !errors.Is(err, unix.ENETUNREACH) {
			t.Fatalf("%s: the pair alone failed the lookup with %v, want ENETUNREACH from 5398", family, err)
		}
	}
}

// The pair refuses a held address whatever route of the mesh's table covers
// it, an exit's default, which 5440 looks up at every length, or a peer's
// prefix, which 5420 answers: with the hold's route standing a lookup ends
// unreachable at it, and with that route deleted 5398 refuses the lookup
// rather than 5397 answering it from the covering route. In IPv6 a
// source-specific unreachable route at the held host key keeps a lookup from
// another source off the hold's route, so 5398 refuses that lookup as well
// while the covering route stands.
func TestNetlinkHeldPairRefusesTheAddressAheadOfACoveringRouteOfTheMesh(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the real netlink path needs root on linux")
	}
	netnstest.EnterEmpty(t)
	const device = "ranettest0"
	createTUN(t, device)
	if err := netnstest.BringUp(device); err != nil {
		t.Fatal(err)
	}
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
	// a second tun stands for the uplink, whose addresses are sources of the host's own lookups
	createTUN(t, "up0")
	if err := netnstest.BringUp("up0"); err != nil {
		t.Fatal(err)
	}
	uplink := map[Family]netip.Prefix{FamilyIPv4: netip.MustParsePrefix("198.51.100.10/24"), FamilyIPv6: netip.MustParsePrefix("2001:db8:5::10/64")}
	if err := link.AddAddresses("up0", uplink[FamilyIPv4], uplink[FamilyIPv6]); err != nil {
		t.Fatal(err)
	}
	held := map[Family]netip.Addr{FamilyIPv4: netip.MustParseAddr("192.0.2.9"), FamilyIPv6: netip.MustParseAddr("2001:db8:9::9")}
	// the source of a peer's route selected at the held IPv6 address, as in the sourced restart cell
	sourced := netip.MustParsePrefix("2001:db8:20:1::/64")
	covers := []struct {
		name string
		at   map[Family]netip.Prefix
	}{
		{"an exit's default", map[Family]netip.Prefix{FamilyIPv4: netip.MustParsePrefix("0.0.0.0/0"), FamilyIPv6: netip.MustParsePrefix("::/0")}},
		{"a peer's covering prefix", map[Family]netip.Prefix{FamilyIPv4: netip.MustParsePrefix("192.0.2.0/24"), FamilyIPv6: netip.MustParsePrefix("2001:db8:9::/48")}},
	}
	for _, family := range []Family{FamilyIPv4, FamilyIPv6} {
		floor := schema.MinSubnetBits4 - 1
		if family == FamilyIPv6 {
			floor = schema.MinSubnetBits6 - 1
		}
		for _, rule := range []Rule{
			{Family: family, Priority: priorityMain, Table: schema.TableMain, suppress: SuppressUpTo(0)},
			{Family: family, Priority: priorityMesh, Table: DefaultTable, suppress: SuppressUpTo(floor)},
			{Family: family, Priority: priorityCatchAll, IIF: linuxLoopback, Table: DefaultTable},
		} {
			if err := plat.AddRule(rule); err != nil {
				t.Fatalf("install %s: %v", rule, err)
			}
		}
		sources := []netip.Addr{{}, uplink[family].Addr()}
		named := func(src netip.Addr) string {
			if !src.IsValid() {
				return "no source"
			}
			return src.String()
		}
		// refused is how a lookup of the held address from one of from got past
		// a refusal with want, or "" where each ended refused with want
		refused := func(want unix.Errno, from ...netip.Addr) string {
			for _, src := range from {
				matched, err := routeGet(src, held[family], "")
				switch {
				case err == nil:
					return fmt.Sprintf("a lookup from %s ended at %s %s", named(src), matched.Type, matched.Prefix)
				case !errors.Is(err, want):
					return fmt.Sprintf("a lookup from %s failed with %v, want %v", named(src), err, want)
				}
			}
			return ""
		}
		hold := Route{Destination: netip.PrefixFrom(held[family], held[family].BitLen()), Unreachable: true}
		pair := heldRules(DefaultTable, []netip.Addr{held[family]})
		for _, cover := range covers {
			route := Route{Destination: cover.at[family]}
			if err := plat.AddRoute(route); err != nil {
				t.Fatalf("%s: route %s out of the tun in the mesh's table: %v", family, route.Destination, err)
			}
			for _, src := range sources {
				if matched, err := routeGet(src, held[family], ""); err != nil || matched.Prefix != route.Destination {
					t.Fatalf("%s, %s: a lookup from %s before the pair ended at %v with %v, not at the covering route, so the probe shows nothing", family, cover.name, named(src), matched, err)
				}
			}
			for _, rule := range pair {
				if err := plat.AddRule(rule); err != nil {
					t.Fatalf("install %s: %v", rule, err)
				}
			}
			if err := plat.AddRoute(hold); err != nil {
				t.Fatalf("install the hold %s: %v", hold.Destination, err)
			}
			if how := refused(unix.EHOSTUNREACH, sources...); how != "" {
				t.Errorf("%s, %s, the hold standing: %s", family, cover.name, how)
			}
			if err := plat.DelRoute(hold); err != nil {
				t.Fatal(err)
			}
			if how := refused(unix.ENETUNREACH, sources...); how != "" {
				t.Errorf("%s, %s, the hold's route deleted: %s, want 5398's refusal ahead of 5397 answering from the covering route", family, cover.name, how)
			}
			if family == FamilyIPv6 {
				// the hold beside a source-specific unreachable route at the host key, as the speaker holds a selected route with a source
				fromPeer := Route{Destination: hold.Destination, Source: sourced, Unreachable: true}
				for _, route := range []Route{hold, fromPeer} {
					if err := plat.AddRoute(route); err != nil {
						t.Fatalf("install %s: %v", route, err)
					}
				}
				if how := refused(unix.ENETUNREACH, sources...); how != "" {
					t.Errorf("ipv6, %s, a route from %s at the held address beside the hold: %s, want 5398's refusal", cover.name, sourced, how)
				}
				if how := refused(unix.EHOSTUNREACH, sourced.Addr().Next()); how != "" {
					t.Errorf("ipv6, %s, a lookup from inside %s: %s", cover.name, sourced, how)
				}
				for _, route := range []Route{fromPeer, hold} {
					if err := plat.DelRoute(route); err != nil {
						t.Fatal(err)
					}
				}
			}
			for _, rule := range pair {
				if err := plat.DelRule(rule); err != nil {
					t.Fatal(err)
				}
			}
			if err := plat.DelRoute(route); err != nil {
				t.Fatal(err)
			}
		}
	}
}
