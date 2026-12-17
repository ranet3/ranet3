// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"net/netip"
	"slices"
	"syscall"
	"testing"

	"ranet3.com/pkgs/ranet3/schema"
)

// unicastAnswer is the kernel's answer of a unicast route of table at prefix out of device
func unicastAnswer(table uint32, prefix netip.Prefix, device string) BatchAnswer {
	return BatchAnswer{Route: MatchedRoute{Prefix: prefix, Table: table, Type: "unicast", NextHops: []NextHop{{Device: device}}}}
}

// two links of the host's own that carve the halves of an overlay prefix leave
// the hold no address outside them, so the pass asks inside each and finds
// another program's rule that takes the whole prefix
func TestHoldCarvedWholeStillFindsAnotherProgramsRule(t *testing.T) {
	halves := []netip.Prefix{prefix("198.51.100.1/25"), prefix("198.51.100.129/25")}
	links := []string{"lan0", "lan1"}
	for _, test := range []struct {
		name   string
		answer func(RouteRead) BatchAnswer
		taken  bool
	}{
		{"the host's own routes", func(read RouteRead) BatchAnswer {
			if halves[0].Masked().Contains(read.Destination) {
				return unicastAnswer(uint32(schema.TableMain), halves[0].Masked(), links[0])
			}
			return unicastAnswer(uint32(schema.TableMain), halves[1].Masked(), links[1])
		}, false},
		{"another program's rule ahead", func(RouteRead) BatchAnswer { return unicastAnswer(300, prefix("198.51.100.0/24"), "other0") }, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			reconciler, _, look := lookingHarness(t, Table{}, Runtime{
				Overlay: prefixes(prefix("198.51.100.0/24")),
				Network: func() NetworkState {
					return NetworkState{IPv4: NetworkFamily{Links: []Link{
						{Name: links[0], Prefixes: halves[:1]}, {Name: links[1], Prefixes: halves[1:]},
					}}}
				},
			})
			look.answer = test.answer
			err := reconciler.reconcile()
			want := []RouteRead{{Destination: addr("198.51.100.2")}, {Destination: addr("198.51.100.130")}}
			if len(look.asked) != 1 || !slices.Equal(look.asked[0], want) {
				t.Errorf("the pass asked %v, want %v", look.asked, want)
			}
			lookups := reconciler.Stats().Lookups
			if (err != nil) != test.taken || len(lookups) != 2 || lookups[0].Taken != test.taken || lookups[1].Taken != test.taken {
				t.Errorf("the pass returned %v and published %+v, want both lookups taken %v", err, lookups, test.taken)
			}
		})
	}
}

// a route inside a carve-out is the host's own only where it is the link's
// connected route in main or the local route of a held address, out of a live
// hop on the carve-out's link, so the pass finds another table, another link,
// another prefix, a gateway, a dead hop or a route that delivers nothing taken
func TestCarveOutAnsweredByAnotherRouteIsTaken(t *testing.T) {
	lan := prefix("198.51.100.1/25")
	connected := lan.Masked()
	main := uint32(schema.TableMain)
	through := func(prefix netip.Prefix, hop NextHop) BatchAnswer {
		return BatchAnswer{Route: MatchedRoute{Prefix: prefix, Table: main, Type: "unicast", NextHops: []NextHop{hop}}}
	}
	for _, test := range []struct {
		name   string
		inside BatchAnswer
		taken  bool
	}{
		{"main's connected route out of the link", unicastAnswer(main, connected, "lan0"), false},
		{"another table out of another link", unicastAnswer(300, connected, "other0"), true},
		{"another table out of the link", unicastAnswer(300, connected, "lan0"), true},
		{"main out of another link", unicastAnswer(main, connected, "other0"), true},
		{"main's default out of the link through a gateway", through(prefix("0.0.0.0/0"), NextHop{Device: "lan0", Gateway: addr("198.51.100.126")}), true},
		{"a longer route of main out of the link", unicastAnswer(main, prefix("198.51.100.0/26"), "lan0"), true},
		{"main's connected route on a dead hop", through(connected, NextHop{Device: "lan0", Dead: true}), true},
		{"a blackhole on the link", BatchAnswer{Route: MatchedRoute{Prefix: connected, Table: main, Type: "blackhole", NextHops: []NextHop{{Device: "lan0"}}}}, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			reconciler, _, look := lookingHarness(t, Table{}, Runtime{
				Overlay: prefixes(prefix("198.51.100.0/24")),
				Network: func() NetworkState {
					return NetworkState{IPv4: NetworkFamily{Links: []Link{{Name: "lan0", Prefixes: []netip.Prefix{lan}}}}}
				},
			})
			look.answer = func(read RouteRead) BatchAnswer {
				if lan.Masked().Contains(read.Destination) {
					return test.inside
				}
				return refused(syscall.EHOSTUNREACH)
			}
			err := reconciler.reconcile()
			lookups := reconciler.Stats().Lookups
			if (err != nil) != test.taken || len(lookups) != 2 || lookups[0].Taken || lookups[1].Prefix != lan.Masked() || lookups[1].Taken != test.taken {
				t.Errorf("the pass returned %v and published %+v, want the hold not taken and the carve-out taken %v", err, lookups, test.taken)
			}
		})
	}
}

// inside a carve-out a pass passes over each address a link that is down or the
// tun holds, as it does outside one, and asks on past each local route of one
// address that no reading lists and past the broadcast address, so it reads
// the link's own route or another program's at the first address past them.
// Where none is left it asks the link's own address
func TestPassAsksInsideACarveOutPastEachHeldAddress(t *testing.T) {
	const down, tun, missed = "idle0", "ranet0", "idle1"
	lan := prefix("198.51.100.1/29")
	main, other := unicastAnswer(uint32(schema.TableMain), lan.Masked(), "lan0"), unicastAnswer(300, lan.Masked(), "other0")
	for _, test := range []struct {
		name string
		// on is the link of each address past the LAN's own
		on    map[string]string
		rest  BatchAnswer
		asked []string
		taken bool
	}{
		{"a link that is down", map[string]string{"198.51.100.2": down}, main, []string{"198.51.100.3"}, false},
		{"a link that is down under another program's route", map[string]string{"198.51.100.2": down}, other, []string{"198.51.100.3"}, true},
		{"the tun", map[string]string{"198.51.100.2": tun}, main, []string{"198.51.100.3"}, false},
		{"the tun under another program's route", map[string]string{"198.51.100.2": tun}, other, []string{"198.51.100.3"}, true},
		{"another writer's local routes no link lists", map[string]string{"198.51.100.2": "lan0", "198.51.100.3": missed}, main, []string{"198.51.100.2", "198.51.100.3", "198.51.100.4"}, false},
		{"another writer's local route under another program's", map[string]string{"198.51.100.2": "lan0"}, other, []string{"198.51.100.2", "198.51.100.3"}, true},
		{"no address left", map[string]string{"198.51.100.2": down, "198.51.100.3": tun, "198.51.100.4": down, "198.51.100.5": down, "198.51.100.6": missed}, main, []string{"198.51.100.6", "198.51.100.7", "198.51.100.1"}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			var idle []netip.Addr
			for address, link := range test.on {
				if link == down {
					idle = append(idle, addr(address))
				}
			}
			reconciler, _, look := lookingHarness(t, Table{}, Runtime{
				Overlay: prefixes(prefix("198.51.100.0/24")),
				Network: func() NetworkState {
					return NetworkState{IPv4: NetworkFamily{Links: []Link{{Name: "lan0", Prefixes: []netip.Prefix{lan}}}, Down: idle}}
				},
			})
			for address, link := range test.on {
				if link == tun {
					look.byHand(netip.PrefixFrom(addr(address), 32), true)
				}
			}
			look.answer = func(read RouteRead) BatchAnswer {
				link, held := test.on[read.Destination.String()]
				switch {
				case read.Destination == lan.Addr():
					return deliveredBy(netip.PrefixFrom(read.Destination, 32), "lan0")
				case held:
					return deliveredBy(netip.PrefixFrom(read.Destination, 32), link)
				case read.Destination == lastAddress(lan):
					answer := deliveredBy(netip.PrefixFrom(read.Destination, 32), "lan0")
					answer.Route.Type = "broadcast"
					return answer
				case lan.Masked().Contains(read.Destination):
					return test.rest
				}
				return refused(syscall.EHOSTUNREACH)
			}
			err := reconciler.reconcile()
			var asked []string
			for _, batch := range look.asked {
				for _, read := range batch {
					if lan.Masked().Contains(read.Destination) {
						asked = append(asked, read.Destination.String())
					}
				}
			}
			if !slices.Equal(asked, test.asked) {
				t.Errorf("the pass asked %q inside the carve-out, want %q", asked, test.asked)
			}
			lookups := reconciler.Stats().Lookups
			if (err != nil) != test.taken || len(lookups) != 2 || lookups[0].Taken || lookups[1].Prefix != lan.Masked() || lookups[1].Address.String() != test.asked[len(test.asked)-1] || lookups[1].Taken != test.taken {
				t.Errorf("the pass returned %v and published %+v, want the hold not taken and the carve-out taken %v", err, lookups, test.taken)
			}
		})
	}
}

// a carve-out whose every address the host holds is asked at its held address,
// where only the local route of that address alone on the link that holds it
// is the host's own, and one of more delivers the rest of it here as well
func TestCarveOutOfHeldAddressesTakesOnlyItsOwnLocalRoute(t *testing.T) {
	held := prefix("198.51.100.1/32")
	local := func(over netip.Prefix, device string) BatchAnswer {
		return BatchAnswer{Route: MatchedRoute{Prefix: over, Table: uint32(schema.TableLocal), Type: "local", NextHops: []NextHop{{Device: device}}}}
	}
	for _, test := range []struct {
		name   string
		inside BatchAnswer
		taken  bool
	}{
		{"the local route on the link that holds it", local(held, "lan0"), false},
		{"a local route on another link", local(held, "other0"), true},
		{"a local route of more than the address on the link that holds it", local(prefix("198.51.100.0/30"), "lan0"), true},
		{"another table out of the link", unicastAnswer(300, held, "lan0"), true},
	} {
		t.Run(test.name, func(t *testing.T) {
			reconciler, _, look := lookingHarness(t, Table{}, Runtime{
				Overlay: prefixes(prefix("198.51.100.0/24")),
				Network: func() NetworkState {
					return NetworkState{IPv4: NetworkFamily{Links: []Link{{Name: "lan0", Prefixes: []netip.Prefix{held}}}}}
				},
			})
			look.answer = func(read RouteRead) BatchAnswer {
				if read.Destination == held.Addr() {
					return test.inside
				}
				return refused(syscall.EHOSTUNREACH)
			}
			err := reconciler.reconcile()
			want := []RouteRead{{Destination: addr("198.51.100.2")}, {Destination: held.Addr()}}
			if len(look.asked) != 1 || !slices.Equal(look.asked[0], want) {
				t.Errorf("the pass asked %v, want %v", look.asked, want)
			}
			lookups := reconciler.Stats().Lookups
			if (err != nil) != test.taken || len(lookups) != 2 || lookups[0].Taken || lookups[1].Prefix != held || lookups[1].Taken != test.taken {
				t.Errorf("the pass returned %v and published %+v, want the hold not taken and the carve-out taken %v", err, lookups, test.taken)
			}
		})
	}
}
