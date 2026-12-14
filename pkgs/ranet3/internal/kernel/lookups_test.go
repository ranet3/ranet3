// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"syscall"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/egress"
	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/schema"
)

// lookingKernel is the fake kernel with the lookup half, answering each read
// by answer, or the whole batch by err, and recording every batch it was asked
type lookingKernel struct {
	*fakeKernel
	answer func(RouteRead) BatchAnswer
	err    error
	asked  [][]RouteRead
}

func (k *lookingKernel) lookups(reads []RouteRead) ([]BatchAnswer, error) {
	k.asked = append(k.asked, slices.Clone(reads))
	if k.err != nil {
		return nil, k.err
	}
	answers := make([]BatchAnswer, len(reads))
	for i, read := range reads {
		answers[i] = k.answer(read)
	}
	return answers, nil
}

// lookingHarness is harness over a lookingKernel whose every lookup the mesh's
// table answers through the tun
func lookingHarness(t *testing.T, tbl Table, rt Runtime) (*Reconciler, *netstack.RouteTable, *lookingKernel) {
	t.Helper()
	if rt.Interface == "" {
		rt.Interface = "ranet0"
	}
	tbl = tbl.Normalized()
	table := netstack.NewRouteTable()
	look := &lookingKernel{fakeKernel: newFakeKernel(t), answer: func(RouteRead) BatchAnswer {
		return answeredBy(uint32(tbl.ID), rt.Interface)
	}}
	return newReconciler(tbl, rt, tbl.Assigned(rt.Announced), table, look), table, look
}

func refused(errno syscall.Errno) BatchAnswer {
	return BatchAnswer{Err: fmt.Errorf("kernel: look up the route: %w", errno)}
}

// answeredBy is the kernel's answer of table's default out of device
func answeredBy(table uint32, device string) BatchAnswer {
	return unicastAnswer(table, prefix("0.0.0.0/0"), device)
}

// deliveredBy is the kernel's answer of local's route at prefix on device
func deliveredBy(prefix netip.Prefix, device string) BatchAnswer {
	return BatchAnswer{Route: MatchedRoute{Prefix: prefix, Table: uint32(schema.TableLocal), Type: "local", NextHops: []NextHop{{Device: device}}}}
}

// bareSends is a send to each address carrying neither a source nor an interface
func bareSends(addresses ...netip.Addr) []Send {
	sends := make([]Send, len(addresses))
	for i, address := range addresses {
		sends[i] = Send{Destination: address}
	}
	return sends
}

// each answer the kernel gives a lookup is judged as routing.md's lookups end:
// an overlay lookup is the mesh's when it leaves through the tun, whatever
// table answers, but by a local route of more than one address, or its hold
// refuses, and taken by anything else, while the underlay's marked lookup is
// taken only when it leaves through the tun. The overlay's answer names the
// route it matched, so a route over a whole prefix reads apart from one held
// address
func TestLookupAnswersAreJudgedByWhereTheyEnd(t *testing.T) {
	const mesh, tun = 200, "ranet0"
	overlay := prefix("192.0.2.0/24")
	localIn := func(table uint32, prefix netip.Prefix) BatchAnswer {
		return BatchAnswer{Route: MatchedRoute{Prefix: prefix, Table: table, Type: "local", NextHops: []NextHop{{Device: tun}}}}
	}
	for _, test := range []struct {
		name          string
		answer        BatchAnswer
		taken         bool
		text          string
		underlayTaken bool
		underlayText  string
	}{
		{"the mesh's table", unicastAnswer(mesh, overlay, tun), false, "192.0.2.0/24 dev ranet0 table 200", true, "table 200 dev ranet0"},
		{"main on the tun", unicastAnswer(uint32(schema.TableMain), overlay, tun), false, "192.0.2.0/24 dev ranet0 table main", true, "table main dev ranet0"},
		{"the hold", refused(syscall.EHOSTUNREACH), false, "a refusal (no route to host)", false, "a refusal (no route to host)"},
		{"local on the tun", deliveredBy(prefix("192.0.2.1/32"), tun), false, "local 192.0.2.1/32 dev ranet0 table local", false, "table local dev ranet0"},
		{"one address local on another device", deliveredBy(prefix("192.0.2.1/32"), "eth0"), true, "local 192.0.2.1/32 dev eth0 table local", false, "table local dev eth0"},
		{"the whole prefix local", deliveredBy(overlay, "lo"), true, "local 192.0.2.0/24 dev lo table local", false, "table local dev lo"},
		{"the whole prefix local on the tun", deliveredBy(overlay, tun), true, "local 192.0.2.0/24 dev ranet0 table local", false, "table local dev ranet0"},
		{"the whole prefix local on the tun in another table", localIn(300, overlay), true, "local 192.0.2.0/24 dev ranet0 table 300", true, "table 300 dev ranet0"},
		{"the whole IPv6 prefix local on the tun", deliveredBy(prefix("3fff::/20"), tun), true, "local 3fff::/20 dev ranet0 table local", false, "table local dev ranet0"},
		{"one address local on the tun in another table", localIn(300, prefix("192.0.2.1/32")), false, "local 192.0.2.1/32 dev ranet0 table 300", true, "table 300 dev ranet0"},
		{"wg-quick's table", answeredBy(51820, "wg0"), true, "0.0.0.0/0 dev wg0 table 51820", false, "table 51820 dev wg0"},
		{"tailscale's table", answeredBy(52, "tailscale0"), true, "0.0.0.0/0 dev tailscale0 table 52", false, "table 52 dev tailscale0"},
		{"main", answeredBy(uint32(schema.TableMain), "eth0"), true, "0.0.0.0/0 dev eth0 table main", false, "table main dev eth0"},
		{"a prohibit rule", refused(syscall.EACCES), true, "a refusal (permission denied)", false, "a refusal (permission denied)"},
		{"an unreachable rule", refused(syscall.ENETUNREACH), true, "a refusal (network is unreachable)", false, "a refusal (network is unreachable)"},
		{"a blackhole rule", refused(syscall.EINVAL), true, "a refusal (invalid argument)", false, "a refusal (invalid argument)"},
	} {
		if text, taken := judgeLookup(false, test.answer, tun); taken != test.taken || text != test.text {
			t.Errorf("%s inside the overlay: judged %q taken %v, want %q taken %v", test.name, text, taken, test.text, test.taken)
		}
		if text, taken := judgeLookup(true, test.answer, tun); taken != test.underlayTaken || text != test.underlayText {
			t.Errorf("%s under the mark: judged %q taken %v, want %q taken %v", test.name, text, taken, test.underlayText, test.underlayTaken)
		}
	}
}

// firstAddress is the first address of ranges, and false where they hold none
func firstAddress(ranges []egress.Range) (netip.Addr, bool) {
	if len(ranges) == 0 {
		return netip.Addr{}, false
	}
	return ranges[0].First, true
}

// an overlay lookup asks the first address past the network address that no
// assigned prefix holds, else the first no assigned address equals, the one
// address of a full-length prefix, the network address where it alone is not
// assigned, and none where every address is
func TestLookupAddressSkipsTheNetworkAddressAndEveryAssignedOne(t *testing.T) {
	for _, test := range []struct {
		prefix   netip.Prefix
		assigned []netip.Prefix
		want     netip.Addr
	}{
		{prefix("192.0.2.0/24"), []netip.Prefix{prefix("192.0.2.1/32")}, addr("192.0.2.2")},
		{prefix("192.0.2.0/24"), []netip.Prefix{prefix("192.0.2.1/25")}, addr("192.0.2.128")},
		{prefix("192.0.2.0/24"), []netip.Prefix{prefix("192.0.2.1/26"), prefix("192.0.2.70/26")}, addr("192.0.2.128")},
		{prefix("192.0.2.0/24"), []netip.Prefix{prefix("192.0.2.1/24"), prefix("192.0.2.2/32")}, addr("192.0.2.3")},
		{prefix("192.0.2.0/24"), []netip.Prefix{prefix("192.0.2.1/23")}, addr("192.0.2.2")},
		{prefix("3fff::/20"), []netip.Prefix{prefix("3fff::1/64")}, addr("3fff:0:0:1::")},
		{prefix("192.0.2.0/24"), nil, addr("192.0.2.1")},
		{prefix("192.0.2.7/32"), nil, addr("192.0.2.7")},
		{prefix("192.0.2.7/32"), []netip.Prefix{prefix("192.0.2.7/32")}, netip.Addr{}},
		{prefix("192.0.2.0/31"), []netip.Prefix{prefix("192.0.2.1/32")}, addr("192.0.2.0")},
		{prefix("192.0.2.0/31"), []netip.Prefix{prefix("192.0.2.1/31")}, addr("192.0.2.0")},
		{prefix("192.0.2.0/31"), []netip.Prefix{prefix("192.0.2.0/32"), prefix("192.0.2.1/32")}, netip.Addr{}},
		{prefix("2001:db8::/127"), []netip.Prefix{prefix("2001:db8::1/128")}, addr("2001:db8::")},
		{prefix("3fff::/20"), []netip.Prefix{prefix("3fff::1/128")}, addr("3fff::2")},
		{prefix("3fff::/20"), nil, addr("3fff::1")},
	} {
		wide, single := pastAssigned(test.assigned, nil, nil)
		got, ok := firstAddress(lookupRanges(test.prefix, wide, single))
		if got != test.want || ok != test.want.IsValid() {
			t.Errorf("%s with %v assigned asks %v (%v), want %v", test.prefix, test.assigned, got, ok, test.want)
		}
	}
}

// an overlay lookup passes over each address a link holds, however many in a
// row, as it does over each address cap.table assigns, and asks past the
// whole of an assigned prefix alone
func TestLookupAddressPassesOverEachHeldAddress(t *testing.T) {
	var run []netip.Addr
	for address := addr("192.0.2.1"); address != addr("192.0.2.255"); address = address.Next() {
		run = append(run, address)
	}
	for _, test := range []struct {
		name     string
		prefix   netip.Prefix
		assigned []netip.Prefix
		held     []netip.Addr
		want     netip.Addr
	}{
		{"one held", prefix("192.0.2.0/24"), nil, []netip.Addr{addr("192.0.2.1")}, addr("192.0.2.2")},
		{"a run held out of order", prefix("192.0.2.0/24"), nil, []netip.Addr{addr("192.0.2.3"), addr("192.0.2.1"), addr("192.0.2.2")}, addr("192.0.2.4")},
		{"a run held past an assigned prefix", prefix("192.0.2.0/24"), []netip.Prefix{prefix("192.0.2.1/26")}, []netip.Addr{addr("192.0.2.64"), addr("192.0.2.65")}, addr("192.0.2.66")},
		{"the held address of an assigned prefix alone", prefix("192.0.2.0/24"), []netip.Prefix{prefix("192.0.2.1/24")}, []netip.Addr{addr("192.0.2.2")}, addr("192.0.2.3")},
		{"every address but the network address", prefix("192.0.2.0/24"), nil, append(run, addr("192.0.2.255")), addr("192.0.2.0")},
		{"another family's", prefix("3fff::/20"), nil, []netip.Addr{addr("192.0.2.1"), addr("3fff::1")}, addr("3fff::2")},
	} {
		wide, single := pastAssigned(test.assigned, addressRanges(test.held), nil)
		if got, ok := firstAddress(lookupRanges(test.prefix, wide, single)); got != test.want || !ok {
			t.Errorf("%s: %s asks %v (%v), want %v", test.name, test.prefix, got, ok, test.want)
		}
	}
}

// an overlay lookup asks past every carve-out as it does past an assigned
// prefix, and where carve-outs leave only an assigned prefix it asks the first
// address of it no assignment equals
func TestLookupAddressSkipsEveryCarveOut(t *testing.T) {
	for _, test := range []struct {
		prefix   netip.Prefix
		assigned []netip.Prefix
		carved   []netip.Prefix
		want     netip.Addr
	}{
		{prefix("198.51.100.0/24"), nil, []netip.Prefix{prefix("198.51.100.0/25")}, addr("198.51.100.128")},
		{prefix("198.51.100.0/24"), []netip.Prefix{prefix("198.51.100.128/26")}, []netip.Prefix{prefix("198.51.100.0/25")}, addr("198.51.100.192")},
		{prefix("198.51.100.0/24"), []netip.Prefix{prefix("198.51.100.128/25")}, []netip.Prefix{prefix("198.51.100.0/25")}, addr("198.51.100.129")},
		{prefix("198.51.100.0/24"), nil, []netip.Prefix{prefix("198.51.100.0/25"), prefix("198.51.100.128/25")}, netip.Addr{}},
		{prefix("2001:db8::/48"), nil, []netip.Prefix{prefix("2001:db8::/49")}, addr("2001:db8:0:8000::")},
	} {
		wide, single := pastAssigned(test.assigned, nil, test.carved)
		got, ok := firstAddress(lookupRanges(test.prefix, wide, single))
		if got != test.want || ok != test.want.IsValid() {
			t.Errorf("%s with %v assigned and %v carved asks %v (%v), want %v", test.prefix, test.assigned, test.carved, got, ok, test.want)
		}
	}
}

// a link of the host's own inside an overlay prefix is a carve-out its route
// answers outside the mesh, so the pass asks into the hold past it, asks
// inside it apart, and stands
func TestPassAsksIntoTheHoldPastTheHostsOwnLink(t *testing.T) {
	lan := prefix("198.51.100.1/25")
	reconciler, _, look := lookingHarness(t, Table{}, Runtime{
		Overlay: prefixes(prefix("198.51.100.0/24")),
		Network: func() NetworkState {
			return NetworkState{IPv4: NetworkFamily{Links: []Link{{Name: "lan0", Prefixes: []netip.Prefix{lan}}}}}
		},
	})
	look.answer = func(read RouteRead) BatchAnswer {
		if lan.Masked().Contains(read.Destination) {
			return unicastAnswer(uint32(schema.TableMain), lan.Masked(), "lan0")
		}
		return refused(syscall.EHOSTUNREACH)
	}
	if err := reconciler.reconcile(); err != nil {
		t.Fatal(err)
	}
	want := []RouteRead{{Destination: addr("198.51.100.128")}, {Destination: addr("198.51.100.2")}}
	if len(look.asked) != 1 || !slices.Equal(look.asked[0], want) {
		t.Errorf("the pass asked %v, want %v", look.asked, want)
	}
	if lookups := reconciler.Stats().Lookups; len(lookups) != 2 || lookups[0].Taken || lookups[1].Taken {
		t.Errorf("the pass published %+v, want the hold asked past the link and the link's own route inside it, neither taken", lookups)
	}
}

// a pass asks into each overlay hold it installed, at the address the
// assignments leave free
func TestPassAsksIntoEachOverlayHoldItInstalled(t *testing.T) {
	overlay := prefixes(prefix("192.0.2.0/24"), prefix("3fff::/20"))
	reconciler, _, look := lookingHarness(t,
		Table{Addresses: prefixes(prefix("192.0.2.1/32"), prefix("3fff::1/128"))},
		Runtime{Overlay: overlay})
	if err := reconciler.reconcile(); err != nil {
		t.Fatal(err)
	}
	if len(look.asked) != 1 {
		t.Fatalf("the pass asked %d batches, want 1", len(look.asked))
	}
	want := []RouteRead{{Destination: addr("192.0.2.2")}, {Destination: addr("3fff::2")}}
	if !slices.Equal(look.asked[0], want) {
		t.Errorf("the pass asked %v, want %v", look.asked[0], want)
	}
	lookups := reconciler.Stats().Lookups
	if len(lookups) != 2 || lookups[0].Prefix != prefix("192.0.2.0/24") || lookups[1].Prefix != prefix("3fff::/20") || lookups[0].Taken || lookups[1].Taken {
		t.Errorf("the pass published %+v, want both holds asked and neither taken", lookups)
	}
}

// a pass passes over each address the tun holds and no more of its prefix, so
// it asks where the configured addresses alone would: inside the /25 another
// writer holds the configured address at, inside the /64 of another writer's
// address, and past a configured /25, and finds another program's host route
// out of eth0 there taken
func TestPassAsksWhereTheConfiguredAddressesLeaveRoom(t *testing.T) {
	for _, test := range []struct {
		overlay, configured, other netip.Prefix
		want                       netip.Addr
	}{
		{prefix("192.0.2.0/24"), prefix("192.0.2.1/24"), prefix("192.0.2.1/25"), addr("192.0.2.2")},
		{prefix("3fff::/20"), prefix("3fff::1/128"), prefix("3fff::5/64"), addr("3fff::2")},
		{prefix("192.0.2.0/24"), prefix("192.0.2.1/25"), netip.Prefix{}, addr("192.0.2.128")},
	} {
		reconciler, _, look := lookingHarness(t, Table{Addresses: prefixes(test.configured)}, Runtime{Overlay: prefixes(test.overlay)})
		if test.other.IsValid() {
			look.byHand(test.other, true)
		}
		look.answer = func(read RouteRead) BatchAnswer {
			if read.Destination == test.want {
				return answeredBy(uint32(schema.TableMain), "eth0")
			}
			return refused(syscall.EHOSTUNREACH)
		}
		if err := reconciler.reconcile(); err == nil {
			t.Errorf("%s configured and %v held by another writer: the pass reported success, want the host route at %s taken", test.configured, test.other, test.want)
		}
		if lookups := reconciler.Stats().Lookups; len(lookups) != 1 || lookups[0].Address != test.want || !lookups[0].Taken {
			t.Errorf("%s configured and %v held by another writer: the pass published %+v, want %s asked and taken", test.configured, test.other, lookups, test.want)
		}
	}
}

// a pass passes over each address the loopback link holds and no more of its
// network, so an address set with the prefix's length leaves the next one
// asked, where a route of that length takes the prefix, and it asks nothing
// of a prefix whose every address the host holds
func TestPassAsksPastEachAddressTheLoopbackHolds(t *testing.T) {
	for _, test := range []struct {
		name    string
		overlay netip.Prefix
		held    []netip.Prefix
		want    netip.Addr
	}{
		{"one address", prefix("192.0.2.0/24"), []netip.Prefix{prefix("192.0.2.1/32")}, addr("192.0.2.2")},
		{"two addresses", prefix("192.0.2.0/24"), []netip.Prefix{prefix("192.0.2.1/32"), prefix("192.0.2.2/32")}, addr("192.0.2.3")},
		{"an address with the prefix's length", prefix("192.0.2.0/24"), []netip.Prefix{prefix("192.0.2.1/24")}, addr("192.0.2.2")},
		{"an address with the length of half the prefix", prefix("192.0.2.0/24"), []netip.Prefix{prefix("192.0.2.1/25")}, addr("192.0.2.2")},
		{"an address past the asked one", prefix("192.0.2.0/24"), []netip.Prefix{prefix("192.0.2.17/32")}, addr("192.0.2.1")},
		{"an IPv6 address", prefix("3fff::/20"), []netip.Prefix{prefix("3fff::1/64")}, addr("3fff::2")},
		{"a /31's far address with its length", prefix("192.0.2.0/31"), []netip.Prefix{prefix("192.0.2.1/31")}, addr("192.0.2.0")},
		{"the one address of the prefix", prefix("192.0.2.7/32"), []netip.Prefix{prefix("192.0.2.7/32")}, netip.Addr{}},
	} {
		t.Run(test.name, func(t *testing.T) {
			reconciler, _, look := lookingHarness(t, Table{}, Runtime{Overlay: prefixes(test.overlay), Network: func() NetworkState {
				links := []Link{{Name: Loopback, Prefixes: test.held}}
				if test.overlay.Addr().Is6() {
					return NetworkState{IPv6: NetworkFamily{Links: links}}
				}
				return NetworkState{IPv4: NetworkFamily{Links: links}}
			}})
			look.answer = func(read RouteRead) BatchAnswer {
				if slices.ContainsFunc(test.held, func(held netip.Prefix) bool { return held.Addr() == read.Destination }) {
					return deliveredBy(netip.PrefixFrom(read.Destination, read.Destination.BitLen()), Loopback)
				}
				return refused(syscall.EHOSTUNREACH)
			}
			if err := reconciler.reconcile(); err != nil {
				t.Errorf("the pass returned %v, want the held addresses passed over", err)
			}
			if len(look.asked) > 1 {
				t.Errorf("the pass asked %v, want no address the link lists", look.asked)
			}
			var got []netip.Addr
			for _, lookup := range reconciler.Stats().Lookups {
				got = append(got, lookup.Address)
			}
			var want []netip.Addr
			if test.want.IsValid() {
				want = append(want, test.want)
			}
			if !slices.Equal(got, want) {
				t.Errorf("the pass asked %v, want %v", got, want)
			}
		})
	}
}

// a pass whose address step lists nothing, cap.table assigning nothing, lists
// the tun for its lookups and passes over an address another writer set there,
// so it reads the rest of the prefix free or taken as it stands, and so does
// the next pass, whose listing fails, once local answers that address
func TestLookupsListTheTunWhereThePassDidNot(t *testing.T) {
	for _, test := range []struct {
		name  string
		rest  BatchAnswer
		taken bool
	}{
		{"the rest held", refused(syscall.EHOSTUNREACH), false},
		{"the rest taken", unicastAnswer(300, prefix("192.0.2.0/24"), "other0"), true},
	} {
		t.Run(test.name, func(t *testing.T) {
			reconciler, _, look := lookingHarness(t, Table{}, Runtime{Overlay: prefixes(prefix("192.0.2.0/24"))})
			look.byHand(prefix("192.0.2.1/32"), true)
			look.answer = func(read RouteRead) BatchAnswer {
				if read.Destination == addr("192.0.2.1") {
					return deliveredBy(prefix("192.0.2.1/32"), "ranet0")
				}
				return test.rest
			}
			held, next := []RouteRead{{Destination: addr("192.0.2.1")}}, []RouteRead{{Destination: addr("192.0.2.2")}}
			for _, pass := range []struct {
				name    string
				listing error
				asked   [][]RouteRead
			}{
				{"a pass that lists the tun", nil, [][]RouteRead{next}},
				{"a pass whose listing fails", errors.New("netlink says no"), [][]RouteRead{held, next}},
			} {
				look.failAddrs, look.asked = pass.listing, nil
				if err := reconciler.reconcile(); (err != nil) != test.taken {
					t.Errorf("%s returned %v, want an error %v", pass.name, err, test.taken)
				}
				if !slices.EqualFunc(look.asked, pass.asked, slices.Equal) {
					t.Errorf("%s asked %v, want %v", pass.name, look.asked, pass.asked)
				}
				if lookups := reconciler.Stats().Lookups; len(lookups) != 1 || lookups[0].Address != addr("192.0.2.2") || lookups[0].Taken != test.taken {
					t.Errorf("%s published %+v, want 192.0.2.2 asked and taken %v", pass.name, lookups, test.taken)
				}
			}
		})
	}
}

// a pass passes over each address a link that is down holds, which local goes
// on answering, in either family
func TestPassAsksPastEachAddressALinkThatIsDownHolds(t *testing.T) {
	for _, overlay := range []netip.Prefix{prefix("192.0.2.0/24"), prefix("3fff::/20")} {
		down := []netip.Addr{overlay.Addr().Next(), overlay.Addr().Next().Next()}
		reconciler, _, look := lookingHarness(t, Table{}, Runtime{Overlay: prefixes(overlay), Network: func() NetworkState {
			if overlay.Addr().Is6() {
				return NetworkState{IPv6: NetworkFamily{Down: down}}
			}
			return NetworkState{IPv4: NetworkFamily{Down: down}}
		}})
		look.answer = func(read RouteRead) BatchAnswer {
			if slices.Contains(down, read.Destination) {
				return deliveredBy(netip.PrefixFrom(read.Destination, read.Destination.BitLen()), "dummy0")
			}
			return refused(syscall.EHOSTUNREACH)
		}
		if err := reconciler.reconcile(); err != nil {
			t.Errorf("%s: the pass returned %v, want the addresses of the link that is down passed over", overlay, err)
		}
		if lookups := reconciler.Stats().Lookups; len(lookups) != 1 || len(look.asked) != 1 || lookups[0].Address != down[1].Next() {
			t.Errorf("%s: the pass asked %v and published %+v, want %s asked alone", overlay, look.asked, lookups, down[1].Next())
		}
	}
}

// a pass whose lookup ends at a local route of one address that no reading
// lists asks that lookup again at the next address left to it, beside every
// other such lookup in one batch, until the answer is anything else, which it
// judges, or no address is left, where it asks nothing of the prefix. The local
// table's broadcast route of one address counts as a local one, and another
// table's is judged
func TestPassAsksOnPastEachAddressItsReadingMissed(t *testing.T) {
	overlay4, overlay6, pair, single := prefix("192.0.2.0/24"), prefix("3fff::/20"), prefix("198.51.100.0/31"), prefix("203.0.113.7/32")
	broadcast := func(table uint32) BatchAnswer {
		return BatchAnswer{Route: MatchedRoute{Prefix: single, Table: table, Type: "broadcast", NextHops: []NextHop{{Device: "other0"}}}}
	}
	reads := func(addresses ...string) []RouteRead {
		out := make([]RouteRead, len(addresses))
		for i, address := range addresses {
			out[i].Destination = addr(address)
		}
		return out
	}
	for _, test := range []struct {
		name    string
		overlay []netip.Prefix
		missed  []netip.Addr
		rest    BatchAnswer
		asked   [][]RouteRead
		// want is the address each published lookup asked
		want  []netip.Addr
		taken bool
	}{
		{"nothing missed", []netip.Prefix{overlay4}, nil, refused(syscall.EHOSTUNREACH), [][]RouteRead{reads("192.0.2.1")}, []netip.Addr{addr("192.0.2.1")}, false},
		{"a run in a row", []netip.Prefix{overlay4}, []netip.Addr{addr("192.0.2.1"), addr("192.0.2.2"), addr("192.0.2.3")}, refused(syscall.EHOSTUNREACH),
			[][]RouteRead{reads("192.0.2.1"), reads("192.0.2.2"), reads("192.0.2.3"), reads("192.0.2.4")}, []netip.Addr{addr("192.0.2.4")}, false},
		{"the rest taken", []netip.Prefix{overlay4}, []netip.Addr{addr("192.0.2.1")}, unicastAnswer(300, overlay4, "other0"),
			[][]RouteRead{reads("192.0.2.1"), reads("192.0.2.2")}, []netip.Addr{addr("192.0.2.2")}, true},
		{"the rest local as one route", []netip.Prefix{overlay4}, []netip.Addr{addr("192.0.2.1")}, deliveredBy(overlay4, Loopback),
			[][]RouteRead{reads("192.0.2.1"), reads("192.0.2.2")}, []netip.Addr{addr("192.0.2.2")}, true},
		{"the rest refused by another program's rule", []netip.Prefix{overlay4}, []netip.Addr{addr("192.0.2.1")}, refused(syscall.EACCES),
			[][]RouteRead{reads("192.0.2.1"), reads("192.0.2.2")}, []netip.Addr{addr("192.0.2.2")}, true},
		{"two prefixes of unlike runs", []netip.Prefix{overlay4, overlay6}, []netip.Addr{addr("192.0.2.1"), addr("3fff::1"), addr("3fff::2")}, refused(syscall.EHOSTUNREACH),
			[][]RouteRead{reads("192.0.2.1", "3fff::1"), reads("192.0.2.2", "3fff::2"), reads("3fff::3")}, []netip.Addr{addr("192.0.2.2"), addr("3fff::3")}, false},
		{"the network address left alone", []netip.Prefix{pair}, []netip.Addr{addr("198.51.100.1")}, refused(syscall.EHOSTUNREACH),
			[][]RouteRead{reads("198.51.100.1"), reads("198.51.100.0")}, []netip.Addr{addr("198.51.100.0")}, false},
		{"every address", []netip.Prefix{pair}, []netip.Addr{addr("198.51.100.0"), addr("198.51.100.1")}, refused(syscall.EHOSTUNREACH),
			[][]RouteRead{reads("198.51.100.1"), reads("198.51.100.0")}, nil, false},
		{"the local table's broadcast route", []netip.Prefix{single}, nil, broadcast(uint32(schema.TableLocal)), [][]RouteRead{reads("203.0.113.7")}, nil, false},
		{"another table's broadcast route", []netip.Prefix{single}, nil, broadcast(300), [][]RouteRead{reads("203.0.113.7")}, []netip.Addr{addr("203.0.113.7")}, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			reconciler, _, look := lookingHarness(t, Table{}, Runtime{Overlay: prefixes(test.overlay...)})
			look.answer = func(read RouteRead) BatchAnswer {
				if slices.Contains(test.missed, read.Destination) {
					return deliveredBy(netip.PrefixFrom(read.Destination, read.Destination.BitLen()), "dummy0")
				}
				return test.rest
			}
			if err := reconciler.reconcile(); (err != nil) != test.taken {
				t.Errorf("the pass returned %v, want an error %v", err, test.taken)
			}
			if !slices.EqualFunc(look.asked, test.asked, slices.Equal) {
				t.Errorf("the pass asked %v, want %v", look.asked, test.asked)
			}
			var got []netip.Addr
			for _, lookup := range reconciler.Stats().Lookups {
				got = append(got, lookup.Address)
				if lookup.Taken != test.taken {
					t.Errorf("the pass published %+v, want taken %v", lookup, test.taken)
				}
			}
			if !slices.Equal(got, test.want) {
				t.Errorf("the pass published lookups of %v, want %v", got, test.want)
			}
		})
	}
}

// a later batch of one pass that fails is the pass's failure, and leaves the
// last answers published as a first batch that fails does
func TestFailedLaterBatchFailsThePass(t *testing.T) {
	reconciler, _, look := lookingHarness(t, Table{}, Runtime{Overlay: prefixes(prefix("192.0.2.0/24"))})
	if err := reconciler.reconcile(); err != nil {
		t.Fatal(err)
	}
	before := reconciler.Stats().Lookups
	later := errors.New("netlink says no")
	look.asked = nil
	look.answer = func(read RouteRead) BatchAnswer {
		look.err = later
		return deliveredBy(netip.PrefixFrom(read.Destination, read.Destination.BitLen()), "dummy0")
	}
	if err := reconciler.reconcile(); !errors.Is(err, later) || len(look.asked) != 2 {
		t.Errorf("the pass asked %v and returned %v, want its second batch's %v", look.asked, err, later)
	}
	if got := reconciler.Stats().Lookups; !slices.Equal(got, before) || len(got) != 1 {
		t.Errorf("the pass published %+v, want the last answers %+v", got, before)
	}
}

// the underlay's marked lookup asks each distinct live endpoint once, in
// address order, whatever the mesh's table holds, and a taken lookup no
// longer asked clears once
func TestPassAsksEveryLiveEndpointUnderTheMark(t *testing.T) {
	sends := bareSends(addr("2001:db8:a::7"), addr("203.0.113.70"), addr("198.51.100.7"), addr("2001:db8:a::7"), addr("203.0.113.70"))
	bus := events.New()
	reconciler, _, look := lookingHarness(t, Table{}, Runtime{Sends: func() []Send { return sends }, Events: bus})
	if err := reconciler.reconcile(); err == nil {
		t.Fatal("the pass with taken underlay lookups reported success")
	}
	var want []RouteRead
	for _, endpoint := range []string{"198.51.100.7", "203.0.113.70", "2001:db8:a::7"} {
		want = append(want, RouteRead{Destination: addr(endpoint), Mark: schema.UnderlayMark})
	}
	if len(look.asked) != 1 || !slices.Equal(look.asked[0], want) {
		t.Fatalf("the pass asked %v, want %v", look.asked, want)
	}
	if got := reconciler.Stats().Lookups; len(got) != 3 || !got[0].Underlay() || !got[0].Taken || got[0].Family != FamilyIPv4 || got[2].Family != FamilyIPv6 {
		t.Errorf("the pass published %+v, want each endpoint taken through the tun", got)
	}

	sends = bareSends(addr("198.51.100.7"), addr("2001:db8:a::7"))
	if err := reconciler.reconcile(); err == nil {
		t.Fatal("the pass with taken underlay lookups reported success")
	}
	if got := reconciler.Stats().Lookups; len(got) != 2 {
		t.Errorf("with 2 endpoints live the pass published %+v", got)
	}
	sends = nil
	if err := reconciler.reconcile(); err != nil {
		t.Fatal(err)
	}
	if len(look.asked) != 2 {
		t.Errorf("with no endpoint live the pass asked %v", look.asked[2:])
	}
	if got := reconciler.Stats().Lookups; len(got) != 0 {
		t.Errorf("with nothing asked the pass published %+v", got)
	}
	var got []string
	for _, event := range bus.Recorded(func(kind, _ string, _ []slog.Attr) bool { return kind == "kernel.taken" }, 0) {
		got = append(got, event.Attrs["lookup"]+" "+event.Attrs["endpoint"]+" "+event.Attrs["taken"])
	}
	reported := []string{
		"underlay 198.51.100.7 true", "underlay 203.0.113.70 true", "underlay 2001:db8:a::7 true",
		"underlay 203.0.113.70 false",
		"underlay 198.51.100.7 false", "underlay 2001:db8:a::7 false",
	}
	if !slices.Equal(got, reported) {
		t.Errorf("the events are %q, want %q", got, reported)
	}
}

// takenEvents is each kernel.taken event of an underlay lookup bus recorded, as
// its endpoint, source, interface and taken
func takenEvents(bus *events.Bus) []string {
	var got []string
	for _, event := range bus.Recorded(func(kind, _ string, _ []slog.Attr) bool { return kind == "kernel.taken" }, 0) {
		got = append(got, strings.Join([]string{event.Attrs["endpoint"], event.Attrs["source"], event.Attrs["interface"], event.Attrs["taken"]}, " "))
	}
	return got
}

// a send carrying a source and an interface is asked under the mark with both
// and one carrying neither with neither, and each is published and reported
// with what it carries, its interface by the name the batch's lookup of its
// index gave it, and by its index where no device held it
func TestPinnedSendIsAskedWithItsSourceAndInterface(t *testing.T) {
	pinned := Send{Destination: addr("203.0.113.70"), Source: addr("198.51.100.10"), Interface: 2}
	gone := Send{Destination: addr("2001:db8:400::7"), Source: addr("2001:db8:a::10"), Interface: 9}
	bare := Send{Destination: addr("203.0.113.70")}
	bus := events.New()
	reconciler, _, look := lookingHarness(t, Table{}, Runtime{Sends: func() []Send { return []Send{gone, pinned, bare} }, Events: bus})
	look.answer = func(read RouteRead) BatchAnswer {
		answer := answeredBy(200, "ranet0")
		if read.OIF == 2 {
			answer.OIF = "eth0"
		}
		return answer
	}
	if err := reconciler.reconcile(); err == nil {
		t.Fatal("the pass with taken underlay lookups reported success")
	}
	want := []RouteRead{
		{Destination: bare.Destination, Mark: schema.UnderlayMark},
		{Source: pinned.Source, Destination: pinned.Destination, OIF: 2, Mark: schema.UnderlayMark},
		{Source: gone.Source, Destination: gone.Destination, OIF: 9, Mark: schema.UnderlayMark},
	}
	if len(look.asked) != 1 || !slices.Equal(look.asked[0], want) {
		t.Fatalf("the pass asked %v, want %v", look.asked, want)
	}
	var published []string
	for _, lookup := range reconciler.Stats().Lookups {
		published = append(published, fmt.Sprintf("%s %v %q", lookup.Address, lookup.Source, lookup.Interface))
	}
	if want := []string{`203.0.113.70 invalid IP ""`, `203.0.113.70 198.51.100.10 "eth0"`, `2001:db8:400::7 2001:db8:a::10 "9"`}; !slices.Equal(published, want) {
		t.Errorf("the pass published %q, want %q", published, want)
	}
	if got, want := takenEvents(bus), []string{"203.0.113.70   true", "203.0.113.70 198.51.100.10 eth0 true", "2001:db8:400::7 2001:db8:a::10 9 true"}; !slices.Equal(got, want) {
		t.Errorf("the events are %q, want %q", got, want)
	}
}

// sessions sending to one address from different pins are asked once each, and
// sessions sending what one pin carries are asked once
func TestSendsToOneAddressAreAskedOncePerPin(t *testing.T) {
	first := Send{Destination: addr("2001:db8:400::7"), Source: addr("2001:db8:a::10"), Interface: 2}
	second := Send{Destination: addr("2001:db8:400::7"), Source: addr("2001:db8:b::10"), Interface: 3}
	reconciler, _, look := lookingHarness(t, Table{}, Runtime{Sends: func() []Send { return []Send{second, first, second, first} }})
	if err := reconciler.reconcile(); err == nil {
		t.Fatal("the pass with taken underlay lookups reported success")
	}
	want := []RouteRead{
		{Source: first.Source, Destination: first.Destination, OIF: 2, Mark: schema.UnderlayMark},
		{Source: second.Source, Destination: second.Destination, OIF: 3, Mark: schema.UnderlayMark},
	}
	if len(look.asked) != 1 || !slices.Equal(look.asked[0], want) {
		t.Fatalf("the pass asked %v, want %v", look.asked, want)
	}
	if got := reconciler.Stats().Lookups; len(got) != 2 || got[0].Source != first.Source || got[1].Source != second.Source {
		t.Errorf("the pass published %+v, want one lookup a pin", got)
	}
}

// sends of one source out of two interfaces are two lookups, and a taken one
// whose interface the sends no longer carry is no longer asked
func TestSendsOfOneSourceAreAskedOncePerInterface(t *testing.T) {
	first := Send{Destination: addr("2001:db8:400::7"), Source: addr("2001:db8:a::10"), Interface: 2}
	second := first
	second.Interface = 3
	sends := []Send{second, first}
	bus := events.New()
	reconciler, _, look := lookingHarness(t, Table{}, Runtime{Sends: func() []Send { return sends }, Events: bus})
	look.answer = func(RouteRead) BatchAnswer { return answeredBy(300, "ranet0") }
	if err := reconciler.reconcile(); err == nil {
		t.Fatal("the pass with taken underlay lookups reported success")
	}
	want := []RouteRead{
		{Source: first.Source, Destination: first.Destination, OIF: 2, Mark: schema.UnderlayMark},
		{Source: second.Source, Destination: second.Destination, OIF: 3, Mark: schema.UnderlayMark},
	}
	if len(look.asked) != 1 || !slices.Equal(look.asked[0], want) {
		t.Fatalf("the pass asked %v, want %v", look.asked, want)
	}
	sends = []Send{second}
	if err := reconciler.reconcile(); err == nil {
		t.Fatal("the pass with taken underlay lookups reported success")
	}
	reported := []string{"2001:db8:400::7 2001:db8:a::10 2 true", "2001:db8:400::7 2001:db8:a::10 3 true", "2001:db8:400::7 2001:db8:a::10 2 false"}
	if got := takenEvents(bus); !slices.Equal(got, reported) {
		t.Errorf("the events are %q, want %q", got, reported)
	}
}

// the sends of one destination, source and interface are one lookup, asked as
// the pair's where one goes on a socket connected to the peer
func TestSendsOfOneLookupAreAskedAsItsPairs(t *testing.T) {
	shared := Send{Destination: addr("2001:db8:400::7"), Source: addr("2001:db8:a::10"), Interface: 2}
	pair := shared
	pair.Pair = true
	reconciler, _, look := lookingHarness(t, Table{}, Runtime{Sends: func() []Send { return []Send{shared, pair, shared} }})
	if err := reconciler.reconcile(); err == nil {
		t.Fatal("the pass with taken underlay lookups reported success")
	}
	want := []RouteRead{{Source: shared.Source, Destination: shared.Destination, OIF: 2, Pair: true, Mark: schema.UnderlayMark}}
	if len(look.asked) != 1 || !slices.Equal(look.asked[0], want) {
		t.Fatalf("the pass asked %v, want %v", look.asked, want)
	}
	if got := reconciler.Stats().Lookups; len(got) != 1 {
		t.Errorf("the pass published %+v, want one lookup", got)
	}
}

// a send whose pin fell back between two passes is the pinned lookup no longer
// asked and the bare one asked in its place, under a rule that takes the
// pinned send through the tun and leaves the bare one to main
func TestSendWhosePinFellBackIsAnotherLookup(t *testing.T) {
	pinned := Send{Destination: addr("2001:db8:400::7"), Source: addr("2001:db8:a::10"), Interface: 2}
	sends := []Send{pinned}
	bus := events.New()
	reconciler, _, look := lookingHarness(t, Table{}, Runtime{Sends: func() []Send { return sends }, Events: bus})
	look.answer = func(read RouteRead) BatchAnswer {
		if read.Source.IsValid() {
			return BatchAnswer{Route: MatchedRoute{Table: 300, NextHops: []NextHop{{Device: "ranet0"}}}, OIF: "eth0"}
		}
		return answeredBy(uint32(schema.TableMain), "eth0")
	}
	if err := reconciler.reconcile(); err == nil {
		t.Fatal("the pass with taken underlay lookups reported success")
	}
	sends = []Send{{Destination: pinned.Destination}}
	if err := reconciler.reconcile(); err != nil {
		t.Fatal(err)
	}
	if got := reconciler.Stats().Lookups; len(got) != 1 || got[0].Source.IsValid() || got[0].Interface != "" || got[0].Taken {
		t.Errorf("after the fallback the pass published %+v, want the bare send alone, not taken", got)
	}
	want := []string{"2001:db8:400::7 2001:db8:a::10 eth0 true", "2001:db8:400::7 2001:db8:a::10 eth0 false"}
	if got := takenEvents(bus); !slices.Equal(got, want) {
		t.Errorf("the events are %q, want %q", got, want)
	}
}

// every live endpoint whose marked lookup the kernel answers through the tun is
// taken and no other, however another program's rule reaches the tun: a goto
// past 5400 meets main at 5410, which answers an endpoint it holds a longer
// route for and passes another on to 5420 (X4), and a lookup of the mesh's
// table for the mark answers every endpoint by its default (X5)
func TestEveryEndpointWhoseMarkedLookupLeavesThroughTheTunIsTaken(t *testing.T) {
	const tun = "ranet0"
	mesh, main := answeredBy(200, tun), answeredBy(uint32(schema.TableMain), "eth0")
	endpoints := []netip.Addr{addr("198.51.100.77"), addr("203.0.113.70"), addr("2001:db8:a::77"), addr("2001:db8:400::7")}
	for _, test := range []struct {
		name    string
		entries []string
		answers []BatchAnswer
		want    []string
	}{{
		name:    "X4",
		entries: []string{"198.51.100.64/26", "203.0.113.64/26", "2001:db8:a::/48", "2001:db8:400::/48"},
		answers: []BatchAnswer{main, mesh, main, mesh},
		want:    []string{"ipv4 203.0.113.70", "ipv6 2001:db8:400::7"},
	}, {
		name:    "X5",
		entries: []string{"0.0.0.0/0", "::/0"},
		answers: []BatchAnswer{mesh, mesh, mesh, mesh},
		want:    []string{"ipv4 198.51.100.77", "ipv4 203.0.113.70", "ipv6 2001:db8:a::77", "ipv6 2001:db8:400::7"},
	}} {
		t.Run(test.name, func(t *testing.T) {
			bus := events.New()
			reconciler, table, look := lookingHarness(t, Table{}, Runtime{
				Interface: tun,
				Sends:     func() []Send { return bareSends(endpoints...) },
				Events:    bus,
			})
			for _, entry := range test.entries {
				table.Set(netip.Prefix{}, prefix(entry), nil)
			}
			look.answer = func(read RouteRead) BatchAnswer { return test.answers[slices.Index(endpoints, read.Destination)] }
			if err := reconciler.reconcile(); err == nil {
				t.Fatal("the pass with taken underlay lookups reported success")
			}
			lookups := reconciler.Stats().Lookups
			if len(lookups) != len(endpoints) {
				t.Errorf("the pass asked %+v, want every live endpoint", lookups)
			}
			var taken []string
			for _, lookup := range lookups {
				if lookup.Taken {
					taken = append(taken, fmt.Sprintf("%s %s", lookup.Family, lookup.Address))
				}
			}
			if !slices.Equal(taken, test.want) {
				t.Errorf("taken %q, want %q", taken, test.want)
			}
			var reported []string
			for _, event := range bus.Recorded(func(kind, _ string, _ []slog.Attr) bool { return kind == "kernel.taken" }, 0) {
				reported = append(reported, event.Attrs["family"]+" "+event.Attrs["endpoint"])
			}
			if !slices.Equal(reported, test.want) {
				t.Errorf("the events name %q, want %q", reported, test.want)
			}
		})
	}
}

// a taken underlay lookup whose endpoint moves reports the new endpoint taken
// and the old one no longer asked
func TestMovedEndpointIsReportedByItsAddress(t *testing.T) {
	endpoint := addr("203.0.113.70")
	bus := events.New()
	reconciler, _, _ := lookingHarness(t, Table{}, Runtime{Sends: func() []Send { return bareSends(endpoint) }, Events: bus})
	if err := reconciler.reconcile(); err == nil {
		t.Fatal("the pass with a taken underlay lookup reported success")
	}
	endpoint = addr("203.0.113.71")
	if err := reconciler.reconcile(); err == nil {
		t.Fatal("the pass with a taken underlay lookup reported success")
	}
	var got []string
	for _, event := range bus.Recorded(func(kind, _ string, _ []slog.Attr) bool { return kind == "kernel.taken" }, 0) {
		got = append(got, event.Attrs["endpoint"]+" "+event.Attrs["taken"])
	}
	if want := []string{"203.0.113.70 true", "203.0.113.71 true", "203.0.113.70 false"}; !slices.Equal(got, want) {
		t.Errorf("the events are %q, want %q", got, want)
	}
}

// a taken lookup is reported once while its answer stands, once more for each
// new answer, and once with taken false when it clears
func TestTakenLookupIsReportedOncePerChange(t *testing.T) {
	bus := events.New()
	reconciler, _, look := lookingHarness(t, Table{}, Runtime{Overlay: prefixes(prefix("192.0.2.0/24")), Events: bus})
	for _, answer := range []BatchAnswer{
		answeredBy(200, "ranet0"),
		answeredBy(51820, "wg0"), answeredBy(51820, "wg0"), answeredBy(51820, "wg0"),
		answeredBy(52, "tailscale0"), answeredBy(52, "tailscale0"),
		refused(syscall.EHOSTUNREACH), refused(syscall.EHOSTUNREACH),
	} {
		look.answer = func(RouteRead) BatchAnswer { return answer }
		err := reconciler.reconcile()
		taken := answer.Route.Table == 51820 || answer.Route.Table == 52
		if (err != nil) != taken || (reconciler.Stats().Err != "") != taken {
			t.Fatalf("answer %+v: pass error %v and recorded error %q, want taken %v", answer, err, reconciler.Stats().Err, taken)
		}
	}
	var got []string
	for _, event := range bus.Recorded(func(kind, _ string, _ []slog.Attr) bool { return kind == "kernel.taken" }, 0) {
		got = append(got, event.Attrs["lookup"]+" "+event.Attrs["prefix"]+" "+event.Attrs["answer"]+" "+event.Attrs["taken"])
	}
	want := []string{
		"overlay 192.0.2.0/24 0.0.0.0/0 dev wg0 table 51820 true",
		"overlay 192.0.2.0/24 0.0.0.0/0 dev tailscale0 table 52 true",
		"overlay 192.0.2.0/24 a refusal (no route to host) false",
	}
	if !slices.Equal(got, want) {
		t.Errorf("the events are %q, want %q", got, want)
	}
}

// a pass that fails asks nothing and leaves the last answers published, and a
// lookup it no longer asks clears once
func TestFailedPassAsksNothingAndKeepsTheLastAnswers(t *testing.T) {
	bus := events.New()
	reconciler, _, look := lookingHarness(t, Table{}, Runtime{Overlay: prefixes(prefix("192.0.2.0/24")), Events: bus})
	look.answer = func(RouteRead) BatchAnswer { return answeredBy(51820, "wg0") }
	if err := reconciler.reconcile(); err == nil {
		t.Fatal("the pass with a taken overlay lookup reported success")
	}
	before := reconciler.Stats().Lookups
	rule := (*reconciler.derived.Load())[0]
	look.mu.Lock()
	delete(look.rules, rule)
	look.failAddRule[rule] = errors.New("netlink says no")
	look.mu.Unlock()
	look.answer = func(RouteRead) BatchAnswer { return answeredBy(uint32(schema.TableMain), "eth0") }
	if err := reconciler.reconcile(); err == nil {
		t.Fatal("the pass whose rule add failed reported success")
	}
	if len(look.asked) != 1 {
		t.Errorf("the failed pass asked %v", look.asked[1:])
	}
	if got := reconciler.Stats().Lookups; !slices.Equal(got, before) || len(got) != 1 || !got[0].Taken {
		t.Errorf("the failed pass published %+v, want the last answers %+v", got, before)
	}
	if events := bus.Recorded(func(kind, _ string, _ []slog.Attr) bool { return kind == "kernel.taken" }, 0); len(events) != 1 {
		t.Errorf("the failed pass reported %d changes, want the first pass's one", len(events))
	}
}

// a batch that fails leaves the last answers published, warns once however
// many passes it fails, and says once that the lookups answer again
func TestFailedBatchKeepsTheLastAnswersAndWarnsOnce(t *testing.T) {
	logs := captureKernelLogs(t)
	reconciler, _, look := lookingHarness(t, Table{}, Runtime{Overlay: prefixes(prefix("192.0.2.0/24"))})
	look.answer = func(RouteRead) BatchAnswer { return answeredBy(51820, "wg0") }
	if err := reconciler.reconcile(); err == nil {
		t.Fatal("the pass with a taken overlay lookup reported success")
	}
	before := reconciler.Stats().Lookups
	look.err = errors.New("netlink says no")
	for range 3 {
		if err := reconciler.reconcile(); !errors.Is(err, look.err) {
			t.Fatalf("failed lookup batch: got %v, want %v", err, look.err)
		}
		if got := reconciler.Stats().Lookups; !slices.Equal(got, before) || len(got) != 1 || !got[0].Taken {
			t.Fatalf("a pass whose batch failed published %+v, want the last answers %+v", got, before)
		}
	}
	look.err = nil
	if err := reconciler.reconcile(); err == nil {
		t.Fatal("the pass with a taken overlay lookup reported success")
	}
	for _, msg := range []string{
		"kernel could not ask where its overlay and underlay lookups end",
		"kernel can ask where its overlay and underlay lookups end again",
	} {
		if logRecord(t, logs, msg) == nil {
			t.Errorf("no %q in the log:\n%s", msg, logs.String())
		}
	}
}

// a failed batch keeps the last answer as history, while its pass is not ready,
// and a later clean answer replaces it and clears the error
func TestLookupFailureKeepsHistoryUntilCleanPass(t *testing.T) {
	reconciler, _, look := lookingHarness(t, Table{}, Runtime{Overlay: prefixes(prefix("192.0.2.0/24"))})
	if err := reconciler.reconcile(); err != nil {
		t.Fatal(err)
	}
	if got := reconciler.Stats().Err; got != "" {
		t.Fatalf("clean lookup recorded error %q", got)
	}
	look.answer = func(RouteRead) BatchAnswer { return answeredBy(51820, "wg0") }
	if err := reconciler.reconcile(); err == nil {
		t.Fatal("taken lookup reported success")
	}
	taken := slices.Clone(reconciler.Stats().Lookups)
	if len(taken) != 1 || !taken[0].Taken || reconciler.Stats().Err == "" {
		t.Fatalf("taken lookup recorded %+v", reconciler.Stats())
	}
	batchErr := errors.New("batch failed")
	look.err = batchErr
	if err := reconciler.reconcile(); !errors.Is(err, batchErr) {
		t.Fatalf("failed batch returned %v, want %v", err, batchErr)
	}
	if got := reconciler.Stats(); got.Err == "" || !slices.Equal(got.Lookups, taken) {
		t.Fatalf("failed batch recorded %+v, want error and last answers %+v", got, taken)
	}
	look.err = nil
	look.answer = func(RouteRead) BatchAnswer { return answeredBy(200, "ranet0") }
	if err := reconciler.reconcile(); err != nil {
		t.Fatal(err)
	}
	if got := reconciler.Stats(); got.Err != "" || len(got.Lookups) != 1 || got.Lookups[0].Taken {
		t.Fatalf("clean lookup recorded %+v, want ready and not taken", got)
	}
}

// a stop reports nothing taken
func TestWithdrawalClearsTheLookups(t *testing.T) {
	reconciler, _, look := lookingHarness(t, Table{}, Runtime{Overlay: prefixes(prefix("192.0.2.0/24"))})
	look.answer = func(RouteRead) BatchAnswer { return answeredBy(51820, "wg0") }
	if err := reconciler.reconcile(); err == nil {
		t.Fatal("the pass with a taken overlay lookup reported success")
	}
	if got := reconciler.Stats().Lookups; len(got) != 1 || !got[0].Taken {
		t.Fatalf("the pass published %+v, want the hold taken, so this proves nothing", got)
	}
	err := reconciler.withdraw(nil)
	reconciler.routePass = Stats{}
	reconciler.recordPass(err, 0)
	if got := reconciler.Stats().Lookups; len(got) != 0 {
		t.Errorf("a stopped reconciler publishes %+v", got)
	}
}

// a platform with no lookup half asks and publishes nothing
func TestPlatformWithoutLookupsPublishesNone(t *testing.T) {
	reconciler, _, _ := harness(t, Table{}, Runtime{
		Overlay: prefixes(prefix("192.0.2.0/24")),
		Sends:   func() []Send { return bareSends(addr("192.0.2.9")) },
	})
	if err := reconciler.reconcile(); err != nil {
		t.Fatal(err)
	}
	if got := reconciler.Stats().Lookups; got != nil {
		t.Errorf("a platform without lookups published %+v", got)
	}
}
