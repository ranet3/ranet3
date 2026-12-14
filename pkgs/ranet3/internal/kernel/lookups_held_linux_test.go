// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"encoding/binary"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/netlink"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/schema"
)

// holdRefusal is the answer of an overlay lookup the hold refuses
const holdRefusal = "a refusal (no route to host)"

// recordedLooks is a platform's lookups, keeping each batch it was asked
type recordedLooks struct {
	looker
	asked [][]RouteRead
}

func (l *recordedLooks) lookups(reads []RouteRead) ([]BatchAnswer, error) {
	l.asked = append(l.asked, slices.Clone(reads))
	return l.looker.lookups(reads)
}

// batchesOf runs one pass of a reconciler heldRig made, and counts the batches
// it asked
func batchesOf(reconciler *Reconciler) (int, error) {
	looks := reconciler.look.(*recordedLooks)
	looks.asked = nil
	err := reconciler.reconcile()
	return len(looks.asked), err
}

// heldRig is a reconciler holding overlay on a fresh tun named device, in a
// namespace the test entered, that reads the host's network as the watch does
// and records its lookups, and a socket on that namespace
func heldRig(t *testing.T, device string, overlay ...netip.Prefix) (*Reconciler, *netlinkPlatform, *nlConn) {
	t.Helper()
	plat := rootRulePlatform(t, device)
	conn, err := dialNetlink()
	if err != nil {
		t.Fatalf("dial rtnetlink: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	setLinkFlags(t, conn, plat.index, unix.IFF_UP)
	tbl, rt := platformFor(device)
	tbl = tbl.Normalized()
	rt.Overlay = prefixes(overlay...)
	host := hostReader{conn: conn, mesh: plat.index}
	rt.Network = func() NetworkState {
		state, err := host.read()
		if err != nil {
			t.Fatalf("read the host's network: %v", err)
		}
		return state
	}
	reconciler := newReconciler(tbl, rt, nil, netstack.NewRouteTable(), plat)
	reconciler.look = &recordedLooks{looker: reconciler.look}
	return reconciler, plat, conn
}

// assignHeld adds address to the link of index for the rest of the test, as
// another writer would, and waits for an IPv6 address's local route
func assignHeld(t *testing.T, conn *nlConn, index uint32, address netip.Prefix) {
	t.Helper()
	if _, err := conn.execute(unix.RTM_NEWADDR, unix.NLM_F_CREATE|unix.NLM_F_EXCL|unix.NLM_F_ACK, hostAddrMessage(index, address)); err != nil {
		t.Fatalf("assign %s to link %d: %v", address, index, err)
	}
	t.Cleanup(func() {
		if _, err := conn.execute(unix.RTM_DELADDR, unix.NLM_F_ACK, hostAddrMessage(index, address)); err != nil {
			t.Errorf("take %s off link %d: %v", address, index, err)
		}
	})
	if address.Addr().Is6() {
		waitLocalRoute(t, conn, address.Addr())
	}
}

// setLinkDown clears the up flag of the link of index
func setLinkDown(t *testing.T, conn *nlConn, index uint32) {
	t.Helper()
	body := make([]byte, unix.SizeofIfInfomsg)
	binary.NativeEndian.PutUint32(body[4:], index)
	binary.NativeEndian.PutUint32(body[12:], unix.IFF_UP)
	if _, err := conn.execute(unix.RTM_NEWLINK, unix.NLM_F_ACK, body); err != nil {
		t.Fatalf("take link %d down: %v", index, err)
	}
}

// localRoute is a route of type local over prefix out of the link of index in
// table, with no address assigned
type localRoute struct {
	prefix netip.Prefix
	index  uint32
	table  schema.TableID
}

// writeLocalRoute adds or deletes route as kind says
func writeLocalRoute(t *testing.T, conn *nlConn, kind uint16, route localRoute) {
	t.Helper()
	writeRouteOfType(t, conn, kind, unix.RTN_LOCAL, route)
}

// writeRouteOfType adds or deletes a route of type over route's prefix, link
// and table as kind says, of host scope but for a broadcast route's link scope
func writeRouteOfType(t *testing.T, conn *nlConn, kind uint16, typ uint8, route localRoute) {
	t.Helper()
	body := make([]byte, unix.SizeofRtMsg)
	body[0], body[1] = unix.AF_INET6, uint8(route.prefix.Bits())
	if route.prefix.Addr().Is4() {
		body[0] = unix.AF_INET
	}
	scope := uint8(unix.RT_SCOPE_HOST)
	if typ == unix.RTN_BROADCAST {
		scope = unix.RT_SCOPE_LINK
	}
	body[4], body[5], body[6], body[7] = unix.RT_TABLE_UNSPEC, unix.RTPROT_BOOT, scope, typ
	body = netlink.PutAttrU32(body, unix.RTA_TABLE, uint32(route.table))
	body = netlink.PutAttr(body, unix.RTA_DST, netlink.AddressBytes(route.prefix.Addr()))
	body = netlink.PutAttrU32(body, unix.RTA_OIF, route.index)
	flags := uint16(unix.NLM_F_ACK)
	if kind == unix.RTM_NEWROUTE {
		flags |= unix.NLM_F_CREATE | unix.NLM_F_EXCL
	}
	if _, err := conn.execute(kind, flags, body); err != nil {
		t.Fatalf("write a route of type %d at %s in table %d as message %d: %v", typ, route.prefix, route.table, kind, err)
	}
}

// overlayLookupOf is the lookup a pass asked inside prefix, failing the test where it asked none
func overlayLookupOf(t *testing.T, lookups []Lookup, prefix netip.Prefix) Lookup {
	t.Helper()
	at := slices.IndexFunc(lookups, func(lookup Lookup) bool { return lookup.Prefix == prefix })
	if at < 0 {
		t.Fatalf("the pass asked nothing inside %s of %+v", prefix, lookups)
	}
	return lookups[at]
}

// beside the rules and the holds a pass writes, single addresses local to the
// host leave an overlay prefix to the mesh, another writer's on the tun among
// them, and a local route of more than one address takes it whatever link and
// table it is of, as another program's table ahead does, each named by the
// route the kernel matched and not by the address asked. An address some link
// lists costs no further batch, and a local route of one address that none
// lists costs one, whatever link and table it is of
func TestNetlinkOverlayPrefixIsTakenByMoreThanHeldAddresses(t *testing.T) {
	const device, other = "ranetheld0", "ranetother0"
	overlay4, overlay6, pair := prefix("192.0.2.0/24"), prefix("3fff::/20"), prefix("198.51.100.0/31")
	reconciler, plat, conn := heldRig(t, device, overlay4, overlay6, pair)
	if err := createLink(conn, other, "dummy"); err != nil {
		t.Fatalf("create the dummy %s: %v", other, err)
	}
	indexes := map[string]uint32{device: plat.index}
	for _, name := range []string{Loopback, other} {
		link, err := conn.link(0, name)
		if err != nil {
			t.Fatal(err)
		}
		setLinkFlags(t, conn, link.index, unix.IFF_UP)
		indexes[name] = link.index
	}
	lo, tun := indexes[Loopback], indexes[device]

	ahead := func(table schema.TableID) otherRule {
		return otherRule{rule: Rule{Family: FamilyIPv4, To: schema.PrefixFrom(overlay4), Priority: 1000, Table: table}, action: unix.FR_ACT_TO_TBL, pref: true}
	}
	if err := foreignTable(conn, 300, indexes[other]).AddRoute(Route{Destination: overlay4}); err != nil {
		t.Fatalf("install table 300's route: %v", err)
	}

	for _, test := range []struct {
		name string
		// held is on lo, and tun on the tun as another writer's
		held, tun []netip.Prefix
		local     []localRoute
		// rule is the table a rule ahead of the mesh's sends overlay4 to, none where zero
		rule schema.TableID
		// missed counts the addresses local answers ahead of asked that no link lists
		missed  int
		overlay netip.Prefix
		asked   netip.Addr
		answer  string
		taken   bool
	}{
		{name: "nothing held", overlay: overlay4, asked: addr("192.0.2.1"), answer: holdRefusal},
		{name: "one address on lo", held: []netip.Prefix{prefix("192.0.2.1/32")}, overlay: overlay4, asked: addr("192.0.2.2"), answer: holdRefusal},
		{name: "an address on lo with the prefix's length", held: []netip.Prefix{prefix("192.0.2.1/24")}, overlay: overlay4, asked: addr("192.0.2.2"),
			answer: "local 192.0.2.0/24 dev lo table local", taken: true},
		{name: "an address on lo with the length of half the prefix", held: []netip.Prefix{prefix("192.0.2.1/25")}, overlay: overlay4, asked: addr("192.0.2.2"),
			answer: "local 192.0.2.0/25 dev lo table local", taken: true},
		{name: "the whole prefix local with no address assigned", local: []localRoute{{overlay4, lo, schema.TableLocal}}, overlay: overlay4, asked: addr("192.0.2.1"),
			answer: "local 192.0.2.0/24 dev lo table local", taken: true},
		{name: "the whole IPv6 prefix local with no address assigned", local: []localRoute{{overlay6, lo, schema.TableLocal}}, overlay: overlay6, asked: addr("3fff::1"),
			answer: "local 3fff::/20 dev lo table local", taken: true},
		{name: "another program's rule and table ahead", rule: 300, overlay: overlay4, asked: addr("192.0.2.1"),
			answer: "192.0.2.0/24 dev " + other + " table 300", taken: true},
		{name: "single addresses local past the asked one", local: []localRoute{{prefix("192.0.2.17/32"), lo, schema.TableLocal}, {prefix("192.0.2.18/32"), lo, schema.TableLocal}},
			overlay: overlay4, asked: addr("192.0.2.1"), answer: holdRefusal},
		{name: "one IPv6 address on lo under a longer network", held: []netip.Prefix{prefix("3fff::1/64")}, overlay: overlay6, asked: addr("3fff::2"), answer: holdRefusal},
		{name: "the far address of a /31 on lo alone", held: []netip.Prefix{prefix("198.51.100.1/32")}, overlay: pair, asked: addr("198.51.100.0"), answer: holdRefusal},
		{name: "the far address of a /31 on lo with its length", held: []netip.Prefix{prefix("198.51.100.1/31")}, overlay: pair, asked: addr("198.51.100.0"),
			answer: "local 198.51.100.0/31 dev lo table local", taken: true},
		{name: "a local route out of the tun past an address on lo", held: []netip.Prefix{prefix("192.0.2.1/32")}, local: []localRoute{{overlay4, tun, schema.TableLocal}},
			overlay: overlay4, asked: addr("192.0.2.2"), answer: "local 192.0.2.0/24 dev " + device + " table local", taken: true},
		{name: "a local route out of the tun in a table a rule ahead looks up", held: []netip.Prefix{prefix("192.0.2.1/32")}, local: []localRoute{{overlay4, tun, 301}}, rule: 301,
			overlay: overlay4, asked: addr("192.0.2.2"), answer: "local 192.0.2.0/24 dev " + device + " table 301", taken: true},
		{name: "a local IPv6 route out of the tun past an address on lo", held: []netip.Prefix{prefix("3fff::1/128")}, local: []localRoute{{overlay6, tun, schema.TableLocal}},
			overlay: overlay6, asked: addr("3fff::2"), answer: "local 3fff::/20 dev " + device + " table local", taken: true},
		{name: "a local single address out of the tun", local: []localRoute{{prefix("192.0.2.1/32"), tun, schema.TableLocal}}, missed: 1, overlay: overlay4, asked: addr("192.0.2.2"), answer: holdRefusal},
		{name: "a local single address out of the tun with the rest taken", local: []localRoute{{prefix("192.0.2.1/32"), tun, schema.TableLocal}}, rule: 300, missed: 1, overlay: overlay4, asked: addr("192.0.2.2"),
			answer: "192.0.2.0/24 dev " + other + " table 300", taken: true},
		{name: "a local single address out of the tun in a table a rule ahead looks up", local: []localRoute{{prefix("192.0.2.1/32"), tun, 301}}, rule: 301, missed: 1, overlay: overlay4, asked: addr("192.0.2.2"), answer: holdRefusal},
		{name: "single addresses local on lo from the first on", local: []localRoute{{prefix("192.0.2.1/32"), lo, schema.TableLocal}, {prefix("192.0.2.2/32"), lo, schema.TableLocal}}, missed: 2, overlay: overlay4, asked: addr("192.0.2.3"), answer: holdRefusal},
		{name: "a local single IPv6 address on lo", local: []localRoute{{prefix("3fff::1/128"), lo, schema.TableLocal}}, missed: 1, overlay: overlay6, asked: addr("3fff::2"), answer: holdRefusal},
		{name: "another writer's address on the tun with the rest held", tun: []netip.Prefix{prefix("192.0.2.1/32")}, overlay: overlay4, asked: addr("192.0.2.2"), answer: holdRefusal},
		{name: "another writer's address on the tun with the rest taken", tun: []netip.Prefix{prefix("192.0.2.1/32")}, rule: 300, overlay: overlay4, asked: addr("192.0.2.2"),
			answer: "192.0.2.0/24 dev " + other + " table 300", taken: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			for _, held := range test.held {
				assignHeld(t, conn, lo, held)
			}
			for _, held := range test.tun {
				assignHeld(t, conn, tun, held)
			}
			for _, local := range test.local {
				writeLocalRoute(t, conn, unix.RTM_NEWROUTE, local)
				t.Cleanup(func() { writeLocalRoute(t, conn, unix.RTM_DELROUTE, local) })
			}
			if test.rule != 0 {
				writeOtherRule(t, conn, unix.RTM_NEWRULE, ahead(test.rule))
				t.Cleanup(func() { writeOtherRule(t, conn, unix.RTM_DELRULE, ahead(test.rule)) })
			}
			batches, err := batchesOf(reconciler)
			lookups := reconciler.Stats().Lookups
			t.Logf("the pass returned %v and published %+v", err, lookups)
			if batches != 1+test.missed {
				t.Errorf("the pass asked %d batches, want %d", batches, 1+test.missed)
			}
			if (err != nil) != test.taken {
				t.Errorf("the pass returned %v, want an error %v", err, test.taken)
			}
			if len(lookups) != len(reconciler.rt.Overlay) {
				t.Errorf("the pass asked %d lookups, want one a prefix of the overlay", len(lookups))
			}
			if lookup := overlayLookupOf(t, lookups, test.overlay); lookup.Address != test.asked || lookup.Answer != test.answer || lookup.Taken != test.taken {
				t.Errorf("the pass asked %s of %s, answered %q and taken %v, want %s, %q and %v", lookup.Address, test.overlay, lookup.Answer, lookup.Taken, test.asked, test.answer, test.taken)
			}
			for _, lookup := range lookups {
				if lookup.Prefix != test.overlay && lookup.Taken {
					t.Errorf("the pass found %s taken by %s beside it", lookup.Prefix, lookup.Answer)
				}
			}
		})
	}
	if err := reconciler.withdraw(nil); err != nil {
		t.Fatal(err)
	}
}

// a pass passes over each address the dump lists on a link that is down, which
// local goes on answering: an IPv4 address and an IPv6 one alike on a dummy
// that was never up, as kube-proxy leaves its own holding a Service address
// each, and the IPv4 address left on a link taken down, where the IPv6 one
// left with its local route and is asked
func TestNetlinkOverlayLookupPassesOverAddressesOfLinksThatAreDown(t *testing.T) {
	const device, never, was = "ranetheld0", "ranetipvs0", "ranetwas0"
	overlay4, overlay6 := prefix("192.0.2.0/24"), prefix("3fff::/20")
	reconciler, _, conn := heldRig(t, device, overlay4, overlay6)
	indexes := map[string]uint32{}
	for _, name := range []string{never, was} {
		if err := createLink(conn, name, "dummy"); err != nil {
			t.Fatalf("create the dummy %s: %v", name, err)
		}
		link, err := conn.link(0, name)
		if err != nil {
			t.Fatal(err)
		}
		indexes[name] = link.index
	}
	pass := func(t *testing.T, want map[netip.Prefix]netip.Addr) {
		t.Helper()
		batches, err := batchesOf(reconciler)
		lookups := reconciler.Stats().Lookups
		if err != nil || batches != 1 {
			t.Errorf("the pass returned %v after %d batches and published %+v, want the held addresses passed over in one", err, batches, lookups)
		}
		for overlay, asked := range want {
			if lookup := overlayLookupOf(t, lookups, overlay); lookup.Address != asked || lookup.Answer != holdRefusal || lookup.Taken {
				t.Errorf("the pass asked %s of %s, answered %q and taken %v, want %s refused by the hold", lookup.Address, overlay, lookup.Answer, lookup.Taken, asked)
			}
		}
	}

	t.Run("a dummy never up holding a run of addresses of each family", func(t *testing.T) {
		const run = 32
		address4, address6 := addr("192.0.2.1"), addr("3fff::1")
		for range run {
			assignHeld(t, conn, indexes[never], netip.PrefixFrom(address4, 32))
			assignHeld(t, conn, indexes[never], netip.PrefixFrom(address6, 128))
			address4, address6 = address4.Next(), address6.Next()
		}
		pass(t, map[netip.Prefix]netip.Addr{overlay4: address4, overlay6: address6})
	})

	t.Run("a link taken down past its addresses of each family", func(t *testing.T) {
		setLinkFlags(t, conn, indexes[was], unix.IFF_UP)
		assignHeld(t, conn, indexes[was], prefix("192.0.2.1/32"))
		if _, err := conn.execute(unix.RTM_NEWADDR, unix.NLM_F_CREATE|unix.NLM_F_EXCL|unix.NLM_F_ACK, hostAddrMessage(indexes[was], prefix("3fff::1/128"))); err != nil {
			t.Fatalf("assign 3fff::1/128: %v", err)
		}
		waitLocalRoute(t, conn, addr("3fff::1"))
		setLinkDown(t, conn, indexes[was])
		pass(t, map[netip.Prefix]netip.Addr{overlay4: addr("192.0.2.2"), overlay6: addr("3fff::1")})
	})
	if err := reconciler.withdraw(nil); err != nil {
		t.Fatal(err)
	}
}

// keep_addr_on_down keeps an IPv6 address past its link going down and takes
// its local route out, and nodad leaves it ready, so the dump lists it on a
// link that is down where local no longer answers it. The pass asks it, and
// finds another program's rule ahead that takes that address alone
func TestNetlinkOverlayLookupAsksAnIPv6AddressKeptPastItsLinkGoingDown(t *testing.T) {
	const device, kept, other = "ranetheld0", "ranetkept0", "ranetother0"
	overlay, held := prefix("3fff::/20"), prefix("3fff::1/128")
	reconciler, _, conn := heldRig(t, device, overlay)
	indexes := map[string]uint32{}
	for _, name := range []string{kept, other} {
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
	// the namespace's own setting, written from the thread heldRig moved into it
	if err := os.WriteFile("/proc/sys/net/ipv6/conf/"+kept+"/keep_addr_on_down", []byte("1"), 0); err != nil {
		t.Fatalf("keep the addresses of %s past it going down: %v", kept, err)
	}
	message := hostAddrMessage(indexes[kept], held)
	message[2] = unix.IFA_F_NODAD
	if _, err := conn.execute(unix.RTM_NEWADDR, unix.NLM_F_CREATE|unix.NLM_F_EXCL|unix.NLM_F_ACK, message); err != nil {
		t.Fatalf("assign %s: %v", held, err)
	}
	waitLocalRoute(t, conn, held.Addr())
	setLinkDown(t, conn, indexes[kept])
	body := make([]byte, unix.SizeofIfAddrmsg)
	body[0] = unix.AF_INET6
	addresses, err := conn.execute(unix.RTM_GETADDR, unix.NLM_F_DUMP, body)
	if err != nil {
		t.Fatalf("dump the addresses: %v", err)
	}
	listed := linkAddresses(upAddresses(addresses, unix.AF_INET6, map[uint32]string{indexes[kept]: kept}))
	if local, err := localRouteHeld(conn, held.Addr()); err != nil || local || !slices.Contains(listed, held.Addr()) {
		t.Fatalf("with %s down the dump lists %v ready and the local table holds the route of %s %v (%v), want it listed without one", kept, listed, held.Addr(), local, err)
	}
	if err := foreignTable(conn, 300, indexes[other]).AddRoute(Route{Destination: held}); err != nil {
		t.Fatalf("install table 300's route: %v", err)
	}
	ahead := otherRule{rule: Rule{Family: FamilyIPv6, To: schema.PrefixFrom(held), Priority: 1000, Table: 300}, action: unix.FR_ACT_TO_TBL, pref: true}
	writeOtherRule(t, conn, unix.RTM_NEWRULE, ahead)
	t.Cleanup(func() { writeOtherRule(t, conn, unix.RTM_DELRULE, ahead) })

	batches, err := batchesOf(reconciler)
	lookups := reconciler.Stats().Lookups
	t.Logf("the pass returned %v and published %+v", err, lookups)
	if err == nil || batches != 1 {
		t.Errorf("the pass returned %v after %d batches, want the prefix taken after 1", err, batches)
	}
	if lookup := overlayLookupOf(t, lookups, overlay); lookup.Address != held.Addr() || !lookup.Taken || !strings.Contains(lookup.Answer, "table 300") {
		t.Errorf("the pass asked %s, answered %q and taken %v, want %s taken by table 300", lookup.Address, lookup.Answer, lookup.Taken, held.Addr())
	}
	if err := reconciler.withdraw(nil); err != nil {
		t.Fatal(err)
	}
}

// a broadcast route of one address leaves an overlay prefix to the mesh only
// as the local table's route of a link's own network. Another table's, which a
// rule ahead of the mesh's looks up, sends the packet off the host, so it takes
// a /32 prefix, where no address is left to ask past it
func TestNetlinkOverlayLookupFindsAnotherTablesBroadcastRouteTaken(t *testing.T) {
	const device, other = "ranetheld0", "ranetother0"
	overlay := prefix("203.0.113.7/32")
	reconciler, _, conn := heldRig(t, device, overlay)
	if err := createLink(conn, other, "dummy"); err != nil {
		t.Fatalf("create the dummy %s: %v", other, err)
	}
	link, err := conn.link(0, other)
	if err != nil {
		t.Fatal(err)
	}
	setLinkFlags(t, conn, link.index, unix.IFF_UP)
	writeRouteOfType(t, conn, unix.RTM_NEWROUTE, unix.RTN_BROADCAST, localRoute{overlay, link.index, 300})
	ahead := otherRule{rule: Rule{Family: FamilyIPv4, To: schema.PrefixFrom(overlay), Priority: 1000, Table: 300}, action: unix.FR_ACT_TO_TBL, pref: true}
	writeOtherRule(t, conn, unix.RTM_NEWRULE, ahead)
	t.Cleanup(func() { writeOtherRule(t, conn, unix.RTM_DELRULE, ahead) })

	batches, err := batchesOf(reconciler)
	lookups := reconciler.Stats().Lookups
	t.Logf("the pass returned %v and published %+v", err, lookups)
	if err == nil || batches != 1 {
		t.Errorf("the pass returned %v after %d batches, want the prefix taken after 1", err, batches)
	}
	if lookup := overlayLookupOf(t, lookups, overlay); lookup.Address != overlay.Addr() || !lookup.Taken || !strings.Contains(lookup.Answer, "table 300") {
		t.Errorf("the pass asked %s, answered %q and taken %v, want %s taken by table 300", lookup.Address, lookup.Answer, lookup.Taken, overlay.Addr())
	}
	if err := reconciler.withdraw(nil); err != nil {
		t.Fatal(err)
	}
}
