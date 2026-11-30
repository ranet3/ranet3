// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package babel

import (
	"net/netip"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/internal/netstack"
)

// A membership hold makes the selected route of a held host key unreachable,
// keeps it so across new offers, stops the key's export, and gives the
// selection back when it ends
func TestMembershipHoldOutranksASelectedRoute(t *testing.T) {
	fabric := newMeshFabric(t, Config{}, "a-b", "b-c")
	address := netip.MustParseAddr("2001:db8:9::9")
	key := routeKey{dest: netip.PrefixFrom(address, address.BitLen())}
	fabric.speakers["c"].Originate(key.dest)
	fabric.flush("c", "b")
	if got := fabric.nextHop("a", key); got != "b" {
		t.Fatalf("a reaches %s via %q before the hold, want b", key.dest, got)
	}
	a := fabric.speakers["a"]
	a.HoldMembers([]netip.Addr{address})
	if value, ok := entryAt(fabric.meshes["a"], key); !ok || value != netstack.Unreachable {
		t.Fatalf("%s holds %s under the hold, want unreachable", key.dest, peerName(value))
	}
	fabric.offer("a", "b", "c", key, 9, 1)
	if value, _ := entryAt(fabric.meshes["a"], key); value != netstack.Unreachable {
		t.Fatalf("a new offer installed %s over the hold", peerName(value))
	}
	fabric.reset()
	fabric.flush("a")
	for _, update := range updatesFor(t, fabric.tlvs("a", "b"), key.dest) {
		if update.Metric != MetricInfinity {
			t.Errorf("a exported the held key to b as %+v", update)
		}
	}
	a.HoldMembers(nil)
	if value, ok := entryAt(fabric.meshes["a"], key); !ok || value == nil || value.ID != "b" {
		t.Fatalf("%s holds %s once the hold ended, want the route via b", key.dest, peerName(value))
	}
}

// A hold placed before any route for the key outranks the route selected
// under it, and a selection that moves to another neighbor while it stands
func TestMembershipHoldOutranksARouteSelectedUnderIt(t *testing.T) {
	fabric := newMeshFabric(t, Config{}, "a-b", "a-c")
	address := netip.MustParseAddr("2001:db8:9::9")
	key := routeKey{dest: netip.PrefixFrom(address, 128)}
	a := fabric.speakers["a"]
	a.HoldMembers([]netip.Addr{address})
	fabric.speakers["b"].Originate(key.dest)
	fabric.flush("b")
	if got := fabric.nextHop("a", key); got != "b" {
		t.Fatalf("a selected %q under the hold, want b", got)
	}
	if value, _ := entryAt(fabric.meshes["a"], key); value != netstack.Unreachable {
		t.Fatalf("the route selected under the hold wrote %s", peerName(value))
	}
	fabric.speakers["c"].Originate(key.dest)
	fabric.flush("c")
	fabric.offer("a", "b", "b", key, 1, MetricInfinity)
	if got := fabric.nextHop("a", key); got != "c" {
		t.Fatalf("a selected %q once b retracted, want c", got)
	}
	if value, _ := entryAt(fabric.meshes["a"], key); value != netstack.Unreachable {
		t.Fatalf("the selection that moved to c wrote %s over the hold", peerName(value))
	}
	a.HoldMembers(nil)
	if value, _ := entryAt(fabric.meshes["a"], key); value == nil || value.ID != "c" {
		t.Fatalf("%s holds %s once the hold ended, want the route via c", key.dest, peerName(value))
	}
}

// A held key this node originates or cap.table assigns it carries the hold in
// place of its own entry and is not advertised, and the end of the hold gives
// the entry back
func TestMembershipHoldOutranksThisNodesOwnEntry(t *testing.T) {
	fabric := newMeshFabric(t, Config{}, "a-b")
	originated, assigned := netip.MustParseAddr("2001:db8:5::1"), netip.MustParseAddr("2001:db8:5::2")
	a := fabric.speakers["a"]
	originatedKey := routeKey{dest: netip.PrefixFrom(originated, 128)}
	assignedKey := routeKey{dest: netip.PrefixFrom(assigned, 128)}
	a.Originate(originatedKey.dest)
	a.SetAssigned([]netip.Addr{assigned})
	a.HoldMembers([]netip.Addr{originated, assigned})
	for _, key := range []routeKey{originatedKey, assignedKey} {
		if value, _ := entryAt(fabric.meshes["a"], key); value != netstack.Unreachable {
			t.Errorf("%s holds %s under the hold, want unreachable", key.dest, peerName(value))
		}
	}
	// a change of the owned set rewrites the entry through ownEntryLocked, which keeps the hold
	a.SetAssigned(nil)
	a.SetAssigned([]netip.Addr{assigned})
	if value, _ := entryAt(fabric.meshes["a"], assignedKey); value != netstack.Unreachable {
		t.Errorf("a reassignment wrote %s over the hold", peerName(value))
	}
	fabric.reset()
	fabric.flush("a")
	for _, update := range updatesFor(t, fabric.tlvs("a", "b"), originatedKey.dest) {
		if update.Metric != MetricInfinity {
			t.Errorf("a originated the held key to b as %+v", update)
		}
	}
	a.HoldMembers(nil)
	for key, want := range map[routeKey]*netstack.Peer{originatedKey: netstack.Local, assignedKey: netstack.Assigned} {
		if value, _ := entryAt(fabric.meshes["a"], key); value != want {
			t.Errorf("%s holds %s once the hold ended, want %s", key.dest, peerName(value), peerName(want))
		}
	}
	fabric.reset()
	fabric.flush("a")
	if updates := updatesFor(t, fabric.tlvs("a", "b"), originatedKey.dest); len(updates) == 0 || updates[len(updates)-1].Metric == MetricInfinity {
		t.Errorf("a sent %v for its origination once the hold ended, want it announced", updates)
	}
}

// The hold covers the host key with no route of its own against a covering
// prefix, and a sourced key at the held address, in both families, and its end
// removes what it alone wrote
func TestMembershipHoldCoversEveryKeyAtTheAddress(t *testing.T) {
	for _, c := range []struct{ address, covering, source, inside, outside string }{
		{"198.51.100.9", "198.51.100.0/24", "203.0.113.0/26", "203.0.113.1", "203.0.113.65"},
		{"2001:db8:9::9", "2001:db8:9::/48", "2001:db8:a::/48", "2001:db8:a::1", "2001:db8:b::1"},
	} {
		t.Run(c.address, func(t *testing.T) {
			fabric := newMeshFabric(t, Config{}, "a-b")
			address := netip.MustParseAddr(c.address)
			host := routeKey{dest: netip.PrefixFrom(address, address.BitLen())}
			covering := routeKey{dest: netip.MustParsePrefix(c.covering)}
			sourced := routeKey{source: netip.MustParsePrefix(c.source), dest: host.dest}
			b := fabric.speakers["b"]
			b.Originate(covering.dest)
			b.OriginateFrom(sourced.dest, sourced.source)
			fabric.flush("b")
			mesh := fabric.meshes["a"]
			inside, outside := netip.MustParseAddr(c.inside), netip.MustParseAddr(c.outside)
			if peer, verdict, _ := mesh.Routes.Resolve(inside, address); verdict != netstack.RoutePeer || peer.ID != "b" {
				t.Fatalf("a packet to %s resolves as %d before the hold", address, verdict)
			}
			if value, _ := entryAt(mesh, sourced); value == nil || value.ID != "b" {
				t.Fatalf("the sourced key holds %s before the hold, want its route via b", peerName(value))
			}
			fabric.speakers["a"].HoldMembers([]netip.Addr{address})
			for _, from := range []netip.Addr{inside, outside} {
				if _, verdict, _ := mesh.Routes.Resolve(from, address); verdict != netstack.RouteHeld {
					t.Errorf("a packet from %s to the held %s resolves as %d, want held", from, address, verdict)
				}
			}
			if value, _ := entryAt(mesh, covering); value == nil || value.ID != "b" {
				t.Errorf("the covering %s lost its route to the hold: %s", covering.dest, peerName(value))
			}
			fabric.speakers["a"].HoldMembers(nil)
			if _, ok := entryAt(mesh, host); ok {
				t.Error("the hold's own entry outlived it")
			}
			if value, _ := entryAt(mesh, sourced); value == nil || value.ID != "b" {
				t.Errorf("the sourced key holds %s once the hold ended, want its route via b", peerName(value))
			}
		})
	}
}

// Babel holds a retracted route unreachable until it expires and then flushes
// it. A membership hold outlives that flush, and its end leaves no entry behind
func TestMembershipHoldOutlivesBabelsOwnHold(t *testing.T) {
	// c takes a's finite update, which split horizon keeps from b
	fabric := newMeshFabric(t, Config{}, "a-b", "a-c")
	address := netip.MustParseAddr("2001:db8:9::9")
	key := routeKey{dest: netip.PrefixFrom(address, 128)}
	fabric.speakers["b"].Originate(key.dest)
	fabric.flush("b")
	fabric.flush("a")
	a := fabric.speakers["a"]
	a.HoldMembers([]netip.Addr{address})
	fabric.offer("a", "b", "b", key, 1, MetricInfinity)
	a.mu.Lock()
	_, retracted := a.routes.entries[key]
	a.routes.sweepExpired(time.Now().Add(time.Hour))
	_, kept := a.routes.entries[key]
	_, held := a.routes.held[key]
	a.mu.Unlock()
	if !retracted || kept || held {
		t.Fatalf("babel kept the retracted key %v, and after the sweep %v and held %v, want true then flushed, so this proves nothing", retracted, kept, held)
	}
	if value, ok := entryAt(fabric.meshes["a"], key); !ok || value != netstack.Unreachable {
		t.Fatalf("%s holds %s past babel's own hold, want unreachable", key.dest, peerName(value))
	}
	a.HoldMembers(nil)
	if value, ok := entryAt(fabric.meshes["a"], key); ok {
		t.Errorf("%s holds %s once the membership hold ended with no route, want no entry", key.dest, peerName(value))
	}
}
