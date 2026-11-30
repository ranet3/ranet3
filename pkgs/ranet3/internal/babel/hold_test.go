// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package babel

import (
	"net/netip"
	"testing"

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
// prefix, and a sourced key at the held address, and its end removes what it
// alone wrote
func TestMembershipHoldCoversEveryKeyAtTheAddress(t *testing.T) {
	fabric := newMeshFabric(t, Config{}, "a-b")
	address := netip.MustParseAddr("2001:db8:9::9")
	host := routeKey{dest: netip.PrefixFrom(address, 128)}
	covering := routeKey{dest: netip.MustParsePrefix("2001:db8:9::/48")}
	sourced := routeKey{source: netip.MustParsePrefix("2001:db8:a::/48"), dest: host.dest}
	b := fabric.speakers["b"]
	b.Originate(covering.dest)
	b.OriginateFrom(sourced.dest, sourced.source)
	fabric.flush("b")
	mesh := fabric.meshes["a"]
	if _, verdict, _ := mesh.Routes.Resolve(netip.MustParseAddr("2001:db8:a::1"), address); verdict != netstack.RoutePeer {
		t.Fatalf("a packet to %s resolves as %d before the hold", address, verdict)
	}
	fabric.speakers["a"].HoldMembers([]netip.Addr{address})
	for _, from := range []netip.Addr{netip.MustParseAddr("2001:db8:a::1"), netip.MustParseAddr("2001:db8:b::1")} {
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
}
