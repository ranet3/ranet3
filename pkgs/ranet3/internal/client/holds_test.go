// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux

package client

import (
	"errors"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/schema"
)

func addresses(texts ...string) []netip.Addr {
	out := make([]netip.Addr, 0, len(texts))
	for _, text := range texts {
		out = append(out, netip.MustParseAddr(text))
	}
	return out
}

// heldInMesh is each host address the mesh's table holds unreachable at its host prefix with no source
func heldInMesh(mesh *netstack.Mesh) []netip.Addr {
	var out []netip.Addr
	for _, route := range mesh.Routes.Snapshot() {
		if !route.Source.IsValid() && route.Destination.IsSingleIP() && route.Value == netstack.Unreachable {
			out = append(out, route.Destination.Addr())
		}
	}
	slices.SortFunc(out, netip.Addr.Compare)
	return out
}

func TestHoldsCoverTheSignedHostsTheLocalOverlayLeavesOut(t *testing.T) {
	f := newDNSFixture(t)
	every := addresses("192.0.2.1", "192.0.2.3", "2001:db8::1")
	if got := f.c.heldNow(); !slices.Equal(got, every) {
		t.Fatalf("a node with no local overlay holds %v, want every signed host %v", got, every)
	}
	if got := heldInMesh(f.c.Mesh); !slices.Equal(got, every) {
		t.Fatalf("the mesh's table holds %v unreachable, want %v", got, every)
	}
	mismatch := recorded(f.bus, "dns.overlay.mismatch")
	if len(mismatch) != 2 || mismatch[0].Attrs["family"] != "ipv4" || mismatch[1].Attrs["family"] != "ipv6" || mismatch[0].Attrs["routing"] != "refused" {
		t.Fatalf("mismatch events %+v", mismatch)
	}
}

func TestHoldsEndWhereTheLocalOverlayComesToCover(t *testing.T) {
	f := newDNSFixture(t, schema.MustPrefix("2001:db8::/48"))
	if got := f.c.heldNow(); !slices.Equal(got, addresses("192.0.2.1", "192.0.2.3")) {
		t.Fatalf("a node whose local overlay covers IPv6 holds %v", got)
	}
	if mismatch := recorded(f.bus, "dns.overlay.mismatch"); len(mismatch) != 1 || mismatch[0].Attrs["family"] != "ipv4" {
		t.Fatalf("mismatch events %+v", mismatch)
	}
	// a local overlay coming to cover the IPv4 prefix ends those holds once the reload is published
	covered := *f.cfg
	covered.Overlay = []schema.Prefix{schema.MustPrefix("192.0.2.0/24"), schema.MustPrefix("2001:db8::/48")}
	writeConfig(t, f.configPath, &covered)
	if err := f.c.ReloadFrom(f.configPath); err != nil {
		t.Fatal(err)
	}
	if got := f.c.heldNow(); len(got) != 0 {
		t.Fatalf("held %v once both families are covered", got)
	}
	if got := heldInMesh(f.c.Mesh); len(got) != 0 {
		t.Fatalf("the mesh's table holds %v unreachable once both families are covered", got)
	}
	if len(recorded(f.bus, "dns.overlay.mismatch")) != 1 {
		t.Fatal("a family now matching was reported again")
	}
	// the local overlay leaving IPv4 out again holds it again
	writeConfig(t, f.configPath, f.cfg)
	if err := f.c.ReloadFrom(f.configPath); err != nil {
		t.Fatal(err)
	}
	if got := f.c.heldNow(); !slices.Equal(got, addresses("192.0.2.1", "192.0.2.3")) {
		t.Fatalf("held %v once the local overlay leaves IPv4 out again", got)
	}
}

func TestHoldsStandWithoutCapDNS(t *testing.T) {
	f := newDNSFixture(t, schema.MustPrefix("2001:db8::/48"))
	off := *f.cfg
	off.Cap.DNS = nil
	writeConfig(t, f.configPath, &off)
	if err := f.c.ReloadFrom(f.configPath); err != nil {
		t.Fatal(err)
	}
	if got := f.c.heldNow(); !slices.Equal(got, addresses("192.0.2.1", "192.0.2.3")) {
		t.Fatalf("held %v without cap.dns", got)
	}
	if got := heldInMesh(f.c.Mesh); !slices.Equal(got, addresses("192.0.2.1", "192.0.2.3")) {
		t.Fatalf("the mesh's table holds %v unreachable without cap.dns", got)
	}
}

func TestReloadHoldsANewAllocationBeforeItPublishesIt(t *testing.T) {
	f := newDNSFixture(t)
	before := f.c.serving.Load()
	type call struct {
		held      []netip.Addr
		published bool
	}
	var calls []call
	var answer error
	f.c.reconciler.Store(&Reconciler{Held: func(held []netip.Addr) error {
		calls = append(calls, call{slices.Clone(held), f.c.serving.Load().index != before.index})
		return answer
	}})
	successor := f.successor(t, dnsDocument(f.deviceKey, "2001:db8::2"))
	if err := os.WriteFile(f.trustPath, successor, 0600); err != nil {
		t.Fatal(err)
	}
	// a pass that read the new address's pair back nowhere refuses the reload and gives the old set back
	answer = &kernel.HoldError{Keys: []netip.Prefix{netip.MustParsePrefix("2001:db8::2/128")}}
	if err := f.c.ReloadFrom(f.configPath); err == nil || !strings.Contains(err.Error(), "hold the signed host addresses") {
		t.Fatalf("a failed guard answered %v", err)
	}
	if now := f.c.serving.Load(); now.index != before.index || now.held != before.held || now.answers != before.answers || !slices.Equal(f.c.heldNow(), addresses("192.0.2.1", "192.0.2.3", "2001:db8::1")) || slices.Contains(heldInMesh(f.c.Mesh), netip.MustParseAddr("2001:db8::2")) {
		t.Fatalf("a failed guard published the snapshot or kept its hold: held %v", f.c.heldNow())
	}
	// a pass that failed elsewhere, at a route, while the pair stands publishes
	calls, answer = nil, errors.New("kernel: scripted route add failure")
	if err := f.c.ReloadFrom(f.configPath); err != nil {
		t.Fatalf("a pass failing at a route refused the reload: %v", err)
	}
	if f.c.serving.Load().index == before.index {
		t.Fatal("a pass failing at a route kept the old snapshot")
	}
	if len(calls) == 0 || calls[0].published || !slices.Contains(calls[0].held, netip.MustParseAddr("2001:db8::2")) {
		t.Fatalf("the reconciler took %+v, want the new allocation held before the publication", calls)
	}
	if got := heldInMesh(f.c.Mesh); !slices.Contains(got, netip.MustParseAddr("2001:db8::2")) {
		t.Fatalf("the mesh's table holds %v, want the new allocation", got)
	}
	// the old set lies inside the new one, so the guard was the new set and nothing is left to release
	if len(calls) != 1 {
		t.Fatalf("the reconciler took %d sets, want the guard alone", len(calls))
	}
}

// A reload is refused before publication in the state where the pass its guard
// waits on could not delete a peer's route at the new allocation's key, which
// SetHeld answers with a HoldError naming that key alone (the kernel's
// TestSetHeldAnswersForALiveRouteAtTheHeldKey), and publishes once a later pass
// deletes the route and SetHeld answers nil
func TestReloadIsRefusedWhileALiveRouteStandsAtTheNewAllocation(t *testing.T) {
	f := newDNSFixture(t)
	before, old := f.c.serving.Load(), slices.Clone(f.c.heldNow())
	type call struct {
		held      []netip.Addr
		published bool
	}
	var calls []call
	deleted := false
	f.c.reconciler.Store(&Reconciler{Held: func(held []netip.Addr) error {
		calls = append(calls, call{slices.Clone(held), f.c.serving.Load().index != before.index})
		var keys []netip.Prefix
		for _, address := range held {
			if !deleted && !slices.Contains(old, address) {
				keys = append(keys, netip.PrefixFrom(address, address.BitLen()))
			}
		}
		if len(keys) > 0 {
			return &kernel.HoldError{Keys: keys}
		}
		return nil
	}})
	successor := f.successor(t, dnsDocument(f.deviceKey, "2001:db8::2"))
	if err := os.WriteFile(f.trustPath, successor, 0600); err != nil {
		t.Fatal(err)
	}
	if err := f.c.ReloadFrom(f.configPath); err == nil || !strings.Contains(err.Error(), "hold the signed host addresses") {
		t.Fatalf("a guard whose pass left a peer's route at the new key answered %v", err)
	}
	if len(calls) == 0 || calls[0].published || len(calls[0].held) != len(old)+1 {
		t.Fatalf("the reconciler took %+v, want the guard with the new allocation before any publication", calls)
	}
	added := slices.DeleteFunc(slices.Clone(calls[0].held), func(address netip.Addr) bool { return slices.Contains(old, address) })[0]
	if now := f.c.serving.Load(); now.index != before.index || now.held != before.held || now.answers != before.answers || !slices.Equal(f.c.heldNow(), old) || slices.Contains(heldInMesh(f.c.Mesh), added) {
		t.Fatalf("a refused reload published the snapshot or kept the new hold: held %v", f.c.heldNow())
	}
	// a later pass deletes the peer's route, so SetHeld answers nil and the reload publishes
	calls, deleted = nil, true
	if err := f.c.ReloadFrom(f.configPath); err != nil {
		t.Fatalf("a guard whose pass deleted the peer's route answered %v", err)
	}
	if f.c.serving.Load().index == before.index {
		t.Fatal("the reload kept the old snapshot once the guard held")
	}
	if len(calls) == 0 || calls[0].published || !slices.Contains(calls[0].held, added) {
		t.Fatalf("the reconciler took %+v, want the new allocation held before the publication", calls)
	}
	if !slices.Contains(f.c.heldNow(), added) || !slices.Contains(heldInMesh(f.c.Mesh), added) {
		t.Fatalf("held %v once published, want the new allocation held", f.c.heldNow())
	}
}
