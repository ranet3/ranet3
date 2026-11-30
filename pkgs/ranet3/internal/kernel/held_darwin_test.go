// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"net/netip"
	"testing"

	"ranet3.com/pkgs/ranet3/schema"
)

// A membership hold outside the overlay goes in apart and unscoped, as an
// overlay hold does, where any other hold there goes in scoped and an unbound
// send would pass it by the host's default or a longer host route on another
// interface. A sourced key at the address stays scoped.
func TestMembershipHoldGoesInApartOutsideTheOverlay(t *testing.T) {
	p, _ := testPlatform(t, Table{ID: DefaultTable, Proto: DefaultProtocol}, Runtime{Overlay: []schema.Prefix{schema.MustPrefix("10.66.0.0/16")}})
	held := netip.MustParsePrefix("192.0.2.9/32")
	hold := Route{Destination: held, Unreachable: true}
	if p.heldApart(hold) || !p.scopeRoute(hold) {
		t.Fatalf("a hold outside the overlay with no membership hold: apart %v, scoped %v", p.heldApart(hold), p.scopeRoute(hold))
	}
	p.holdApart(hostKeys([]netip.Addr{held.Addr()}))
	if !p.heldApart(hold) || p.scopeRoute(hold) {
		t.Fatalf("a membership hold: apart %v, scoped %v, want apart and unscoped", p.heldApart(hold), p.scopeRoute(hold))
	}
	sourced := Route{Destination: held, Source: netip.MustParsePrefix("10.66.1.0/24"), Unreachable: true}
	if p.heldApart(sourced) || !p.scopeRoute(sourced) {
		t.Fatalf("a sourced key at the held address: apart %v, scoped %v", p.heldApart(sourced), p.scopeRoute(sourced))
	}
	p.holdApart(nil)
	if p.heldApart(hold) {
		t.Fatal("the hold stayed apart once the membership hold ended")
	}
}
