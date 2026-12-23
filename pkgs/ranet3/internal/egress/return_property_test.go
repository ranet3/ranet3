// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package egress

import (
	"net/netip"
	"slices"
	"testing"

	"hegel.dev/go/hegel"

	"ranet3.com/pkgs/ranet3/internal/pbt"
	"ranet3.com/pkgs/ranet3/schema"
)

// For any return, classes and mesh addresses, a family's In direction
// translates to the one address its first namer names, of its return, its class
// from every source and the node's mesh addresses, and is refused where none
// names one, the mesh addresses are several or the one is in class E. What the
// other family names moves nothing
func TestReturnSourceIsTheFirstNamersOneAddress(t *testing.T) {
	addresses := []netip.Addr{
		netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("240.0.0.1"), netip.MustParseAddr("169.254.0.1"),
		netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2"), netip.MustParseAddr("fe80::1"),
	}
	translations := []Translation{{None: true}, {Auto: true}, {Addr: netip.MustParseAddr("198.51.100.9")}, {Addr: netip.MustParseAddr("240.0.0.9")}}
	translations6 := []Translation{{None: true}, {Auto: true}, {Addr: netip.MustParseAddr("2001:db8::9")}}
	classE := netip.MustParsePrefix("240.0.0.0/4")
	pbt.Check(t, func(ht *hegel.T) {
		returned4 := hegel.Draw(ht, hegel.SampledFrom([]schema.Addr{schema.MustAddr("192.0.2.7"), schema.MustAddr("240.0.0.7")}))
		cfg := Egress{Return: &Return{To: pbt.Subset(ht, []schema.Addr{returned4, schema.MustAddr("2001:db8::7")}, 0, 2)}}
		for _, from := range pbt.Subset(ht, froms, 0, len(froms)) {
			to := translations
			if from.Addr().Is6() {
				to = translations6
			}
			cfg.Translate = append(cfg.Translate, Class{From: from, To: hegel.Draw(ht, hegel.SampledFrom(to))})
		}
		mesh := pbt.Subset(ht, addresses, 0, len(addresses))
		for _, family := range []uint8{FamilyIPv4, FamilyIPv6} {
			of := func(address netip.Addr) bool { return address.IsValid() && address.Is4() == (family == FamilyIPv4) }
			var returned, every, own []netip.Addr
			for _, to := range cfg.Return.To {
				if of(to.Addr) {
					returned = append(returned, to.Addr)
				}
			}
			for _, class := range cfg.Translate {
				if class.From.Bits() == 0 && of(class.To.Addr) {
					every = append(every, class.To.Addr)
				}
			}
			for _, address := range mesh {
				if of(address) && !address.IsLinkLocalUnicast() {
					own = append(own, address)
				}
			}
			var want netip.Addr
			for _, named := range [][]netip.Addr{returned, every, own} {
				if len(named) == 0 {
					continue
				}
				if len(named) == 1 && !classE.Contains(named[0]) {
					want = named[0]
				}
				break
			}
			got, err := cfg.ReturnSource(family, mesh)
			if got != want || (err == nil) != want.IsValid() {
				ht.Fatalf("under %+v with classes %v and mesh addresses %v the %s source is %v (%v), want %v",
					cfg.Return, cfg.Translate, mesh, FamilyName(family), got, err, want)
			}
			if off, err := (Egress{Translate: cfg.Translate}).ReturnSource(family, mesh); err != nil || off.IsValid() {
				ht.Fatalf("with return off the %s source is %v (%v), want none", FamilyName(family), off, err)
			}
			mixed := slices.Clone(cfg.Return.To)
			slices.Reverse(mixed)
			if again, _ := (Egress{Return: &Return{To: mixed}, Translate: cfg.Translate}).ReturnSource(family, mesh); again != got {
				ht.Fatalf("with the addresses of return as %v the %s source is %v, want %v", mixed, FamilyName(family), again, got)
			}
		}
	})
}
