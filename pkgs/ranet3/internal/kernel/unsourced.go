// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"fmt"
	"iter"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/sadr"
	"ranet3.com/pkgs/ranet3/schema"
)

// sourcer is the optional half of a platform whose table keys an IPv6 route by
// its source and holds its preferred source, as linux's does. On one without
// it, darwin's, mode 2 installs a default from a source holding an address of
// cap.table's with no source.
type sourcer interface {
	// replaceRoute rewrites in place the unsourced default a listing read as
	// this reconciler's, and answers fs.ErrNotExist where that route has gone
	replaceRoute(Route) error
}

// unspecifiedSource is the source linux looks a send with no source yet up from
var unspecifiedSource = netip.PrefixFrom(netip.IPv6Unspecified(), 128)

// unsourcedDefault is mode 2's own route for a send with no source yet, which
// the kernel then gives prefsrc as its source
func unsourcedDefault(prefsrc netip.Addr) Route {
	root := netip.PrefixFrom(netip.IPv6Unspecified(), 0)
	return Route{Destination: root, Source: unspecifiedSource, Metric: routeMetric(root, false), Prefsrc: prefsrc}
}

// isUnsourcedDefault reports a route that differs from an unsourcedDefault in
// its preferred source alone
func isUnsourcedDefault(route Route) bool { return route == unsourcedDefault(route.Prefsrc) }

// leavesOut reports a learned route whose source, longer than ::/0, holds the
// unspecified address but not every address the tun can give a send. Linux
// would answer a send with no source by it whatever source it then picks (RFC
// 9079 section 4). On linux the rule acts at ::/0 alone, since deleting a
// sourced route elsewhere can leave its siblings unreachable.
func (r *Reconciler) leavesOut(source, destination netip.Prefix) bool {
	return r.readsTun(source, destination) && !r.holdsTun(source)
}

// readsTun reports a learned route leavesOut judges by the tun's addresses
func (r *Reconciler) readsTun(source, destination netip.Prefix) bool {
	return source.Bits() > 0 && source.Contains(netip.IPv6Unspecified()) && (r.rules == nil || destination.Bits() == 0)
}

// snapshotReadsTun reports whether the pass needs the tun's addresses for a
// route of snapshot
func (r *Reconciler) snapshotReadsTun(snapshot []sadr.Route[*netstack.Peer]) bool {
	return slices.ContainsFunc(snapshot, func(entry sadr.Route[*netstack.Peer]) bool { return r.readsTun(entry.Source, entry.Destination) })
}

// holdsTun reports whether source holds each IPv6 address of the tun but
// link-local ones, whoever assigned it, and the tun holds one at least
func (r *Reconciler) holdsTun(source netip.Prefix) bool {
	held := false
	for _, prefix := range r.tun {
		address := prefix.Addr()
		if !address.Is6() || address.IsLinkLocalUnicast() {
			continue
		}
		if !source.Contains(address) {
			return false
		}
		held = true
	}
	return held
}

// ownsAddressIn reports whether cap.table assigns an address inside source
// that the tun's last listing holds, so a failed assignment leaves no send
// with no source to an address the source does not serve
func (r *Reconciler) ownsAddressIn(source netip.Prefix) bool {
	return slices.ContainsFunc(r.addresses, func(address netip.Prefix) bool {
		return source.Contains(address.Addr()) && slices.ContainsFunc(r.tun, func(held netip.Prefix) bool { return held.Addr() == address.Addr() })
	})
}

// strays reports whether the tun holds an IPv6 address, link-local ones aside,
// from which the mesh takes no send a default brings in with its source dropped,
// each of defaults carrying the source it was learned from
func (r *Reconciler) strays(defaults []Route) bool {
	return slices.ContainsFunc(defaults, func(dropped Route) bool {
		return r.ownsAddressIn(dropped.Source) && slices.ContainsFunc(r.tun, func(held netip.Prefix) bool {
			address := held.Addr()
			return address.Is6() && !address.IsLinkLocalUnicast() && !slices.ContainsFunc(defaults, func(route Route) bool {
				return route.Destination.Bits() <= dropped.Destination.Bits() && route.Destination.Contains(dropped.Destination.Addr()) &&
					(!route.Source.IsValid() || route.Source.Contains(address))
			})
		})
	})
}

// pickPreferred is each address of cap.table's inside one of sources that the
// tun's listing holds, in the order the reconciler picks one. An address the
// pass under way assigned waits for the next, which its notification wakes:
// linux refuses a tentative address as a preferred source, and a sourced
// reload or enable does not outlive a failed pass.
func (r *Reconciler) pickPreferred(sources []netip.Prefix) []netip.Addr {
	var out []netip.Addr
	for _, prefix := range r.addresses {
		address := prefix.Addr()
		if slices.ContainsFunc(sources, func(source netip.Prefix) bool { return source.Contains(address) }) &&
			slices.ContainsFunc(r.tun, func(held netip.Prefix) bool { return held.Addr() == address }) &&
			!slices.Contains(r.assigned, prefix) {
			out = append(out, address)
		}
	}
	return out
}

// defaultsMet is which families hold a route of routes that counts as a default
// and meets a send of the host's own with no source yet, and which hold one
// that does not. Where the platform holds sources such a send is looked up from
// the unspecified address, and then
//   - the unsourced default meets it while this pass could pick its preferred
//     source, and one left without is no default of the mesh's
//   - a route from another source meets it where that source holds the
//     unspecified address and each address the send can take
//   - a route with no source meets it but beside a route with one at its
//     destination, which linux searches alone, the root excepted
//     (fib6_node_lookup_1)
//
// Elsewhere a route with a source is scoped to the tun and meets none.
func (r *Reconciler) defaultsMet(routes iter.Seq[Route]) (met, unmet map[Family]bool) {
	met, unmet = map[Family]bool{}, map[Family]bool{}
	beside := map[netip.Prefix]bool{}
	if r.sourcer != nil {
		for _, set := range []iter.Seq[Route]{routes, slices.Values(r.wanted)} {
			for route := range set {
				if route.Source.IsValid() && route.Destination.Bits() > 0 {
					beside[route.Destination] = true
				}
			}
		}
	}
	for route := range routes {
		if !r.captures(route) {
			continue
		}
		var meets bool
		switch {
		case r.sourcer == nil:
			meets = !route.Source.IsValid()
		case isUnsourcedDefault(route):
			if meets = slices.Contains(r.pickable, route.Prefsrc); !meets {
				continue
			}
		case route.Source.IsValid():
			meets = route.Source.Contains(netip.IPv6Unspecified()) && r.holdsTun(route.Source)
		default:
			meets = !beside[route.Destination]
		}
		if family := familyOf(route.Destination.Addr()); meets {
			met[family] = true
		} else {
			unmet[family] = true
		}
	}
	return met, unmet
}

// carriesUnsourced reports whether a route of routes meets a send of the host's
// own with no source yet
func (r *Reconciler) carriesUnsourced(routes iter.Seq[Route]) bool {
	met, _ := r.defaultsMet(routes)
	return len(met) > 0
}

// switchState is the word and the note of a switch that reads back as written,
// as routing.md's "The kill switch's state" gives them. It reads what the last
// listing and the writes after it left installed, and this pass's addresses.
func (r *Reconciler) switchState() (FallbackState, string) {
	met, unmet := r.defaultsMet(maps.Keys(r.installed))
	state := FallbackHolding
	var covered []Family
	for _, family := range []Family{FamilyIPv4, FamilyIPv6} {
		if r.exitStatus != nil && slices.Contains(r.exitStatus.Unaddressed, family) {
			continue
		}
		covered = append(covered, family)
		if met[family] {
			state = FallbackPassing
		}
	}
	var notes []string
	if !r.routesListed {
		notes = append(notes, "the pass did not list the routes, so the state reads the last listing")
	}
	for _, family := range covered {
		switch {
		case met[family] && family == FamilyIPv6 && r.defaultStrayed:
			notes = append(notes, "the tun holds an ipv6 address the mesh's ipv6 default does not take")
		case met[family] || !r.ownsOverlay(family):
		case unmet[family]:
			notes = append(notes, fmt.Sprintf("the mesh's %s default takes only the sources it names", family))
		case family == FamilyIPv6 && r.defaultLeftOut:
			notes = append(notes, "the mesh's ipv6 default is left out for its source")
		case state == FallbackPassing:
			notes = append(notes, fmt.Sprintf("no %s default from the mesh is installed", family))
		}
	}
	return state, strings.Join(notes, ", ")
}

// ownsOverlay reports whether cap.table assigns an overlay address of family
func (r *Reconciler) ownsOverlay(family Family) bool {
	return slices.ContainsFunc(r.addresses, func(address netip.Prefix) bool {
		return familyOf(address.Addr()) == family && schema.InsideOverlay(netip.PrefixFrom(address.Addr(), address.Addr().BitLen()), r.rt.Overlay)
	})
}
