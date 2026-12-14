// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"net/netip"
	"slices"

	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/sadr"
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
func (r *Reconciler) ownsAddressIn(source netip.Prefix) bool {
	return slices.ContainsFunc(r.addresses, func(address netip.Prefix) bool { return source.Contains(address.Addr()) })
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
