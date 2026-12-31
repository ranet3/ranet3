// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
)

// On a platform without policy rules, which darwin is, a captured entry is one
// more route into the tun. The host's own routes go ahead of it as main's do on
// linux: a longer one by its length, and one that holds all of it since the
// entry's then goes in scoped (hostTable.beneath).

// routedEntries is the route of each entry in a family the tun holds an address
// of the overlay of
func (r *Reconciler) routedEntries(entries []CapturedEntry) []Route {
	if len(entries) == 0 {
		return nil
	}
	lacks := r.unaddressed(r.tun)
	var out []Route
	for _, entry := range entries {
		if !slices.Contains(lacks, familyOf(entry.To.Addr())) {
			out = append(out, Route{Destination: entry.To, Metric: routeMetric(entry.To, false)})
		}
	}
	return out
}

// withEntries is routes with those of the captured entries, each once beside an
// equal one of the mesh's. A hold stays, as it answers ahead of them on linux.
func (r *Reconciler) withEntries(routes []Route) []Route {
	for _, lead := range r.leads {
		if !slices.Contains(routes, lead) {
			routes = append(routes, lead)
		}
	}
	return routes
}

// besideEntry reports whether a captured entry holds a part of route's
// destination by another route, as one that widened or narrowed does. Such a
// route goes behind the adds, so what both hold never misses the tun.
func (r *Reconciler) besideEntry(route Route) bool {
	return !route.Unreachable && slices.ContainsFunc(r.leads, func(lead Route) bool {
		return lead.Destination != route.Destination && lead.Destination.Overlaps(route.Destination)
	})
}

// routedLeft reports whether this pass may have left the route of an entry taken
// out. The loader refuses an entry that counts as a default, so a route that does
// and stays says nothing of them.
func (r *Reconciler) routedLeft() bool {
	return !r.routesListed || slices.ContainsFunc(r.stale, func(route Route) bool { return !route.Cover && !r.captures(route) })
}

// routedStates judges each entry by the routes this pass left
func (r *Reconciler) routedStates(entries []CapturedEntry) []CapturedState {
	if len(entries) == 0 {
		return nil
	}
	lacks, scopes := r.unaddressed(r.tun), r.platformScopes()
	unscoped := func(route Route) bool { return !route.Cover && !route.Scoped && (scopes == nil || !scopes(route)) }
	led := func(piece Route) bool {
		for route := range r.installed {
			if !route.Unreachable && unscoped(route) && encloses(route.Destination, piece.Destination) {
				return true
			}
		}
		return false
	}
	var out []CapturedState
	for _, entry := range entries {
		state := CapturedState{CapturedEntry: entry}
		lacking := slices.IndexFunc(r.lacked, func(piece Route) bool {
			return unscoped(piece) && encloses(entry.To, piece.Destination) && !led(piece)
		})
		switch family := familyOf(entry.To.Addr()); {
		case slices.Contains(lacks, family):
			state.Fault = fmt.Sprintf("the tun holds no %s address of the overlay", family)
		case !r.routesListed:
			state.Fault = "the routes could not be listed"
		case lacking >= 0:
			state.Fault = "the kernel lacks route " + r.lacked[lacking].Destination.String()
		}
		out = append(out, state)
	}
	return out
}

// MainRoutes reads the part of each prefix of to that the host's own routes
// answer for, those the underlay's selection holds where there is one
func (r *Reconciler) MainRoutes(to []netip.Prefix) ([]MainRoutes, error) {
	if r.rt.Selection == nil {
		return ReadMainRoutes(to)
	}
	table := r.rt.Selection.table()
	if table.unknown {
		return nil, errors.New("kernel: the host's routes could not be read")
	}
	out := make([]MainRoutes, len(to))
	for i, prefix := range to {
		out[i].Over, _ = table.holding(Route{Destination: prefix})
		for _, route := range table.routes {
			if route.candidate(table.mesh) && route.destination.Bits() > prefix.Bits() && prefix.Contains(route.destination.Addr()) {
				out[i].Inside++
			}
		}
	}
	return out, nil
}
