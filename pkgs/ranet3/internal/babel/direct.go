// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package babel

import (
	"net/netip"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/trust"
)

type directOwners struct {
	local identity.Identity
	index *trust.Index
}

type directLink struct{}

// SetDirectOwners queues withdrawals before the new allocations are published.
func (s *Speaker) SetDirectOwners(local identity.Identity, index *trust.Index) {
	owners := directOwners{local: local.Node(), index: index}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.owners = owners
	for _, n := range s.neighbors {
		if n.direct == nil {
			continue
		}
		for key := range n.advertised {
			if _, originated := s.originate[key]; originated && owners.exports(key) {
				continue
			}
			n.owed[key] = struct{}{}
		}
		for key := range s.originate {
			if _, sent := n.advertised[key]; sent {
				continue
			}
			if owners.exports(key) {
				n.owed[key] = struct{}{}
			}
		}
	}
	s.wake()
}

func (o *directOwners) owns(id identity.Identity, addr netip.Addr) bool {
	if o.index == nil {
		return false
	}
	owner, ok := o.index.Owner(addr)
	return ok && owner == id.Node()
}

func (o *directOwners) exports(key routeKey) bool {
	return !key.source.IsValid() && key.dest.IsSingleIP() && o.owns(o.local, key.dest.Addr())
}

// HostRouteExcludingHandoff returns the exact ordinary host route the exchange
// can use without depending on a direct session, even while one is preferred.
func (s *Speaker) HostRouteExcludingHandoff(addr netip.Addr) (RouteStat, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	dest := netip.PrefixFrom(addr, addr.BitLen())
	entry := s.routes.entries[routeKey{dest: dest}]
	if entry == nil || entry.selected.neighbor == nil {
		return RouteStat{}, false
	}
	sel := entry.selected
	return RouteStat{Destination: dest, Via: sel.neighbor.peer.ID, RouterID: sel.routerID, Seqno: sel.seqno, Metric: sel.cost}, true
}
