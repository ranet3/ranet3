// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package babel

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"hegel.dev/go/hegel"

	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/internal/pbt"
)

// a wildcard retraction leaves its sender no finite route and no offer, however many updates came since the one before it, and every other neighbor what it had
// it reads the whole table only after more than maxKeysSinceRetraction finite updates
func TestWildcardRetractionTakesBackEveryFiniteUpdate(t *testing.T) {
	const prefixes = 3 * maxKeysSinceRetraction
	keys := make([]routeKey, prefixes)
	for i := range keys {
		addr := netip.MustParseAddr("2001:db8::").As16()
		binary.BigEndian.PutUint16(addr[4:], uint16(i))
		keys[i] = routeKey{dest: netip.PrefixFrom(netip.AddrFrom16(addr), 48)}
	}
	pbt.Check(t, func(ht *hegel.T) {
		sender := &neighborState{peer: &netstack.Peer{ID: "sender"}}
		other := &neighborState{peer: &netstack.Peer{ID: "other"}}
		makeNeighborReachable(sender)
		makeNeighborReachable(other)
		rt := newRouteTable(func(routeKey, routeSelection, *neighborState) {})
		now := time.Now()
		owned := make(map[routeKey]bool)
		finite := advertisement{routerID: [8]byte{1}, seqno: 1, metric: 60}
		send := func(n *neighborState, key routeKey) {
			if owned[key] {
				rt.offer(n, key, finite, time.Hour, now)
			} else {
				rt.update(n, key, finite, time.Hour, now)
			}
		}
		held := func(n *neighborState) (count int) {
			for _, entry := range rt.entries {
				if route := entry.routes[n]; route != nil && route.rxMetric != MetricInfinity {
					count++
				}
			}
			for _, offers := range rt.offers {
				if offers[n] != nil {
					count++
				}
			}
			return count
		}
		for _, key := range keys {
			send(other, key)
		}
		walked := false
		for step := range hegel.Draw(ht, pbt.Spanning(1, 12)) {
			since := hegel.Draw(ht, pbt.Spanning(0, 2*maxKeysSinceRetraction))
			first := hegel.Draw(ht, hegel.Integers(0, prefixes-1))
			for i := range since {
				send(sender, keys[(first+i)%prefixes])
			}
			for range hegel.Draw(ht, hegel.Integers(0, 4)) {
				key := keys[(first+hegel.Draw(ht, hegel.Integers(0, prefixes-1)))%prefixes]
				if owned[key] {
					rt.restore(key, now)
				} else {
					rt.setAside(key, now)
				}
				owned[key] = !owned[key]
			}
			before := rt.swept
			rt.retractNeighbor(sender, now)
			if left := held(sender); left != 0 {
				ht.Fatalf("step %d: %d routes and offers of the sender are left after %d updates and a wildcard retraction", step, left, since)
			}
			if left := held(other); left != prefixes {
				ht.Fatalf("step %d: the other neighbor holds %d routes and offers, want its %d", step, left, prefixes)
			}
			if read := rt.swept - before; walked && since <= maxKeysSinceRetraction && read > since {
				ht.Fatalf("step %d: a wildcard retraction after %d updates read %d keys", step, since, read)
			}
			walked = true
		}
	})
}
