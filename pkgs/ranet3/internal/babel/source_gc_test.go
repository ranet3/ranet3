// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package babel

import (
	"net/netip"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/internal/netstack"
)

// A lost retraction leaves a neighbor using the last finite Update until its
// expiry. The source distance must survive even a later shorter update interval.
func TestLongUpdateKeepsSourceDistanceUntilNeighborExpires(t *testing.T) {
	long := Config{Hello: dur(10 * time.Minute), Update: dur(10 * time.Minute)}
	if err := long.Validate(); err != nil {
		t.Fatalf("the supported long interval was refused: %v", err)
	}
	now := time.Now()
	key := routeKey{dest: netip.MustParsePrefix("2001:db8::/64")}
	origin := [8]byte{1}
	a, b := &neighborState{peer: &netstack.Peer{ID: "a"}}, &neighborState{peer: &netstack.Peer{ID: "b"}}
	makeNeighborReachable(a)
	makeNeighborReachable(b)
	rt := newRouteTable(func(routeKey, routeSelection, *neighborState) {})
	rt.updateExpiry = deadTimeout(long.UpdateInterval()) + long.HelloInterval()
	rt.update(a, key, advertisement{routerID: origin, seqno: 1, metric: 10}, time.Hour, now)
	rt.observe(key, advertisement{routerID: origin, seqno: 1, metric: 100}, a.peer.ID, now)
	rt.noteAdvertised(key, now)
	expires := rt.advertisedUntil[key]
	if !expires.After(now.Add(sourceGCTime)) {
		t.Fatal("the advertised route expires before the ordinary source lifetime")
	}

	// A later shorter interval does not shorten the earlier update's expiry.
	rt.updateExpiry = deadTimeout(16*time.Second) + 4*time.Second
	rt.observe(key, advertisement{routerID: origin, seqno: 1, metric: 100}, a.peer.ID, now.Add(time.Second))
	rt.noteAdvertised(key, now.Add(time.Second))
	rt.update(a, key, advertisement{routerID: origin, seqno: 1, metric: MetricInfinity}, time.Hour, now.Add(2*time.Second))
	checkAt := now.Add(sourceGCTime + 3*time.Second)
	rt.sweepSources(checkAt)
	rt.update(b, key, advertisement{routerID: origin, seqno: 1, metric: 150}, time.Hour, checkAt)
	if rt.entries[key].selected.neighbor != nil {
		t.Fatal("a stale route through this node became feasible before its old update expired")
	}
	rt.sweepSources(expires)
	if _, kept := rt.sources[sourceKey{route: key, routerID: origin}]; kept {
		t.Fatal("the source distance was not collected after the old update expired")
	}
}
