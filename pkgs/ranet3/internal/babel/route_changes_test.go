// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package babel

import (
	"log/slog"
	"net/netip"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/internal/events"
)

// each time selection moves a prefix to another next hop, to none or from none, counts once, and a metric change alone does not
// each selection event names the next hop it replaced, and none where there was none
func TestRouteChangesAreCountedAndNameTheNextHopReplaced(t *testing.T) {
	bus := events.New()
	speaker, b, _ := captureSpeaker(t, Config{}, Runtime{Events: bus})
	other := newTestPeer(t, "other", nil)
	t.Cleanup(speaker.AddPeer(other.Peer, identity.Identity{}).Close)
	c := speaker.neighbors["other"]
	makeNeighborReachable(b)
	makeNeighborReachable(c)
	key := routeKey{dest: netip.MustParsePrefix("fd00:1::/64")}
	now := time.Now()
	changes := func() uint64 { return speaker.Stats().RouteChanges }
	update := func(n *neighborState, origin byte, metric uint16) {
		speaker.mu.Lock()
		defer speaker.mu.Unlock()
		speaker.routes.update(n, key, advertisement{routerID: [8]byte{origin}, seqno: 1, metric: metric}, time.Minute, now)
	}
	for _, step := range []struct {
		what  string
		do    func()
		count uint64
	}{
		{"b announcing the prefix", func() { update(b, 1, 64) }, 1},
		{"c announcing it as well", func() { update(c, 2, 64) }, 1},
		{"b's metric falling", func() { update(b, 1, 50) }, 1},
		{"b retracting it", func() { update(b, 1, MetricInfinity) }, 2},
		{"c retracting it", func() { update(c, 2, MetricInfinity) }, 3},
	} {
		step.do()
		if got := changes(); got != step.count {
			t.Fatalf("after %s the speaker counts %d route changes, want %d", step.what, got, step.count)
		}
	}
	selected := bus.Recorded(func(kind, _ string, _ []slog.Attr) bool { return kind == "babel.route.selected" }, 0)
	if len(selected) != 2 {
		t.Fatalf("%d selections were recorded, want 2", len(selected))
	}
	for i, want := range []struct{ peer, from string }{{b.peer.ID, ""}, {c.peer.ID, b.peer.ID}} {
		from, named := selected[i].Attrs["from"]
		if selected[i].Peer != want.peer || from != want.from || named != (want.from != "") {
			t.Errorf("selection %d went to %q from %q, named %t, want to %q from %q", i, selected[i].Peer, from, named, want.peer, want.from)
		}
	}
}
