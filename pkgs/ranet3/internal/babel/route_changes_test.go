// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package babel

import (
	"log/slog"
	"net/netip"
	"slices"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/internal/events"
)

// announce has n advertise key from the router id origin at seqno and metric, the route table taking it at now
func announce(s *Speaker, n *neighborState, key routeKey, origin byte, seqno, metric uint16, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.routes.update(n, key, advertisement{routerID: [8]byte{origin}, seqno: seqno, metric: metric}, time.Minute, now)
}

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

// a metric change alone counts no route change, one where the announced metric crosses 0 included, and neither does the same next hop installed again, as a refresh of its forwarding entry through the install callback would install it
func TestSameNextHopCountsNoRouteChange(t *testing.T) {
	bus := events.New()
	speaker, b, _ := captureSpeaker(t, Config{}, Runtime{Events: bus})
	makeNeighborReachable(b)
	key := routeKey{dest: netip.MustParsePrefix("fd00:2::/64")}
	now := time.Now()
	for i, metric := range []uint16{0, 64, 0} {
		announce(speaker, b, key, 1, uint16(i+1), metric, now)
		if got := speaker.Stats().RouteChanges; got != 1 {
			t.Fatalf("after b announced metric %d the speaker counts %d route changes, want 1", metric, got)
		}
	}
	speaker.mu.Lock()
	selected := speaker.routes.entries[key].selected
	speaker.routes.install(key, selected, selected.neighbor)
	speaker.mu.Unlock()
	if got := speaker.Stats().RouteChanges; got != 1 {
		t.Errorf("the same next hop installed again counts %d route changes, want 1", got)
	}
	if got := bus.Recorded(func(kind, _ string, _ []slog.Attr) bool { return kind == "babel.route.selected" }, 0); len(got) != 1 {
		t.Errorf("%d selections were recorded, want 1", len(got))
	}
}

// taking a learned prefix as this node's own moves it off its next hop and counts once, as giving it back, which selects the next hop again, does
func TestTakingALearnedPrefixAsOwnCountsAsGivingItBackDoes(t *testing.T) {
	speaker, b, _ := captureSpeaker(t, Config{})
	makeNeighborReachable(b)
	prefix := netip.MustParsePrefix("fd00:3::/64")
	key := routeKey{dest: prefix}
	announce(speaker, b, key, 1, 1, 64, time.Now())
	name := func(n *neighborState) string {
		if n == nil {
			return "none"
		}
		return n.peer.ID
	}
	for _, step := range []struct {
		what  string
		own   []OriginatedRoute
		count uint64
		next  *neighborState
	}{
		{"this node took the prefix as its own", []OriginatedRoute{{Destination: prefix}}, 2, nil},
		{"this node gave it back", nil, 3, b},
	} {
		speaker.SetOriginated(step.own)
		if got := speaker.Stats().RouteChanges; got != step.count {
			t.Errorf("after %s the speaker counts %d route changes, want %d", step.what, got, step.count)
		}
		if got := selectedNeighbor(speaker, key); got != step.next {
			t.Errorf("after %s the prefix's next hop is %s, want %s", step.what, name(got), name(step.next))
		}
	}
}

// taking a host address as this node's own moves the learned route to it from each source off its next hop, and counts each one that was selected, without an event of its own: the one babel.own.changed event of the change names the host key alone, see Stats.RouteChanges
func TestTakingAHostAddressAsOwnCountsEachRouteToItFromASource(t *testing.T) {
	bus := events.New()
	speaker, b, _ := captureSpeaker(t, Config{}, Runtime{Events: bus})
	makeNeighborReachable(b)
	address := netip.MustParseAddr("fd00:3::1")
	host := netip.PrefixFrom(address, address.BitLen())
	keys := []routeKey{
		{source: netip.MustParsePrefix("fd00:a::/48"), dest: host},
		{source: netip.MustParsePrefix("fd00:b::/48"), dest: host},
	}
	now := time.Now()
	for _, key := range keys {
		announce(speaker, b, key, 1, 1, 64, now)
		if selectedNeighbor(speaker, key) != b {
			t.Fatalf("b's route %s is not selected, so this proves nothing", describeRoute(key))
		}
	}
	before, recorded := speaker.Stats().RouteChanges, len(bus.Recorded(everything, 0))
	speaker.SetAssigned([]netip.Addr{address})
	if got := speaker.Stats().RouteChanges - before; got != uint64(len(keys)) {
		t.Errorf("taking %s as its own counts %d route changes, want %d, one for each selected route to it from a source", address, got, len(keys))
	}
	for _, key := range keys {
		if got := selectedNeighbor(speaker, key); got != nil {
			t.Errorf("%s still goes by %s once the address is this node's own", describeRoute(key), got.peer.ID)
		}
	}
	var kinds []string
	for _, event := range bus.Recorded(everything, 0)[recorded:] {
		kinds = append(kinds, event.Kind)
	}
	if !slices.Equal(kinds, []string{"babel.own.changed"}) {
		t.Errorf("taking %s as its own recorded %v, want the one babel.own.changed of the change and no event for each route it displaced", address, kinds)
	}
}
