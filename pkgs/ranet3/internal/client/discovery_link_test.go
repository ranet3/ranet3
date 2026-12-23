// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/ipv4"

	"ranet3.com/pkgs/ranet3/internal/lan"
)

// an entry lives as long as the key its datagram verified under is the one the document gives the node
func TestDiscoveryDropsEntryOfReplacedKey(t *testing.T) {
	c, d, _, peer := discoveryFixture(t)
	cm := &ipv4.ControlMessage{IfIndex: 5, TTL: 255}
	arrives := func(wire *lan.Wire, at time.Time) {
		t.Helper()
		query, err := wire.Send(lan.Query, 13000, discoveryRemote, netip.Addr{}, at)
		if err != nil {
			t.Fatal(err)
		}
		d.arrived(at, cm, discoveryRemote, 17000, query[:])
	}
	holds := func(step string, entries, expired int) {
		t.Helper()
		if got := len(d.links["link-a"].active); got != entries {
			t.Errorf("%s: the link holds %d entries, want %d", step, got, entries)
		}
		if got := len(discoveryEvents(c.events, "discovery.expired")); got != expired {
			t.Errorf("%s: %d entries expired, want %d", step, got, expired)
		}
	}
	arrives(peer, discoveryNow)
	holds("a query of the peer", 1, 0)

	c.serving.Store(discoveryView(discoveryIndex(t, discoveryKey(2)), true))
	d.sync(discoveryNow.Add(time.Second))
	holds("another document with the same key", 1, 0)

	successor := discoveryView(discoveryIndex(t, discoveryKey(3)), true)
	c.serving.Store(successor)
	d.sync(discoveryNow.Add(2 * time.Second))
	holds("a document with another key", 0, 1)
	arrives(peer, discoveryNow.Add(3*time.Second))
	holds("a query under the old key", 0, 1)

	replaced, err := lan.New(successor.index, successor.held.Verified.Payload.Mesh, discoveryPeer, discoveryKey(3))
	if err != nil {
		t.Fatal(err)
	}
	arrives(replaced, discoveryNow.Add(4*time.Second))
	holds("a query under the new key", 1, 1)
}
