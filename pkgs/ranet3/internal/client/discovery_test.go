// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/ipv4"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/ike"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/lan"
	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

const (
	discoveryReceiveTimeout = 2 * time.Second
	discoveryReceivePoll    = 5 * time.Millisecond
)

var (
	discoveryNow    = time.Unix(600000, 0)
	discoverySelf   = identity.MustParse("example/self")
	discoveryPeer   = identity.MustParse("example/peer")
	discoverySource = netip.MustParseAddr("192.0.2.10")
	discoveryRemote = netip.MustParseAddr("192.0.2.11")
	discoveryPrefix = netip.MustParsePrefix("192.0.2.10/24")
)

type discoveryNetwork struct{ state kernel.NetworkState }

func (*discoveryNetwork) Changes() <-chan kernel.NetworkChange { return nil }
func (n *discoveryNetwork) State() (kernel.NetworkState, kernel.NetworkChange) {
	return n.state, kernel.NetworkChange{}
}
func (n *discoveryNetwork) Snapshot() (kernel.NetworkState, kernel.NetworkChange, kernel.WatchHealth) {
	return n.state, kernel.NetworkChange{}, kernel.WatchHealth{}
}
func (*discoveryNetwork) Health() kernel.WatchHealth     { return kernel.WatchHealth{} }
func (*discoveryNetwork) HealthChanged() <-chan struct{} { return nil }
func (*discoveryNetwork) Close() error                   { return nil }

func discoveryKey(seed byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize))
}
func discoveryIndex(t *testing.T, peerKey ed25519.PrivateKey, shared ...bool) *trustdoc.Index {
	t.Helper()
	var nodes []trustdoc.Node
	for _, entry := range []struct {
		name string
		key  ed25519.PrivateKey
	}{{discoverySelf.String(), discoveryKey(1)}, {discoveryPeer.String(), peerKey}} {
		if entry.key == nil {
			continue
		}
		der, err := x509.MarshalPKIXPublicKey(entry.key.Public())
		if err != nil {
			t.Fatal(err)
		}
		text := base64.StdEncoding.EncodeToString(der)
		endpoint := "0"
		nodes = append(nodes, trustdoc.Node{Name: entry.name, Key: &text, Endpoints: []trustdoc.Endpoint{{ID: &endpoint, Family: "ip4", Port: 13000}}})
	}
	if len(shared) > 0 && shared[0] {
		other := nodes[1]
		other.Name = "example/other"
		nodes = append(nodes, other)
	}
	index, err := trustdoc.NewIndex(trustdoc.Document{Nodes: nodes})
	if err != nil {
		t.Fatal(err)
	}
	return index
}

func discoveryIndexNoKey(t *testing.T) *trustdoc.Index {
	t.Helper()
	endpoint := "0"
	index, err := trustdoc.NewIndex(trustdoc.Document{Nodes: []trustdoc.Node{{Name: discoverySelf.String(), Endpoints: []trustdoc.Endpoint{{ID: &endpoint, Family: "ip4", Port: 13000}}}}})
	if err != nil {
		t.Fatal(err)
	}
	return index
}

func discoveryView(index *trustdoc.Index, enabled bool) *servingState {
	return &servingState{cfg: &config.Config{Node: discoverySelf, Link: config.Link{Port: 13000, Discover: enabled, Endpoints: []config.Endpoint{{Serial: "0", Family: "ip4"}}}, Dial: config.Dial{All: true}}, index: index,
		held: &TrustHeld{Verified: trustdoc.Verified{Payload: trustdoc.Payload{Mesh: trustdoc.MeshID{6: 0x70, 8: 0x80}}}}}
}

// sharedLink is a broadcast link of the network watch
func sharedLink(name string, index int, prefixes ...netip.Prefix) kernel.Link {
	return kernel.Link{Name: name, Index: index, Broadcast: true, Prefixes: prefixes}
}

func discoveryFixture(t *testing.T) (*Client, *discovery, *discoveryNetwork, *lan.Wire) {
	t.Helper()
	index := discoveryIndex(t, discoveryKey(2))
	peer, err := lan.New(index, (discoveryView(index, true)).held.Verified.Payload.Mesh, discoveryPeer, discoveryKey(2))
	if err != nil {
		t.Fatal(err)
	}
	network := &discoveryNetwork{state: kernel.NetworkState{IPv4: kernel.NetworkFamily{Links: []kernel.Link{sharedLink("link-a", 5, discoveryPrefix)}}}}
	c := &Client{events: events.New(), network: network, privateKeys: []trustdoc.DeviceSigner{testSigner(discoveryKey(1))}, sessions: newSessionSet()}
	c.serving.Store(discoveryView(index, true))
	d := newDiscovery(c)
	c.discovery = d
	d.ready = func() error { return nil }
	d.random = rand.New(rand.NewPCG(123, 456))
	d.transmit = func([]byte, int, netip.Addr, netip.AddrPort) error { return nil }
	d.sync(discoveryNow)
	return c, d, network, peer
}

func discoveryEvents(bus *events.Bus, kind string) []control.Event {
	return bus.Recorded(func(k, _ string, _ []slog.Attr) bool { return k == kind }, 0)
}

func discoveryOffLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	logs := new(bytes.Buffer)
	original := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(logs, nil)))
	t.Cleanup(func() { slog.SetDefault(original) })
	return logs
}

func discoveryOffWarnings(logs *bytes.Buffer) int {
	return bytes.Count(logs.Bytes(), []byte(`"msg":"discovery is off"`))
}

func TestDiscoveryLinksAndReload(t *testing.T) {
	c, d, network, _ := discoveryFixture(t)
	if d.links["link-a"] == nil || d.links["link-a"].source != discoverySource {
		t.Fatal("eligible link missing")
	}
	first := d.links["link-a"]
	initialEvents := len(discoveryEvents(c.events, "discovery.changed"))
	network.state.IPv4.Links = append(network.state.IPv4.Links, kernel.Link{Name: "elsewhere", Index: 6, Prefixes: []netip.Prefix{netip.MustParsePrefix("198.51.100.4/24")}})
	d.sync(discoveryNow.Add(time.Second))
	if d.links["link-a"] != first {
		t.Fatal("change elsewhere restarted the link")
	}
	c.serving.Store(discoveryView(c.index(), true))
	d.sync(discoveryNow.Add(1500 * time.Millisecond))
	if got := len(discoveryEvents(c.events, "discovery.changed")); got != initialEvents {
		t.Fatalf("unchanged enabled state raised %d extra changed events", got-initialEvents)
	}
	network.state.IPv4.Links[0].Prefixes = []netip.Prefix{netip.MustParsePrefix("192.0.2.9/31"), discoveryPrefix, netip.MustParsePrefix("192.0.2.12/24")}
	d.sync(discoveryNow.Add(2 * time.Second))
	if d.links["link-a"] == first || d.links["link-a"].source != discoverySource {
		t.Fatal("address move did not start a burst from the first qualifying prefix")
	}
	if got := d.selectLinks(network.state.IPv4.Links); len(got) != 1 {
		t.Fatalf("a link without broadcast was admitted beside link-a: %v", got)
	}
	second := d.links["link-a"]
	network.state.IPv4.Links[0].Index = 7
	d.sync(discoveryNow.Add(2500 * time.Millisecond))
	if d.links["link-a"] == second || d.links["link-a"].index != 7 {
		t.Fatal("a link made anew did not start a burst under its new index")
	}
	network.state.IPv4.Links[0].Broadcast = false
	d.sync(discoveryNow.Add(2600 * time.Millisecond))
	if len(d.links) != 0 {
		t.Fatal("a link that ceased to take broadcasts kept its schedule")
	}
	network.state.IPv4.Links[0].Broadcast = true
	d.sync(discoveryNow.Add(2700 * time.Millisecond))
	if d.links["link-a"] == nil {
		t.Fatal("a link that takes broadcasts again is no discovery link")
	}
	network.state.IPv4.Links[0].Prefixes = []netip.Prefix{netip.MustParsePrefix("192.0.2.9/31"), netip.MustParsePrefix("192.0.2.10/32")}
	if d.selectLinks(network.state.IPv4.Links)["link-a"] != nil {
		t.Fatal("host and point-to-point prefixes admitted discovery")
	}
	network.state.IPv4.Links = nil
	d.sync(discoveryNow.Add(3 * time.Second))
	if len(d.links) != 0 {
		t.Fatal("removed link retained a schedule")
	}
	c.serving.Store(discoveryView(c.index(), false))
	d.sync(discoveryNow.Add(4 * time.Second))
	if d.wire != nil || len(d.links) != 0 {
		t.Fatal("off retained discovery state")
	}
	network.state.IPv4.Links = []kernel.Link{sharedLink("link-a", 5, discoveryPrefix)}
	c.serving.Store(discoveryView(c.index(), true))
	d.sync(discoveryNow.Add(5 * time.Second))
	if d.wire == nil || d.links["link-a"].link.Next().Before(discoveryNow.Add(5*time.Second)) {
		t.Fatal("on did not start a new burst")
	}
	c.serving.Store(discoveryView(c.index(), true))
	d.sync(discoveryNow.Add(6 * time.Second))
	if got := len(discoveryEvents(c.events, "discovery.changed")); got != initialEvents+2 {
		t.Fatalf("unchanged reload raised discovery.changed: %d total", got)
	}
}

// a link that changes starts a burst of its own, and one beside it keeps its schedule and its entries
// links that swap their names each start one under the index and the address the name has now
func TestDiscoveryRestartsChangedLinksAlone(t *testing.T) {
	_, d, network, peer := discoveryFixture(t)
	const first, second, anew = 5, 6, 7
	other := netip.MustParsePrefix("198.51.100.10/24")
	network.state.IPv4.Links = []kernel.Link{sharedLink("link-a", first, discoveryPrefix), sharedLink("link-b", second, other)}
	d.sync(discoveryNow.Add(time.Second))
	a, b := d.links["link-a"], d.links["link-b"]
	if a == nil || b == nil {
		t.Fatalf("discovery holds %d links, want both", len(d.links))
	}
	query, err := peer.Send(lan.Query, 13000, other.Addr().Next(), netip.Addr{}, discoveryNow.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	d.arrived(discoveryNow.Add(time.Second), &ipv4.ControlMessage{IfIndex: second, TTL: 255}, other.Addr().Next(), 17000, query[:])
	next := b.link.Next()

	// each schedule from before is due by the next sync, so only a new burst has its first query after it
	at := discoveryNow.Add(2 * time.Second)
	network.state.IPv4.Links[0].Index = anew
	d.sync(at)
	if link := d.links["link-a"]; link == nil || link == a || link.index != anew || !link.link.Next().After(at) {
		t.Error("the link made anew did not start a burst under its new index")
	}
	if d.links["link-b"] != b || !b.link.Next().Equal(next) || len(b.active) != 1 {
		t.Errorf("the link beside it lost its schedule or its entry: next query %s, want %s, %d entries", b.link.Next(), next, len(b.active))
	}

	a = d.links["link-a"]
	network.state.IPv4.Links = []kernel.Link{sharedLink("link-a", second, other), sharedLink("link-b", anew, discoveryPrefix)}
	at = discoveryNow.Add(3 * time.Second)
	d.sync(at)
	for name, want := range map[string]struct {
		before *discoveryLink
		index  int
		source netip.Addr
	}{"link-a": {a, second, other.Addr()}, "link-b": {b, anew, discoverySource}} {
		link := d.links[name]
		if link == nil || link == want.before || link.index != want.index || link.source != want.source || len(link.active) != 0 || !link.link.Next().After(at) {
			t.Errorf("%s after the swap is %+v, want a new burst under index %d from %s", name, link, want.index, want.source)
		}
	}
}

func TestDiscoveryAnswersExpiryAndTrustChange(t *testing.T) {
	c, d, _, peer := discoveryFixture(t)
	var destinations []netip.AddrPort
	d.transmit = func(packet []byte, index int, source netip.Addr, to netip.AddrPort) error {
		if index != 5 || source != discoverySource || len(packet) != lan.DatagramSize {
			t.Fatal("send did not name the discovery link")
		}
		destinations = append(destinations, to)
		return nil
	}
	query, err := peer.Send(lan.Query, 13000, discoveryRemote, netip.Addr{}, discoveryNow)
	if err != nil {
		t.Fatal(err)
	}
	cm := &ipv4.ControlMessage{IfIndex: 5, TTL: 255}
	d.arrived(discoveryNow, cm, discoveryRemote, 17000, query[:])
	wrongLink, err := peer.Send(lan.Query, 13000, discoveryRemote, netip.Addr{}, discoveryNow.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	d.arrived(discoveryNow.Add(time.Second), &ipv4.ControlMessage{IfIndex: 6, TTL: 255}, discoveryRemote, 17000, wrongLink[:])
	if len(destinations) != 1 || d.links["link-a"].active[discoveryPeer].Last != discoveryNow {
		t.Fatal("query on an unselected arrival interface reached the link")
	}
	if len(destinations) != 1 || destinations[0] != netip.AddrPortFrom(discoveryRemote, 17000) {
		t.Fatalf("answer destination = %v", destinations)
	}
	if got := d.links["link-a"].active[discoveryPeer].Last; got != discoveryNow {
		t.Fatalf("entry last = %s", got)
	}
	d.arrived(discoveryNow.Add(time.Second), cm, discoveryRemote, 17000, query[:])
	if len(destinations) != 1 || d.links["link-a"].active[discoveryPeer].Last != discoveryNow {
		t.Fatal("duplicate answered or refreshed an entry")
	}
	d.arrived(discoveryNow.Add(2*time.Second), &ipv4.ControlMessage{IfIndex: 5, TTL: 254}, discoveryRemote, 17000, query[:])
	if d.links["link-a"].refused[lan.Hop] != 1 {
		t.Fatal("TTL 254 admitted")
	}
	d.arrived(discoveryNow.Add(2*time.Second), cm, netip.MustParseAddr("198.51.100.11"), 17000, query[:])
	if d.links["link-a"].refused[lan.Prefix] != 1 {
		t.Fatal("outside source admitted")
	}
	d.arrived(discoveryNow.Add(2*time.Second), cm, discoveryRemote, 17000, append(query[:], 0))
	if d.links["link-a"].refused[lan.Malformed] != 1 {
		t.Fatal("oversized datagram admitted")
	}
	bad := query
	bad[127] ^= 1
	d.arrived(discoveryNow.Add(3*time.Second), cm, discoveryRemote, 17000, bad[:])
	if d.links["link-a"].refused[lan.Signature] != 1 {
		t.Fatal("invalid signature admitted")
	}
	if len(destinations) != 1 {
		t.Fatal("a refused datagram drew an answer")
	}
	if len(c.discovery.entries(discoveryPeer, discoveryNow.Add(lan.EntryLife+time.Nanosecond))) != 0 {
		t.Fatal("debug entry outlived EntryLife")
	}
	d.advance(discoveryNow.Add(lan.EntryLife + time.Nanosecond))
	if len(discoveryEvents(c.events, "discovery.expired")) != 1 {
		t.Fatal("silence did not expire an entry")
	}
	query2, _ := peer.Send(lan.Query, 13000, discoveryRemote, netip.Addr{}, discoveryNow.Add(92*time.Second))
	d.arrived(discoveryNow.Add(92*time.Second), cm, discoveryRemote, 17000, query2[:])
	oldWire := d.wire
	successor := discoveryIndex(t, discoveryKey(2))
	c.serving.Store(discoveryView(successor, true))
	d.sync(discoveryNow.Add(93 * time.Second))
	if d.wire == oldWire || d.wire == nil {
		t.Fatal("trust successor retained the old wire")
	}
	if v := d.wire.Receive(discoveryNow.Add(93*time.Second), d.arrival(discoveryRemote, 255, 5), query2[:]); v.Reason != lan.Accepted || v.Duplicate {
		t.Fatalf("successor did not verify again: %+v", v)
	}
	c.serving.Store(discoveryView(discoveryIndex(t, nil), true))
	d.sync(discoveryNow.Add(94 * time.Second))
	if len(d.links["link-a"].active) != 0 {
		t.Fatal("removed node's entry survived the trust change")
	}
	if v := d.wire.Receive(discoveryNow.Add(94*time.Second), d.arrival(discoveryRemote, 255, 5), query2[:]); v.Reason != lan.Unknown {
		t.Fatalf("removed node's tag survived: %+v", v)
	}
	c.serving.Store(discoveryView(discoveryIndex(t, discoveryKey(2)), true))
	d.sync(discoveryNow.Add(95 * time.Second))
	d.arrived(discoveryNow.Add(95*time.Second), cm, discoveryRemote, 17000, query2[:])
	if len(d.links["link-a"].active) != 1 {
		t.Fatal("restored peer did not return")
	}
	c.serving.Store(discoveryView(discoveryIndex(t, discoveryKey(2), true), true))
	d.sync(discoveryNow.Add(96 * time.Second))
	if d.wire == nil || len(d.links["link-a"].active) != 0 || len(discoveryEvents(c.events, "discovery.expired")) != 3 {
		t.Fatal("peer whose key became shared kept its entry")
	}
	if v := d.wire.Receive(discoveryNow.Add(96*time.Second), d.arrival(discoveryRemote, 255, 5), query2[:]); v.Reason != lan.Unknown {
		t.Fatalf("shared peer's tag survived: %+v", v)
	}
	c.serving.Store(discoveryView(discoveryIndex(t, discoveryKey(1)), true))
	d.sync(discoveryNow.Add(97 * time.Second))
	if d.wire != nil || len(d.links) != 0 {
		t.Fatal("shared local key kept discovery open")
	}
	c.serving.Store(discoveryView(discoveryIndex(t, discoveryKey(2)), true))
	d.sync(discoveryNow.Add(98 * time.Second))
	if d.wire == nil || d.links["link-a"] == nil {
		t.Fatal("clearing shared key did not restart discovery")
	}
	before := len(destinations)
	link := d.links["link-a"]
	answered := link.answered
	for i := range 4 {
		now := discoveryNow.Add(time.Duration(99+i) * time.Second)
		fresh, err := peer.Send(lan.Query, 13000, discoveryRemote, netip.Addr{}, now)
		if err != nil {
			t.Fatal(err)
		}
		d.arrived(now, cm, discoveryRemote, 17000, fresh[:])
		want := before + min(i+1, 3)
		if len(destinations) != want || link.answered != answered+uint64(min(i+1, 3)) || link.active[discoveryPeer].Last != now {
			t.Fatalf("query %d drew %d answers, total %d, last entry %s", i+1, link.answered-answered, len(destinations), link.active[discoveryPeer].Last)
		}
	}
	t.Run("socket receive", testDiscoveryReceiveDatagrams)
	t.Run("expiry wake", testDiscoveryEntryWakesBeforeNextQuery)
}

func TestDiscoveryOwnEchoOnly(t *testing.T) {
	c, d, _, _ := discoveryFixture(t)
	link := d.links["link-a"]
	due := link.link.Next()
	d.advance(due)
	if !link.querySent || link.sent != 1 {
		t.Fatal("no signed query to compare with the echo")
	}
	cm := &ipv4.ControlMessage{IfIndex: 5, TTL: 255}
	d.arrived(due, cm, discoverySource, 17000, link.lastQuery[:])
	if len(link.refused) != 0 || len(discoveryEvents(c.events, "discovery.refused")) != 0 {
		t.Fatal("our exact query echo was counted as a refusal")
	}
	replayed, err := d.wire.Send(lan.Query, 13000, discoverySource, netip.Addr{}, due.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	d.arrived(due.Add(time.Second), cm, discoverySource, 17000, replayed[:])
	if link.refused[lan.Self] != 1 || len(discoveryEvents(c.events, "discovery.refused")) != 1 {
		t.Fatal("another datagram from our signing key was hidden as an echo")
	}
}

// a link wakes on its entry's expiry rather than its next query, and the entry's message took it off the sparse schedule its silence had put it on
func testDiscoveryEntryWakesBeforeNextQuery(t *testing.T) {
	c, d, _, peer := discoveryFixture(t)
	link := d.links["link-a"]
	// the 3 queries of the burst and 6 ordinary ones that hear nothing
	var due time.Time
	for range 9 {
		due = link.link.Next()
		d.advance(due)
	}
	if !link.link.Sparse() {
		t.Fatal("a silent link is not sparse")
	}
	now := due.Add(time.Second)
	query, err := peer.Send(lan.Query, 13000, discoveryRemote, netip.Addr{}, now)
	if err != nil {
		t.Fatal(err)
	}
	d.arrived(now, &ipv4.ControlMessage{IfIndex: 5, TTL: 255}, discoveryRemote, 17000, query[:])
	if link.active[discoveryPeer].Last != now || link.link.Sparse() {
		t.Fatal("the sparse link did not learn the peer or stayed sparse")
	}
	if got := discoveryEvents(c.events, "discovery.sparse"); len(got) != 2 || got[0].Attrs["sparse"] != "true" || got[1].Attrs["sparse"] != "false" {
		t.Fatalf("the link recorded %+v, want it sparse and then not", got)
	}
	expires := now.Add(lan.EntryLife).Add(time.Nanosecond)
	if next := d.advance(now); !next.Equal(expires) || !link.link.Next().After(expires) {
		t.Fatalf("next wake %s, want entry expiry %s before the next query %s", next, expires, link.link.Next())
	}
	d.advance(expires)
	if _, ok := link.active[discoveryPeer]; ok || len(discoveryEvents(c.events, "discovery.expired")) != 1 {
		t.Fatal("the expiry wake retained a peer after its entry life")
	}
}

// Use a real UDP receive loop, not arrived, so the kernel's datagram length and
// source are the inputs to the admission checks.
func testDiscoveryReceiveDatagrams(t *testing.T) {
	c, d, network, peer := discoveryFixture(t)
	local := netip.MustParseAddr("127.0.0.1")
	interfaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	index := 0
	for _, iface := range interfaces {
		if iface.Flags&net.FlagLoopback != 0 && iface.Flags&net.FlagUp != 0 {
			index = iface.Index
			break
		}
	}
	if index == 0 {
		t.Fatal("no up loopback interface for UDP receive")
	}
	network.state.IPv4.Links = []kernel.Link{sharedLink("link-a", index, netip.MustParsePrefix("127.0.0.1/8"))}
	d.sync(discoveryNow.Add(time.Second))
	receiver, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(local, 0)))
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()
	socket := &discoverySocket{conn: receiver, packet: ipv4.NewPacketConn(receiver)}
	if err := socket.packet.SetControlMessage(ipv4.FlagTTL|ipv4.FlagInterface, true); err != nil {
		t.Fatal(err)
	}
	sender, err := net.DialUDP("udp4", nil, receiver.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	if err := ipv4.NewPacketConn(sender).SetTTL(255); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		d.receive(socket, d.generation)
		close(done)
	}()
	defer func() {
		receiver.Close()
		<-done
	}()
	wait := func(reason lan.Reason) {
		t.Helper()
		timer := time.NewTimer(discoveryReceiveTimeout)
		defer timer.Stop()
		ticker := time.NewTicker(discoveryReceivePoll)
		defer ticker.Stop()
		for {
			d.mu.Lock()
			got := d.links["link-a"].refused[reason]
			active := len(d.links["link-a"].active)
			d.mu.Unlock()
			if active != 0 {
				t.Fatal("a refused UDP datagram became a discovery entry")
			}
			if got == 1 {
				return
			}
			select {
			case <-timer.C:
				t.Fatalf("UDP datagram did not reach discovery.receive as %s", reason)
			case <-ticker.C:
			}
		}
	}
	query, err := peer.Send(lan.Query, 13000, local, netip.Addr{}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sender.Write(append(query[:], 0)); err != nil {
		t.Fatal(err)
	}
	wait(lan.Malformed)
	outside, err := peer.Send(lan.Query, 13000, discoveryRemote, netip.Addr{}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sender.Write(outside[:]); err != nil {
		t.Fatal(err)
	}
	wait(lan.Source)
	if len(discoveryEvents(c.events, "discovery.learned")) != 0 {
		t.Fatal("a refused UDP datagram was reported as learned")
	}
}

// discoveryFlood is the datagrams the flood test sends at once, many times what a link's arrival limit takes in
const discoveryFlood = 64 * lan.ArrivalRate

// countedNetwork counts the reads of the host's network state
type countedNetwork struct {
	*discoveryNetwork
	reads int
}

func (n *countedNetwork) State() (kernel.NetworkState, kernel.NetworkChange) {
	n.reads++
	return n.discoveryNetwork.State()
}

// a flood on a discovery link reads the host's network state and the platform's readiness once for each datagram the link's arrival limit takes in and never for the rest, which the link counts
// a flood on no discovery link reads none of them, and a peer's query after a flood is learned
func TestDiscoveryFloodReadsHostStateWithinArrivalLimit(t *testing.T) {
	c, d, network, peer := discoveryFixture(t)
	counted := &countedNetwork{discoveryNetwork: network}
	c.network = counted
	readiness := 0
	d.ready = func() error {
		readiness++
		return nil
	}
	reads := func() [2]int { return [2]int{counted.reads, readiness} }
	junk := make([]byte, lan.DatagramSize)
	flood := func(at time.Time, index int) {
		for range discoveryFlood {
			d.arrived(at, &ipv4.ControlMessage{IfIndex: index, TTL: 255}, discoveryRemote, 17000, junk)
		}
	}
	flood(discoveryNow, 6)
	if got := reads(); got != [2]int{} {
		t.Fatalf("a flood on no discovery link read the network state and readiness %v times", got)
	}
	link := d.links["link-a"]
	for second := range 3 {
		flood(discoveryNow.Add(time.Duration(second)*time.Second), 5)
		taken := (second + 1) * lan.ArrivalRate
		if got := reads(); got != [2]int{taken, taken} {
			t.Fatalf("through second %d of the flood the network state and readiness were read %v times, want %d each", second+1, got, taken)
		}
		if got, want := link.refused[lan.Flood], uint64((second+1)*(discoveryFlood-lan.ArrivalRate)); got != want {
			t.Fatalf("through second %d of the flood the link counted %d datagrams past its arrival limit, want %d", second+1, got, want)
		}
	}
	after := discoveryNow.Add(3 * time.Second)
	query, err := peer.Send(lan.Query, 13000, discoveryRemote, netip.Addr{}, after)
	if err != nil {
		t.Fatal(err)
	}
	d.arrived(after, &ipv4.ControlMessage{IfIndex: 5, TTL: 255}, discoveryRemote, 17000, query[:])
	if link.active[discoveryPeer].Last != after {
		t.Fatal("a peer's query after the flood was not learned")
	}
}

// datagrams on a discovery link that crossed a router are refused for their TTL and spend none of the link's arrivals, so an on-link peer's query that follows them is learned
func TestDiscoveryOffLinkFloodLeavesLinkPeer(t *testing.T) {
	_, d, _, peer := discoveryFixture(t)
	junk := make([]byte, lan.DatagramSize)
	for range 4 * lan.ArrivalRate {
		d.arrived(discoveryNow, &ipv4.ControlMessage{IfIndex: 5, TTL: 64}, discoveryRemote, 17000, junk)
	}
	query, err := peer.Send(lan.Query, 13000, discoveryRemote, netip.Addr{}, discoveryNow)
	if err != nil {
		t.Fatal(err)
	}
	d.arrived(discoveryNow, &ipv4.ControlMessage{IfIndex: 5, TTL: 255}, discoveryRemote, 17000, query[:])
	link := d.links["link-a"]
	if link.active[discoveryPeer].Last != discoveryNow {
		t.Fatal("datagrams that crossed a router kept an on-link peer's query from being learned")
	}
	if got := link.refused[lan.Hop]; got != 4*lan.ArrivalRate {
		t.Errorf("the link refused %d datagrams for their TTL, want %d", got, 4*lan.ArrivalRate)
	}
	if got := link.refused[lan.Flood]; got != 0 {
		t.Errorf("datagrams that crossed a router spent %d of the link's arrivals", got)
	}
}

// an arrival reads the host's state, the platform's readiness among it, only
// once its link takes it in: one on no discovery link, one that crossed a
// router and one past its link's arrival limit leave discovery as it was with
// nothing read, though the platform would refuse discovery, as macOS does with
// IPv4 forwarding on, and the next arrival its link takes in reads the refusal
// and closes discovery until its retry
func TestDiscoveryArrivalReadsAPlatformRefusalOnlyOnceItsLinkTakesItIn(t *testing.T) {
	_, d, _, _ := discoveryFixture(t)
	link := d.links["link-a"]
	if link == nil {
		t.Fatal("eligible link missing")
	}
	refusal := errors.New("lan discovery requires IPv4 forwarding off")
	reads, refusing := 0, false
	d.ready = func() error {
		reads++
		if refusing {
			return refusal
		}
		return nil
	}
	junk := make([]byte, lan.DatagramSize)
	// the link's arrivals for this second, spent while the platform lets discovery run
	for range lan.ArrivalRate {
		d.arrived(discoveryNow, &ipv4.ControlMessage{IfIndex: link.index, TTL: 255}, discoveryRemote, 17000, junk)
	}
	if reads != lan.ArrivalRate {
		t.Fatalf("the link's %d arrivals read the platform's readiness %d times", lan.ArrivalRate, reads)
	}
	reads, refusing = 0, true
	for _, arrival := range []struct {
		name       string
		index, ttl int
	}{
		{"on no discovery link", link.index + 1, 255},
		{"that crossed a router", link.index, 254},
		{"past its link's arrival limit", link.index, 255},
	} {
		d.arrived(discoveryNow, &ipv4.ControlMessage{IfIndex: arrival.index, TTL: arrival.ttl}, discoveryRemote, 17000, junk)
		if reads != 0 || d.wire == nil || d.links["link-a"] != link || !d.retryAt.IsZero() {
			t.Fatalf("an arrival %s read the platform's readiness %d times, and discovery reads enabled %v", arrival.name, reads, d.wire != nil)
		}
	}
	next := discoveryNow.Add(time.Second)
	d.arrived(next, &ipv4.ControlMessage{IfIndex: link.index, TTL: 255}, discoveryRemote, 17000, junk)
	if reads != 1 || d.wire != nil || len(d.links) != 0 || !d.retryAt.Equal(next.Add(discoveryBindRetryInterval)) || d.reason != refusal.Error() {
		t.Fatalf("the arrival its link took in read the platform's readiness %d times, and left discovery enabled %v, its retry at %s and its reason %q", reads, d.wire != nil, d.retryAt, d.reason)
	}
}

func TestDiscoveryClosedReasonsAndEventBound(t *testing.T) {
	c, d, network, peer := discoveryFixture(t)
	clock := discoveryNow.Add(121 * time.Second)
	query, err := peer.Send(lan.Query, 13000, discoveryRemote, netip.Addr{}, discoveryNow)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		d.arrived(clock.Add(time.Duration(i)*time.Second), &ipv4.ControlMessage{IfIndex: 5, TTL: 255}, discoveryRemote, 17000, query[:])
	}
	if got := discoveryEvents(c.events, "discovery.skew"); len(got) != 1 || got[0].Attrs["reason"] != "clock behind" || d.links["link-a"].suppressed[discoverySkewEvent] != 2 {
		t.Fatalf("skew bound and clock reason: %v", got)
	}
	d.arrived(clock.Add(3*time.Second), &ipv4.ControlMessage{IfIndex: 5, TTL: 255}, discoveryRemote, 17000, append(query[:], 0))
	d.arrived(clock.Add(4*time.Second), &ipv4.ControlMessage{IfIndex: 5, TTL: 255}, discoveryRemote, 17000, append(query[:], 0))
	if got := discoveryEvents(c.events, "discovery.refused"); len(got) != 1 || got[0].Attrs["reason"] != string(lan.Malformed) || d.links["link-a"].suppressed[discoveryRefusedEvent] != 1 {
		t.Fatalf("refusal bound shared skew's window: %v", got)
	}
	d.arrived(clock.Add(11*time.Second), &ipv4.ControlMessage{IfIndex: 5, TTL: 255}, discoveryRemote, 17000, query[:])
	if got := discoveryEvents(c.events, "discovery.skew"); len(got) != 2 || got[1].Attrs["suppressed"] != "2" {
		t.Fatalf("suppression count: %v", got)
	}
	d.arrived(clock.Add(14*time.Second), &ipv4.ControlMessage{IfIndex: 5, TTL: 255}, discoveryRemote, 17000, append(query[:], 0))
	if got := discoveryEvents(c.events, "discovery.refused"); len(got) != 2 || got[1].Attrs["suppressed"] != "1" {
		t.Fatalf("refusal suppression shared skew's count: %v", got)
	}
	for _, tc := range []struct {
		name string
		held bool
	}{{"nil signed snapshot", false}, {"nil trust index", true}} {
		t.Run(tc.name, func(t *testing.T) {
			defer func() {
				if failure := recover(); failure != nil {
					t.Fatalf("%s panicked instead of closing discovery: %v", tc.name, failure)
				}
			}()
			closedClient, closed, _, _ := discoveryFixture(t)
			view := discoveryView(closedClient.index(), true)
			if tc.held {
				view.index = nil
			} else {
				view.held = nil
			}
			closedClient.serving.Store(view)
			closed.sync(clock.Add(12 * time.Second))
			if closed.socket != nil || closed.wire != nil || closed.reason != "missing signed snapshot" {
				t.Fatalf("%s left discovery open: %s", tc.name, closed.reason)
			}
		})
	}
	c.serving.Store(discoveryView(discoveryIndex(t, discoveryKey(2)), true))
	d.open = func() (*discoverySocket, error) { return nil, errors.New("discovery bind refused") }
	d.transmit = nil
	d.sync(clock.Add(13 * time.Second))
	if d.socket != nil || d.wire != nil || d.reason != "discovery bind refused" {
		t.Fatalf("bind failure: %s", d.reason)
	}
	if len(network.state.IPv4.Links) == 0 {
		t.Fatal("test link disappeared")
	}
	if got := len(discoveryEvents(c.events, "discovery.changed")); got != 2 {
		t.Fatalf("bind failure raised %d state changes, want one on and one off", got)
	}
	c.serving.Store(discoveryView(discoveryIndexNoKey(t), true))
	d.sync(clock.Add(14 * time.Second))
	if d.wire != nil || d.socket != nil || !strings.Contains(d.reason, "no discovery key") {
		t.Fatalf("missing key did not close discovery: %s", d.reason)
	}
	c.privateKeys = []trustdoc.DeviceSigner{testSigner(discoveryKey(9))}
	c.serving.Store(discoveryView(discoveryIndex(t, discoveryKey(2)), true))
	d.sync(clock.Add(15 * time.Second))
	if d.wire != nil || !strings.Contains(d.reason, "signing key does not match") {
		t.Fatalf("mismatched signing key did not close discovery: %s", d.reason)
	}
	c.privateKeys = []trustdoc.DeviceSigner{testSigner(discoveryKey(1))}
	d.transmit = func([]byte, int, netip.Addr, netip.AddrPort) error { return nil }
	c.serving.Store(discoveryView(discoveryIndex(t, discoveryKey(2)), true))
	d.sync(clock.Add(16 * time.Second))
	if d.wire == nil || len(d.links) != 1 {
		t.Fatalf("fixed key did not restart discovery: %s", d.reason)
	}
}

func discoveryMLDSA(t *testing.T, seed byte) *mldsa.PrivateKey {
	t.Helper()
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), bytes.Repeat([]byte{seed}, mldsa.PrivateKeySize))
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// discovery signs and verifies under Ed25519 alone, so it is off where this node holds no Ed25519 key or would refuse an Ed25519 AUTH
func TestDiscoveryOffWithoutEd25519(t *testing.T) {
	ed := testSigner(discoveryKey(1))
	ml := trustdoc.DeviceSigner{Algorithm: trustdoc.MLDSA65, Key: discoveryMLDSA(t, 9)}
	withSig := func(sig []string, pq string) *servingState {
		view := discoveryView(discoveryIndex(t, discoveryKey(2)), true)
		view.cfg.Cap.Crypto = &ike.Crypto{IKE: ike.IKESuites{Sig: sig, PQ: ike.PQPolicy{Sig: pq}}}
		return view
	}
	for _, tc := range []struct {
		name   string
		keys   []trustdoc.DeviceSigner
		view   *servingState
		reason string
	}{
		{"no Ed25519 key in auth.keys", []trustdoc.DeviceSigner{ml}, withSig([]string{"ed25519", "mldsa65"}, ""), "auth.keys holds no Ed25519 key"},
		{"sig without ed25519", []trustdoc.DeviceSigner{ed, ml}, withSig([]string{"mldsa65"}, ""), "cap.crypto.ike.sig leaves out ed25519"},
		{"pq.sig required", []trustdoc.DeviceSigner{ed, ml}, withSig([]string{"mldsa65"}, "required"), "cap.crypto.ike.sig leaves out ed25519"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, d, _, _ := discoveryFixture(t)
			if d.wire == nil || len(d.links) != 1 {
				t.Fatalf("fixture did not start discovery: %s", d.reason)
			}
			c.privateKeys = tc.keys
			c.serving.Store(tc.view)
			d.sync(discoveryNow.Add(time.Second))
			if d.wire != nil || d.socket != nil || len(d.links) != 0 || d.reason != tc.reason {
				t.Fatalf("discovery left on or off for %q, want off for %q", d.reason, tc.reason)
			}
			if info := c.DebugDiscovery(); info.Enabled || info.Reason != tc.reason {
				t.Fatalf("debug view %+v, want off for %q", info, tc.reason)
			}
			c.privateKeys = []trustdoc.DeviceSigner{ed, ml}
			c.serving.Store(withSig([]string{"ed25519", "mldsa65"}, ""))
			d.sync(discoveryNow.Add(2 * time.Second))
			if d.wire == nil || len(d.links) != 1 {
				t.Fatalf("an Ed25519 key under a sig list taking ed25519 did not restart discovery: %s", d.reason)
			}
		})
	}
}

func TestDiscoveryIgnoresPeerWithOnlyMLDSAKey(t *testing.T) {
	c, d, _, _ := discoveryFixture(t)
	text := func(public any) string {
		t.Helper()
		der, err := x509.MarshalPKIXPublicKey(public)
		if err != nil {
			t.Fatal(err)
		}
		return base64.StdEncoding.EncodeToString(der)
	}
	self := text(discoveryKey(1).Public())
	endpoint := "0"
	index, err := trustdoc.NewIndex(trustdoc.Document{Nodes: []trustdoc.Node{
		{Name: discoverySelf.String(), Key: &self, Endpoints: []trustdoc.Endpoint{{ID: &endpoint, Family: "ip4", Port: 13000}}},
		{Name: discoveryPeer.String(), Keys: []string{text(discoveryMLDSA(t, 10).Public())}, Endpoints: []trustdoc.Endpoint{{ID: &endpoint, Family: "ip4", Port: 13000}}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	c.serving.Store(discoveryView(index, true))
	d.sync(discoveryNow.Add(time.Second))
	if d.wire == nil || len(d.links) != 1 {
		t.Fatalf("an ML-DSA-only peer turned discovery off: %s", d.reason)
	}
	if d.wire.Key(discoveryPeer) != nil || d.wire.Key(discoverySelf) == nil {
		t.Fatal("the wire admitted a peer with no Ed25519 key or lost its own record")
	}
	if got := d.entries(discoveryPeer, discoveryNow.Add(time.Second)); len(got) != 0 {
		t.Fatalf("entries %v for a peer discovery ignores", got)
	}
}

func TestDiscoveryBindRetry(t *testing.T) {
	c, d, _, _ := discoveryFixture(t)
	logs := discoveryOffLog(t)
	at := discoveryNow.Add(20 * time.Second)
	attempts := 0
	d.transmit = nil
	d.open = func() (*discoverySocket, error) {
		attempts++
		if attempts <= 3 {
			return nil, errors.New("discovery bind refused")
		}
		conn, err := net.ListenUDP("udp4", nil)
		if err != nil {
			return nil, err
		}
		return &discoverySocket{conn: conn, packet: ipv4.NewPacketConn(conn)}, nil
	}
	t.Cleanup(d.close)
	initialEvents := len(discoveryEvents(c.events, "discovery.changed"))
	closed := func(wantAttempts int) {
		t.Helper()
		if d.socket != nil || d.wire != nil || d.reason != "discovery bind refused" || attempts != wantAttempts {
			t.Fatalf("failed bind did not close discovery: %s, %d attempts", d.reason, attempts)
		}
		if got := len(discoveryEvents(c.events, "discovery.changed")); got != initialEvents+1 {
			t.Fatalf("repeated bind failure emitted %d changed events, want one", got-initialEvents)
		}
		if got := discoveryOffWarnings(logs); got != 1 {
			t.Fatalf("repeated bind failure logged %d warnings, want one", got)
		}
	}
	c.serving.Store(discoveryView(c.index(), true))
	d.sync(at)
	closed(1)
	due := at.Add(discoveryBindRetryInterval)
	if next := d.advance(at); next != due {
		t.Fatalf("closed discovery has no timed retry: %s, want %s", next, due)
	}
	d.sync(due.Add(-time.Nanosecond))
	if attempts != 1 {
		t.Fatal("retried the bind before its ordinary deadline")
	}
	d.sync(due)
	closed(2)
	c.serving.Store(discoveryView(c.index(), true))
	d.sync(due.Add(time.Second))
	closed(3)
	due = due.Add(time.Second + discoveryBindRetryInterval)
	if next := d.advance(due.Add(-time.Second)); next != due {
		t.Fatalf("reload did not schedule a new bind retry: %s, want %s", next, due)
	}
	d.sync(due.Add(-time.Nanosecond))
	if attempts != 3 {
		t.Fatal("retried the reloaded bind before its deadline")
	}
	d.sync(due)
	if attempts != 4 || d.socket == nil || d.wire == nil || d.reason != "" || !d.retryAt.IsZero() {
		t.Fatalf("timed retry did not reopen discovery: %s, %d attempts", d.reason, attempts)
	}
	if got := len(discoveryEvents(c.events, "discovery.changed")); got != initialEvents+2 {
		t.Fatalf("retry emitted %d changes, want one off and one on", got-initialEvents)
	}
	if got := discoveryOffWarnings(logs); got != 1 {
		t.Fatalf("successful retry logged %d warnings, want one", got)
	}
}

func TestDiscoverySharedKeyReloadWarnings(t *testing.T) {
	c, d, _, _ := discoveryFixture(t)
	logs := discoveryOffLog(t)
	initialEvents := len(discoveryEvents(c.events, "discovery.changed"))
	for i := range 3 {
		c.serving.Store(discoveryView(discoveryIndex(t, discoveryKey(1)), true))
		d.sync(discoveryNow.Add(time.Duration(i+1) * time.Second))
		if d.wire != nil || d.socket != nil || !strings.Contains(d.reason, "shares its key") {
			t.Fatalf("shared key did not close discovery: %s", d.reason)
		}
		if got := len(discoveryEvents(c.events, "discovery.changed")); got != initialEvents+1 {
			t.Fatalf("shared key reload emitted %d changed events, want one", got-initialEvents)
		}
		if got := discoveryOffWarnings(logs); got != i+1 {
			t.Fatalf("shared key reload logged %d warnings, want %d", got, i+1)
		}
	}
}

func TestDiscoveryReadErrorClosesCurrentSocket(t *testing.T) {
	for _, stale := range []bool{false, true} {
		t.Run(map[bool]string{false: "current", true: "replaced"}[stale], func(t *testing.T) {
			c, d, _, _ := discoveryFixture(t)
			conn, err := net.ListenUDP("udp4", nil)
			if err != nil {
				t.Fatal(err)
			}
			socket := &discoverySocket{conn: conn, packet: ipv4.NewPacketConn(conn)}
			d.socket = socket
			d.generation++
			generation := d.generation
			done := make(chan struct{})
			go func() {
				d.receive(socket, generation)
				close(done)
			}()
			if stale {
				nextConn, err := net.ListenUDP("udp4", nil)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { nextConn.Close() })
				d.mu.Lock()
				d.socket = &discoverySocket{conn: nextConn, packet: ipv4.NewPacketConn(nextConn)}
				d.generation++
				d.mu.Unlock()
			}
			beforeClose := time.Now()
			conn.Close()
			select {
			case <-done:
			case <-time.After(discoveryReceiveTimeout):
				t.Fatal("discovery receive did not exit after a read error")
			}
			if stale {
				if d.wire == nil || d.socket == nil || d.reason != "" {
					t.Fatal("read error from the replaced socket closed current discovery")
				}
				if !d.retryAt.IsZero() {
					t.Fatal("replaced socket read error scheduled a retry")
				}
			} else if d.socket != nil || d.wire != nil || len(d.links) != 0 || d.reason == "" || d.reason == "off" {
				t.Fatalf("read error left discovery open: %s", d.reason)
			} else if view := c.DebugDiscovery(); view.Enabled || view.Reason != d.reason {
				t.Fatalf("read error did not appear in debug discovery: %+v", view)
			}
			if !stale {
				afterClose := time.Now()
				due := d.retryAt
				if due.Before(beforeClose.Add(discoveryBindRetryInterval)) || due.After(afterClose.Add(discoveryBindRetryInterval)) || d.advance(afterClose) != due {
					t.Fatalf("read error did not schedule its bind retry: %s", due)
				}
				select {
				case <-d.wake:
				default:
					t.Fatal("read error did not wake the retry loop")
				}
			}
		})
	}
}

func TestDiscoveryInitialReason(t *testing.T) {
	for discover, want := range map[bool]string{false: "off", true: offMeshReason} {
		c := &Client{events: events.New()}
		c.discovery = newDiscovery(c)
		c.serving.Store(discoveryView(nil, discover))
		if view := c.DebugDiscovery(); view.Enabled || view.Reason != want {
			t.Errorf("before its run discovery with link.discover %t reads %+v, want it off for %q", discover, view, want)
		}
	}
}

func TestDiscoveryPeersIncludesGenerated(t *testing.T) {
	c, d, _, _ := discoveryFixture(t)
	now := time.Now()
	link := d.links["link-a"]
	link.link.Heard(now, discoveryPeer, lan.Message{Source: discoveryRemote, Port: 13000}, d.random)
	d.observe(link, now)
	peers := c.Peers()
	if len(peers) != 1 || !peers[0].Generated || len(peers[0].Discovery) != 1 || peers[0].Discovery[0].Address != discoveryRemote {
		t.Fatalf("generated peer lost its discovery: %+v", peers)
	}
}

func TestDiscoveryPlatformRefusalDropsEntriesAndRetries(t *testing.T) {
	for _, receive := range []bool{false, true} {
		t.Run(fmt.Sprintf("receive=%t", receive), func(t *testing.T) {
			c, d, _, peer := discoveryFixture(t)
			query, err := peer.Send(lan.Query, 13000, discoveryRemote, netip.Addr{}, discoveryNow)
			if err != nil {
				t.Fatal(err)
			}
			cm := &ipv4.ControlMessage{IfIndex: 5, TTL: 255}
			d.arrived(discoveryNow, cm, discoveryRemote, lan.DiscoveryPort, query[:])
			if entries := d.entries(discoveryPeer, discoveryNow); len(entries) != 1 || entries[0].Address != discoveryRemote {
				t.Fatalf("discovery did not learn the peer: %+v", entries)
			}
			d.ready = func() error { return errors.New("platform unavailable") }
			now := discoveryNow.Add(time.Second)
			if receive {
				d.arrived(now, cm, discoveryRemote, lan.DiscoveryPort, query[:])
			} else {
				d.sync(now)
			}
			if c.DebugDiscovery().Enabled || len(d.entries(discoveryPeer, now)) != 0 {
				t.Fatal("a platform refusal left discovery or its learned peer visible")
			}
			retry := now.Add(discoveryBindRetryInterval)
			if d.advance(now) != retry {
				t.Fatal("a platform refusal did not schedule its retry")
			}
			d.ready = func() error { return nil }
			d.sync(retry)
			query, err = peer.Send(lan.Query, 13000, discoveryRemote, netip.Addr{}, retry)
			if err != nil {
				t.Fatal(err)
			}
			d.arrived(retry, cm, discoveryRemote, lan.DiscoveryPort, query[:])
			if entries := d.entries(discoveryPeer, retry); !c.DebugDiscovery().Enabled || len(entries) != 1 || entries[0].Address != discoveryRemote {
				t.Fatalf("discovery did not recover its peer after the retry: %+v", entries)
			}
		})
	}
}
