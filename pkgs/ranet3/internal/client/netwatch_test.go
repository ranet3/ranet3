// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/ike"
	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/transport"
)

// networkChangeBudget bounds how long one change takes to reach the sessions, the dialers and the bus
// and how long a busy peer takes to get a socket connected to it
const networkChangeBudget = 5 * time.Second

// busyDatagrams of busyDatagram bytes carry a peer past the 1 MiB at which the transport connects a socket to it
const (
	busyDatagrams = 1000
	busyDatagram  = 1200
)

// busyPeer is a mux of hub to a peer of its own on loopback, sent enough that the hub connects a socket to the peer
// it waits until bus records that socket
func busyPeer(t *testing.T, hub *transport.Hub, bus *events.Bus) *transport.Mux {
	t.Helper()
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = peer.Close() })
	at := peer.LocalAddr().(*net.UDPAddr)
	mux, err := hub.NewMux(at.IP, at.Port)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mux.Close() })
	busy := make([][]byte, busyDatagrams)
	for i := range busy {
		busy[i] = make([]byte, busyDatagram)
	}
	if err := mux.SendESPBatch(busy); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(networkChangeBudget); len(recorded(bus, "transport.pair.connected")) == 0; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%d bytes to %s connected no socket to it", busyDatagrams*busyDatagram, at)
		}
	}
	return mux
}

// fakeNetwork is a watch whose changes a test sends and whose reading it sets
// its health is the one a test sets, healthy where it sets none, and a nil healthChanged never wakes
type fakeNetwork struct {
	changes       chan kernel.NetworkChange
	current       kernel.NetworkState
	last          kernel.NetworkChange
	healthChanged chan struct{}
	mu            sync.Mutex
	health        kernel.WatchHealth
}

func (f *fakeNetwork) Changes() <-chan kernel.NetworkChange { return f.changes }

func (f *fakeNetwork) State() (kernel.NetworkState, kernel.NetworkChange) {
	return f.current, f.last
}

func (f *fakeNetwork) Health() kernel.WatchHealth {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.health
}

func (f *fakeNetwork) Snapshot() (kernel.NetworkState, kernel.NetworkChange, kernel.WatchHealth) {
	return f.current, f.last, f.Health()
}

func (f *fakeNetwork) setHealth(health kernel.WatchHealth) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.health = health
}

func (f *fakeNetwork) HealthChanged() <-chan struct{} { return f.healthChanged }

func (f *fakeNetwork) Close() error { return nil }

// a change of the host's network asks every session to prove its path and sets every dialer going at once
// the change is recorded with what moved and how many it reached
func TestNetworkChangeProbesEverySessionAndWakesEveryDialer(t *testing.T) {
	c := writable(t)
	var probedMu sync.Mutex
	var probed []*ike.Session
	c.sessions.probe = func(sess *ike.Session) {
		probedMu.Lock()
		defer probedMu.Unlock()
		probed = append(probed, sess)
	}
	c.sessions.active = func(*ike.Session) bool { return true }
	sessions := []*ike.Session{{}, {}}
	c.sessions.adoptPreferred(t, "example/gateway:1@0", sessions[0], true, nil)
	c.sessions.adoptPreferred(t, "example/inbound:1@0", sessions[1], true, nil)
	dialers := []*dialer{{cancel: func() {}, wake: make(chan struct{}, 1)}, {cancel: func() {}, wake: make(chan struct{}, 1)}}
	c.dialers["example/gateway:1@0"] = dialers[0]
	c.dialers["example/elsewhere:1@0"] = dialers[1]

	network := &fakeNetwork{changes: make(chan kernel.NetworkChange, 1)}
	c.network = network
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { c.followNetwork(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })

	wifi := kernel.DefaultRoute{Interface: "en0", Gateway: netip.MustParseAddr("192.168.1.1")}
	network.changes <- kernel.NetworkChange{
		At:     time.Now(),
		Before: kernel.NetworkState{IPv4: kernel.NetworkFamily{Default: wifi, Addresses: []netip.Addr{netip.MustParseAddr("192.168.1.20")}}},
		After:  kernel.NetworkState{IPv4: kernel.NetworkFamily{Default: kernel.DefaultRoute{Interface: "en7"}, Addresses: []netip.Addr{netip.MustParseAddr("10.0.0.20")}}},
	}
	deadline := time.Now().Add(networkChangeBudget)
	for len(recorded(c.events, "network.changed")) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the change was never recorded")
		}
		time.Sleep(time.Millisecond)
	}

	probedMu.Lock()
	got := slices.Clone(probed)
	probedMu.Unlock()
	if len(got) != 2 || !slices.Contains(got, sessions[0]) || !slices.Contains(got, sessions[1]) {
		t.Errorf("the change probed %d sessions, want both", len(got))
	}
	for i, dialer := range dialers {
		select {
		case <-dialer.wake:
		default:
			t.Errorf("dialer %d was not woken, so it waits out its reconnect delay", i)
		}
	}
	event := recorded(c.events, "network.changed")[0]
	for key, want := range map[string]string{
		"ipv4_default":     "en7",
		"ipv4_default_was": "en0 via 192.168.1.1",
		"ipv4_added":       "10.0.0.20",
		"ipv4_removed":     "192.168.1.20",
		"probed":           "2",
		"woken":            "2",
	} {
		if event.Attrs[key] != want {
			t.Errorf("the event carries %s=%q, want %q (all %v)", key, event.Attrs[key], want, event.Attrs)
		}
	}
	if _, ok := event.Attrs["ipv6_default"]; ok {
		t.Errorf("a change to IPv4 alone recorded IPv6 as well: %v", event.Attrs)
	}
}

// the watch's reads turning to failing are recorded once as network.read with the count and the error, however often the watch
// wakes while they fail, and turning back once more, with neither
func TestFollowNetworkRecordsAFailingRead(t *testing.T) {
	c := writable(t)
	// unbuffered, so a wake sent has been taken and the one before it acted on
	network := &fakeNetwork{changes: make(chan kernel.NetworkChange), healthChanged: make(chan struct{})}
	c.network = network
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { c.followNetwork(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })

	read := time.Now().Add(-time.Minute)
	failed := errors.New("kernel: dump addresses: no buffer space available")
	for failures := 1; failures <= 3; failures++ {
		network.setHealth(kernel.WatchHealth{ReadAt: read, FailingSince: read.Add(time.Second), Failures: failures, Err: failed})
		network.healthChanged <- struct{}{}
		// the follower reads the health after it takes the wake, so the next failure waits until it has acted on the first
		if failures == 1 {
			waitFor(t, convergeBudget, "the first failure recorded", func() bool { return len(recorded(c.events, "network.read")) == 1 })
		}
	}
	network.setHealth(kernel.WatchHealth{ReadAt: time.Now()})
	network.healthChanged <- struct{}{}
	network.healthChanged <- struct{}{}

	got := recorded(c.events, "network.read")
	if len(got) != 2 {
		t.Fatalf("three wakes while failing and two after were recorded as %d network.read events, want 2: %v", len(got), got)
	}
	for i, want := range []map[string]string{
		{"failing": "true", "failures": "1", "err": failed.Error()},
		{"failing": "false", "failures": "0", "err": ""},
	} {
		for key, value := range want {
			if got[i].Attrs[key] != value {
				t.Errorf("network.read %d carries %s=%q, want %q (all %v)", i, key, got[i].Attrs[key], value, got[i].Attrs)
			}
		}
	}
}

// a change holding links alone, a container's bridge coming up, wakes the route reconciler and probes no session, wakes no dialer and closes no socket
// a point-to-point far end moving alone is named among the links that changed, and so is another interface under a link's name
// a change of the path that follows it wakes the reconciler again and probes every session
func TestLinkAloneWakesTheReconcilerAndProbesNoSession(t *testing.T) {
	c := writable(t)
	busyPeer(t, c.hub, c.events)
	var probedMu sync.Mutex
	probed := 0
	c.sessions.probe = func(*ike.Session) {
		probedMu.Lock()
		defer probedMu.Unlock()
		probed++
	}
	c.sessions.active = func(*ike.Session) bool { return true }
	c.sessions.adoptPreferred(t, "example/gateway:1@0", &ike.Session{}, true, nil)
	dialer := &dialer{cancel: func() {}, wake: make(chan struct{}, 1)}
	c.dialers["example/gateway:1@0"] = dialer
	wakes := make(chan kernel.NetworkChange, 2)
	c.SetReconciler(Reconciler{Network: func(change kernel.NetworkChange) { wakes <- change }})

	network := &fakeNetwork{changes: make(chan kernel.NetworkChange, 1)}
	c.network = network
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { c.followNetwork(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })

	uplink := kernel.NetworkFamily{
		Default:   kernel.DefaultRoute{Interface: "eth0"},
		Addresses: []netip.Addr{netip.MustParseAddr("198.51.100.10")},
		Links:     []kernel.Link{{Name: "eth0", Prefixes: []netip.Prefix{netip.MustParsePrefix("198.51.100.10/24")}}, {Name: "veth9"}},
	}
	// a bridge comes, a container's link goes and the uplink's network narrows, its address kept
	bridged := uplink
	bridged.Links = []kernel.Link{{Name: "docker0"}, {Name: "eth0", Prefixes: []netip.Prefix{netip.MustParsePrefix("198.51.100.10/25")}}}
	recordedChanges := func(want int) []control.Event {
		t.Helper()
		for deadline := time.Now().Add(networkChangeBudget); len(recorded(c.events, "network.changed")) < want; time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("%d changes were recorded, want %d", len(recorded(c.events, "network.changed")), want)
			}
		}
		return recorded(c.events, "network.changed")
	}
	woke := func(step string) (change kernel.NetworkChange) {
		t.Helper()
		select {
		case change = <-wakes:
		case <-time.After(networkChangeBudget):
			t.Fatalf("%s did not wake the reconciler", step)
		}
		return change
	}
	untouched := func(step string, event control.Event) {
		t.Helper()
		probedMu.Lock()
		defer probedMu.Unlock()
		if probed != 0 || event.Attrs["probed"] != "0" || event.Attrs["woken"] != "0" {
			t.Errorf("%s probed %d sessions and was recorded as %v", step, probed, event.Attrs)
		}
		select {
		case <-dialer.wake:
			t.Errorf("%s woke a dialer", step)
		default:
		}
		if open := c.hub.PairSockets(); open != 1 {
			t.Errorf("%s left %d sockets connected to one peer, want the one it had", step, open)
		}
	}

	network.changes <- kernel.NetworkChange{At: time.Now(), Before: kernel.NetworkState{IPv4: uplink}, After: kernel.NetworkState{IPv4: bridged}}
	woke("a link alone")
	event := recordedChanges(1)[0]
	untouched("a link alone", event)
	for key, want := range map[string]string{"ipv4_links_added": "docker0", "ipv4_links_removed": "veth9", "ipv4_links_changed": "eth0"} {
		if event.Attrs[key] != want {
			t.Errorf("a change of links alone carries %s=%q, want %q (all %v)", key, event.Attrs[key], want, event.Attrs)
		}
	}

	// a point-to-point link's far end moves, its local address kept
	pointToPoint := func(far string) kernel.NetworkState {
		family := bridged
		family.Links = append(slices.Clone(bridged.Links), kernel.Link{Name: "ppp0", Prefixes: []netip.Prefix{netip.MustParsePrefix("203.0.113.1/32")}, Peers: []netip.Prefix{netip.MustParsePrefix(far)}})
		return kernel.NetworkState{IPv4: family}
	}
	network.changes <- kernel.NetworkChange{At: time.Now(), Before: pointToPoint("203.0.113.16/28"), After: pointToPoint("203.0.113.32/28")}
	woke("a far end alone")
	if event := recordedChanges(2)[1]; event.Attrs["probed"] != "0" || event.Attrs["ipv4_links_changed"] != "ppp0" {
		t.Errorf("a far end alone was recorded as %v, want no session probed and ipv4_links_changed=ppp0", event.Attrs)
	}

	replaced := bridged
	replaced.Links = slices.Clone(bridged.Links)
	replaced.Links[1].Index++
	network.changes <- kernel.NetworkChange{At: time.Now(), Before: kernel.NetworkState{IPv4: bridged}, After: kernel.NetworkState{IPv4: replaced}}
	carried := woke("another interface under a link's name")
	if !slices.EqualFunc(carried.Before.IPv4.Links, bridged.Links, sameLink) || !slices.EqualFunc(carried.After.IPv4.Links, replaced.Links, sameLink) {
		t.Errorf("another interface under a link's name woke the reconciler with %+v, want the links %v before and %v after", carried, bridged.Links, replaced.Links)
	}
	event = recordedChanges(3)[2]
	untouched("another interface under a link's name", event)
	if event.Attrs["ipv4_links_changed"] != "eth0" {
		t.Errorf("another interface under a link's name was recorded as %v, want ipv4_links_changed=eth0", event.Attrs)
	}
	// the change is recorded after the reconciler was handed it, so a second wake for it would wait here
	if more := len(wakes); more != 0 {
		t.Errorf("another interface under a link's name woke the reconciler %d times more, want once", more)
	}

	// main routes a network to the neighbors of an address held as a host
	held := kernel.Link{Name: "eth0", Prefixes: []netip.Prefix{netip.MustParsePrefix("2001:db8::5/128")}}
	routed := held
	routed.OnLink = []netip.Prefix{netip.MustParsePrefix("2001:db8::5/64")}
	network.changes <- kernel.NetworkChange{At: time.Now(), Before: kernel.NetworkState{IPv6: kernel.NetworkFamily{Links: []kernel.Link{held}}},
		After: kernel.NetworkState{IPv6: kernel.NetworkFamily{Links: []kernel.Link{routed}}}}
	woke("a route to a link's neighbors alone")
	if event := recordedChanges(4)[3]; event.Attrs["probed"] != "0" || event.Attrs["ipv6_links_changed"] != "eth0" {
		t.Errorf("a route to a link's neighbors alone was recorded as %v, want no session probed and ipv6_links_changed=eth0", event.Attrs)
	}

	moved := bridged
	moved.Default = kernel.DefaultRoute{Interface: "docker0"}
	network.changes <- kernel.NetworkChange{At: time.Now(), Before: kernel.NetworkState{IPv4: bridged}, After: kernel.NetworkState{IPv4: moved}}
	woke("a default moving")
	if event := recordedChanges(5)[4]; event.Attrs["probed"] != "1" || event.Attrs["woken"] != "1" {
		t.Errorf("a default moving was recorded as %v, want one session probed and one dialer woken", event.Attrs)
	}
}

// the reconciler's runtime reads the network at each call, so a pass after a link comes derives its rules from the links as they are then
func TestKernelRuntimeReadsTheNetworkAtEachCall(t *testing.T) {
	c := writable(t)
	c.Mesh = netstack.NewRoutesOnly()
	eth0 := kernel.Link{Name: "eth0", Prefixes: []netip.Prefix{netip.MustParsePrefix("198.51.100.10/24")}}
	network := &fakeNetwork{current: kernel.NetworkState{IPv4: kernel.NetworkFamily{Links: []kernel.Link{eth0}}}}
	c.network = network
	read := c.KernelRuntime().Network
	if got := read().IPv4.Links; !slices.EqualFunc(got, []kernel.Link{eth0}, sameLink) {
		t.Fatalf("the first call read the links %v, want eth0 alone", got)
	}
	bridged := []kernel.Link{{Name: "docker0", Prefixes: []netip.Prefix{netip.MustParsePrefix("192.0.2.1/24")}}, eth0}
	network.current = kernel.NetworkState{IPv4: kernel.NetworkFamily{Links: bridged}}
	if got := read().IPv4.Links; !slices.EqualFunc(got, bridged, sameLink) {
		t.Errorf("the call after a bridge came read the links %v, want %v", got, bridged)
	}
}

// sameLink is whether two links hold one name, its index, its prefixes and its far ends
func sameLink(a, b kernel.Link) bool {
	return a.Name == b.Name && a.Index == b.Index && slices.Equal(a.Prefixes, b.Prefixes) && slices.Equal(a.Peers, b.Peers)
}

// refreshedSelection is an underlay selection that keeps the hub's count of network changes at each refresh
type refreshedSelection struct {
	kernel.UnderlaySelection
	hub    *transport.Hub
	counts []uint64
}

func (s *refreshedSelection) Refresh() { s.counts = append(s.counts, s.hub.Network()) }

// a change of the host's network has the underlay's selection read the routes again before the hub counts the change
// so no question that counts for the new network leaves by an interface chosen on the old one
func TestNetworkChangeRefreshesTheSelectionBeforeItCounts(t *testing.T) {
	c := writable(t)
	selection := &refreshedSelection{hub: c.hub}
	c.selection = selection
	network := &fakeNetwork{changes: make(chan kernel.NetworkChange, 1)}
	c.network = network
	before := c.hub.Network()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { c.followNetwork(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })

	network.changes <- kernel.NetworkChange{
		At:     time.Now(),
		Before: kernel.NetworkState{IPv4: kernel.NetworkFamily{Default: kernel.DefaultRoute{Interface: "en0"}}},
		After:  kernel.NetworkState{IPv4: kernel.NetworkFamily{Default: kernel.DefaultRoute{Interface: "en7"}}},
	}
	waitFor(t, networkChangeBudget, "the change recorded", func() bool { return len(recorded(c.events, "network.changed")) == 1 })
	if !slices.Equal(selection.counts, []uint64{before}) {
		t.Errorf("the selection was refreshed at the counts %v, want once at %d, before the change was counted", selection.counts, before)
	}
	if c.hub.Network() == before {
		t.Error("the hub did not count the change")
	}
}

// a change of the host's network closes every socket connected to one peer, which may keep a source the host lost
// or one the route no longer picks
func TestNetworkChangeClosesEverySocketConnectedToOnePeer(t *testing.T) {
	c := writable(t)
	busyPeer(t, c.hub, c.events)
	network := &fakeNetwork{changes: make(chan kernel.NetworkChange, 1)}
	c.network = network
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { c.followNetwork(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })

	network.changes <- kernel.NetworkChange{
		At:     time.Now(),
		Before: kernel.NetworkState{IPv4: kernel.NetworkFamily{Default: kernel.DefaultRoute{Interface: "en0"}}},
		After:  kernel.NetworkState{IPv4: kernel.NetworkFamily{Default: kernel.DefaultRoute{Interface: "en7"}}},
	}
	for deadline := time.Now().Add(networkChangeBudget); len(recorded(c.events, "network.changed")) == 0; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the change was never recorded")
		}
	}
	if open := c.hub.PairSockets(); open != 0 {
		t.Fatalf("the hub holds %d sockets connected to one peer after the network changed, want none", open)
	}
	closed := recorded(c.events, "transport.pair.closed")
	if len(closed) != 1 || closed[0].Attrs["reason"] != "network" {
		t.Fatalf("the hub recorded %v closing, want the one socket closed for the network", closed)
	}
}
