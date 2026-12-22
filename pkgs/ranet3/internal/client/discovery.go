// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"sync"
	"time"

	"golang.org/x/net/ipv4"
	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/lan"
	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

var discoveryBroadcast = netip.MustParseAddr("255.255.255.255")

const (
	discoveryRefusedEvent = iota
	discoverySkewEvent
	discoveryEventKinds
)

type discoveryLink struct {
	name           string
	index          int
	source         netip.Addr
	prefixes       []netip.Prefix
	own            []netip.Addr
	link           lan.Link
	active         map[identity.Identity]lan.Peer
	sent, answered uint64
	lastQuery      [lan.DatagramSize]byte
	querySent      bool
	refused        map[lan.Reason]uint64
	suppressed     [discoveryEventKinds]uint64
	lastEvent      [discoveryEventKinds]time.Time
	sparse         bool
}

// discoveryRuns is whether this platform runs discovery
const discoveryRuns = runtime.GOOS == "linux" || runtime.GOOS == "darwin"

type discovery struct {
	mu     sync.Mutex
	client *Client
	// view is the serving view the run last read, nil while none runs
	view        *servingState
	wire        *lan.Wire
	links       map[string]*discoveryLink
	socket      *discoverySocket
	wake        chan struct{}
	reason      string
	lastEnabled bool
	lastReason  string
	retryAt     time.Time
	random      *rand.Rand
	generation  uint64
	open        func() (*discoverySocket, error)
	transmit    func([]byte, int, netip.Addr, netip.AddrPort) error
	interfaceOf func(string) (*net.Interface, error)
	ready       func() error
}

func newDiscovery(c *Client) *discovery {
	return &discovery{client: c, wake: make(chan struct{}, 1), links: make(map[string]*discoveryLink), reason: discoveryOff, lastReason: discoveryOff, random: rand.New(rand.NewPCG(rand.Uint64(), rand.Uint64())), interfaceOf: net.InterfaceByName, open: listenDiscovery, ready: discoveryPlatformReady}
}

func (d *discovery) signal() {
	select {
	case d.wake <- struct{}{}:
	default:
	}
}

// run discovers until ctx ends, which Client.syncMesh has it do while the node is on the mesh, and drops its socket, links and entries with it
func (d *discovery) run(ctx context.Context) {
	if !discoveryRuns || ctx.Err() != nil {
		return
	}
	defer d.close()
	for {
		if ctx.Err() != nil {
			return
		}
		d.mu.Lock()
		now := time.Now()
		d.sync(now)
		deadline := d.advance(now)
		d.mu.Unlock()
		var timer <-chan time.Time
		if !deadline.IsZero() {
			wait := time.Until(deadline)
			if wait < 0 {
				wait = 0
			}
			timer = time.After(wait)
		}
		select {
		case <-ctx.Done():
			return
		case <-d.wake:
		case <-timer:
		}
	}
}

// close ends what the run holds
// a down changes the state of a discovery the file turns on, and the end of the daemon changes nothing
func (d *discovery) close() {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := time.Now()
	if d.view != nil && d.view.cfg.Link.Discover && d.client.downSince.Load() != nil {
		d.disable(now, discoveryOffMesh)
	}
	d.clear(now)
	d.view = nil
}

// closedReason is why discovery is closed, empty while it is open
// with no run the file says why, and a discovery it turns on has none only while the node is off the mesh
// d.mu is held
func (d *discovery) closedReason() string {
	switch {
	case d.view != nil || !discoveryRuns:
		return d.reason
	case d.client.config().Link.Discover:
		return discoveryOffMesh
	}
	return discoveryOff
}

func (d *discovery) clear(now time.Time) {
	d.generation++
	if d.socket != nil {
		_ = d.socket.conn.Close()
		d.socket = nil
	}
	for _, link := range d.links {
		for id := range link.active {
			d.client.events.Emit("discovery.expired", id.String(), slog.String("link", link.name))
		}
	}
	d.links = make(map[string]*discoveryLink)
	d.wire = nil
}

func (d *discovery) announce(enabled bool, reason string) {
	if d.lastEnabled == enabled && d.lastReason == reason {
		return
	}
	d.lastEnabled, d.lastReason = enabled, reason
	if enabled {
		d.client.events.Emit("discovery.changed", "", slog.Bool("enabled", true))
		return
	}
	if reason != discoveryOff && reason != discoveryOffMesh {
		slog.Warn("discovery is off", "reason", reason)
	}
	d.client.events.Emit("discovery.changed", "", slog.Bool("enabled", false), slog.String("reason", reason))
}

func (d *discovery) disable(now time.Time, reason string) {
	if d.reason == reason && d.wire == nil && len(d.links) == 0 {
		return
	}
	d.clear(now)
	d.retryAt = time.Time{}
	d.reason = reason
	d.announce(false, reason)
}

func (d *discovery) sync(now time.Time) {
	view := d.client.serving.Load()
	if view == nil {
		return
	}
	previous := d.view
	retryDue := !d.retryAt.IsZero() && !now.Before(d.retryAt)
	changed := previous == nil || view.cfg != previous.cfg || view.held != previous.held || view.index != previous.index || retryDue
	d.view = view
	if changed {
		d.retryAt = time.Time{}
		if !view.cfg.Link.Discover {
			d.disable(now, discoveryOff)
			return
		}
		if view.held == nil || view.index == nil {
			d.disable(now, "missing signed snapshot")
			return
		}
		key, reason := discoverySigningKey(view.cfg, d.client.privateKeys)
		if reason != "" {
			d.disable(now, reason)
			return
		}
		wire, err := lan.New(view.index, view.held.Verified.Payload.Mesh, view.cfg.Node, key)
		if err != nil {
			d.disable(now, err.Error())
			return
		}
		if wire.Warning != "" {
			repeated := !d.lastEnabled && d.lastReason == wire.Warning
			d.disable(now, wire.Warning)
			if repeated {
				slog.Warn("discovery is off", "reason", wire.Warning)
			}
			return
		}
		d.wire = wire
		d.reason = ""
		for _, link := range d.links {
			for id := range link.active {
				if !wire.HasRecord(id) {
					link.link.Drop(id)
				}
			}
			d.observe(link, now)
		}
	}
	if d.wire == nil {
		return
	}
	if err := d.ready(); err != nil {
		d.disable(now, err.Error())
		d.retryAt = now.Add(discoveryBindRetryInterval)
		return
	}
	eligible := d.selectLinks(d.client.networkState().IPv4.Links)
	for name, link := range d.links {
		if _, ok := eligible[name]; !ok {
			for id := range link.active {
				d.client.events.Emit("discovery.expired", id.String(), slog.String("link", name))
			}
			delete(d.links, name)
		}
	}
	for name, next := range eligible {
		old := d.links[name]
		if old != nil && old.index == next.index && old.source == next.source && slices.Equal(old.prefixes, next.prefixes) {
			continue
		}
		if old != nil {
			for id := range old.active {
				d.client.events.Emit("discovery.expired", id.String(), slog.String("link", name))
			}
		}
		next.link.Start(now, d.random)
		next.active = make(map[identity.Identity]lan.Peer)
		next.refused = make(map[lan.Reason]uint64)
		d.links[name] = next
	}
	if len(d.links) == 0 {
		if d.socket != nil {
			d.generation++
			_ = d.socket.conn.Close()
			d.socket = nil
		}
		d.announce(true, "")
		return
	}
	if d.socket == nil && d.transmit == nil {
		socket, err := d.open()
		if err != nil {
			d.disable(now, err.Error())
			d.retryAt = now.Add(discoveryBindRetryInterval)
			return
		}
		d.socket = socket
		d.generation++
		go d.receive(socket, d.generation)
	}
	d.announce(true, "")
}

// discoverySigningKey is the Ed25519 key of auth.keys that signs discovery, or the reason discovery is off, which it is wherever cap.crypto.ike.sig leaves out ed25519, pq.sig required included
func discoverySigningKey(cfg *config.Config, keys []trustdoc.DeviceSigner) (ed25519.PrivateKey, string) {
	lists, err := cfg.Crypto().Suites()
	if err != nil {
		return nil, err.Error()
	}
	if !slices.Contains(lists.Sig(), trustdoc.Ed25519) {
		return nil, "cap.crypto.ike.sig leaves out ed25519"
	}
	for _, key := range keys {
		if private, ok := key.Key.(ed25519.PrivateKey); ok && key.Algorithm == trustdoc.Ed25519 {
			return private, ""
		}
	}
	return nil, "auth.keys holds no Ed25519 key"
}

// linkInterface is the up interface called name whose link other hosts can share, and false where it is another one
func linkInterface(interfaceOf func(string) (*net.Interface, error), name string) (*net.Interface, bool) {
	iface, err := interfaceOf(name)
	return iface, err == nil && iface != nil && iface.Index > 0 && iface.Flags&net.FlagUp != 0 && iface.Flags&net.FlagBroadcast != 0 && iface.Flags&(net.FlagLoopback|net.FlagPointToPoint) == 0
}

func (d *discovery) selectLinks(links []kernel.Link) map[string]*discoveryLink {
	out := make(map[string]*discoveryLink)
	for _, link := range links {
		iface, ok := linkInterface(d.interfaceOf, link.Name)
		if !ok {
			continue
		}
		var prefixes []netip.Prefix
		for _, p := range link.Prefixes {
			if p.Addr().Is4() && p.Bits() <= 30 {
				prefixes = append(prefixes, p)
			}
		}
		if len(prefixes) > 0 {
			own := make([]netip.Addr, 0, len(prefixes))
			for _, prefix := range prefixes {
				own = append(own, prefix.Addr())
			}
			out[link.Name] = &discoveryLink{name: link.Name, index: iface.Index, source: prefixes[0].Addr(), prefixes: prefixes, own: own}
		}
	}
	return out
}

// sameDiscoveryPrefixes ignores prefixes that cannot supply a discovery source.
func sameDiscoveryPrefixes(eligible, current []netip.Prefix) bool {
	i := 0
	for _, prefix := range current {
		if !prefix.Addr().Is4() || prefix.Bits() > 30 {
			continue
		}
		if i >= len(eligible) || eligible[i] != prefix {
			return false
		}
		i++
	}
	return i == len(eligible)
}

func (d *discovery) send(packet []byte, link *discoveryLink, to netip.AddrPort) error {
	if d.transmit != nil {
		return d.transmit(packet, link.index, link.source, to)
	}
	return d.socket.send(packet, link.index, link.source, to)
}

func (d *discovery) advance(now time.Time) time.Time {
	var next time.Time
	for _, link := range d.links {
		if !now.Before(link.link.Next()) {
			if link.link.Send(now, d.random) {
				packet, err := d.wire.Send(lan.Query, d.view.cfg.Link.Port, link.source, netip.Addr{}, now)
				if err == nil {
					err = d.send(packet[:], link, netip.AddrPortFrom(discoveryBroadcast, lan.DiscoveryPort))
				}
				if err != nil {
					slog.Warn("discovery query failed", "link", link.name, "err", err)
				} else {
					link.lastQuery, link.querySent = packet, true
					link.sent++
				}
			}
		}
		link.link.Expire(now)
		d.observe(link, now)
		deadline := link.link.Next()
		for _, entry := range link.active {
			expires := entry.Last.Add(lan.EntryLife).Add(time.Nanosecond)
			if expires.Before(deadline) {
				deadline = expires
			}
		}
		if next.IsZero() || deadline.Before(next) {
			next = deadline
		}
	}
	if !d.retryAt.IsZero() && (next.IsZero() || d.retryAt.Before(next)) {
		next = d.retryAt
	}
	return next
}

func (d *discovery) observe(link *discoveryLink, now time.Time) {
	live := link.link.Entries(now)
	for id := range link.active {
		if _, ok := live[id]; !ok {
			d.client.events.Emit("discovery.expired", id.String(), slog.String("link", link.name))
		}
	}
	for id, entry := range live {
		if prior, ok := link.active[id]; !ok || prior.Address != entry.Address || prior.Port != entry.Port {
			d.client.events.Emit("discovery.learned", id.String(), slog.String("link", link.name), slog.String("address", entry.Address.String()), slog.Int("port", int(entry.Port)))
		}
	}
	link.active = live
	if sparse := link.link.Sparse(); sparse != link.sparse {
		link.sparse = sparse
		d.client.events.Emit("discovery.sparse", "", slog.String("link", link.name), slog.Bool("sparse", sparse))
	}
}

func (d *discovery) receive(socket *discoverySocket, generation uint64) {
	var packet [lan.DatagramSize + 1]byte
	for {
		n, cm, from, err := socket.packet.ReadFrom(packet[:])
		if err != nil {
			d.mu.Lock()
			if generation == d.generation {
				now := time.Now()
				d.disable(now, err.Error())
				d.retryAt = now.Add(discoveryBindRetryInterval)
				d.signal()
			}
			d.mu.Unlock()
			return
		}
		addr, ok := from.(*net.UDPAddr)
		if !ok {
			continue
		}
		source, ok := netip.AddrFromSlice(addr.IP)
		if !ok {
			continue
		}
		d.mu.Lock()
		if generation == d.generation && d.wire != nil {
			if d.client.serving.Load() != d.view {
				d.sync(time.Now())
			}
			if generation == d.generation && d.wire != nil {
				d.arrived(time.Now(), cm, source.Unmap(), uint16(addr.Port), packet[:n])
			}
		}
		d.mu.Unlock()
	}
}

func (d *discovery) arrival(source netip.Addr, ttl, index int) lan.Arrival {
	arrival := lan.Arrival{TTL: ttl, Source: source}
	if index == 0 {
		return arrival
	}
	for _, current := range d.client.networkState().IPv4.Links {
		link := d.links[current.Name]
		if link == nil || link.index != index || !sameDiscoveryPrefixes(link.prefixes, current.Prefixes) {
			continue
		}
		if iface, ok := linkInterface(d.interfaceOf, current.Name); ok && iface.Index == index {
			arrival.Link, arrival.Underlay, arrival.Connected, arrival.Own = link.name, true, link.prefixes, link.own
			break
		}
	}
	return arrival
}

func (d *discovery) arrived(now time.Time, cm *ipv4.ControlMessage, source netip.Addr, port uint16, packet []byte) {
	index, ttl := 0, 0
	if cm != nil {
		index, ttl = cm.IfIndex, cm.TTL
	}
	// the arrival limit of the link the kernel names comes before the reads of the host's state below, so a flood past it costs none of them
	// a datagram on no discovery link stops here, since those reads could only find it outside one
	limited := d.linkAt(index)
	if limited == nil {
		return
	}
	// a datagram that crossed a router fails the wire's TTL check whatever it carries, so it is refused before it spends the link's arrivals
	if ttl != 255 {
		d.refuse(limited, now, lan.Hop, packet)
		return
	}
	if !limited.link.Arrived(now) {
		d.refuse(limited, now, lan.Flood, packet)
		return
	}
	if err := d.ready(); err != nil {
		d.disable(now, err.Error())
		d.retryAt = now.Add(discoveryBindRetryInterval)
		d.signal()
		return
	}
	arrival := d.arrival(source, ttl, index)
	link := d.links[arrival.Link]
	if link != nil && link.querySent && bytes.Equal(packet, link.lastQuery[:]) {
		return
	}
	verdict := d.wire.Receive(now, arrival, packet)
	if link == nil {
		return
	}
	if verdict.Reason != lan.Accepted {
		d.refuse(link, now, verdict.Reason, packet)
		return
	}
	if verdict.Duplicate {
		return
	}
	link.link.Heard(now, verdict.Node, verdict.Message, d.random)
	d.observe(link, now)
	if verdict.Message.Kind == lan.Query && link.link.AnswerAllowed(now, source) {
		answer, err := d.wire.Send(lan.Answer, d.view.cfg.Link.Port, link.source, source, now)
		if err == nil {
			err = d.send(answer[:], link, netip.AddrPortFrom(source, port))
		}
		if err != nil {
			slog.Warn("discovery answer failed", "link", link.name, "err", err)
		} else {
			link.answered++
		}
	}
	d.signal()
}

// linkAt is the discovery link with the interface index the kernel gave an arrival, nil for none
func (d *discovery) linkAt(index int) *discoveryLink {
	for _, link := range d.links {
		if link.index == index {
			return link
		}
	}
	return nil
}

// refuse counts a datagram link refused for reason, in an event at most once a discoveryEventInterval for each kind
func (d *discovery) refuse(link *discoveryLink, now time.Time, reason lan.Reason, packet []byte) {
	link.refused[reason]++
	kind := "discovery.refused"
	event := discoveryRefusedEvent
	text := string(reason)
	if reason == lan.Clock {
		kind = "discovery.skew"
		event = discoverySkewEvent
		message, _ := lan.Decode(packet)
		text = "clock behind"
		if message.Time > now.Unix() {
			text = "clock ahead"
		}
	}
	if now.Sub(link.lastEvent[event]) >= discoveryEventInterval {
		d.client.events.Emit(kind, "", slog.String("link", link.name), slog.String("reason", text), slog.Uint64("suppressed", link.suppressed[event]))
		link.suppressed[event], link.lastEvent[event] = 0, now
	} else {
		link.suppressed[event]++
	}
}
