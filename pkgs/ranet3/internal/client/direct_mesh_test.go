// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"ranet3.com/pkgs/ranet3/esp"
	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/ike"
	"ranet3.com/pkgs/ranet3/internal/babel"
	"ranet3.com/pkgs/ranet3/internal/bubble"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/internal/packet"
	"ranet3.com/pkgs/ranet3/transport"
	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

// relayPath is the path of each node's session with the relay the ordinary routes lead over
const relayPath = "example/relay:0@0"

var (
	relayNode = identity.MustParse("example/relay")
	relayKey  = testSigner(discoveryKey(200))
)

// fakeSpeaker stands for the speaker of a node, whose ordinary host routes all lead over the session at via
type fakeSpeaker struct {
	mu  sync.Mutex
	via string
	// routeless has no direct neighbor bring a route
	routeless bool
	// lost holds the addresses without such a route
	lost []netip.Addr
	// silent holds the addresses of the node it does not announce
	silent []netip.Addr
	// direct holds the neighbor each direct path has now, and handles every one it had
	direct  map[string]*fakeHandle
	handles []*fakeHandle
	// owners is the last index the speaker was given, and local its node
	owners *trustdoc.Index
	local  identity.Identity
	// met runs for each new neighbor, without the lock, and nil has nothing come from one
	met func(h *fakeHandle)
}

type fakeHandle struct {
	speaker *fakeSpeaker
	peer    *netstack.Peer
	remote  identity.Identity
	closed  bool
	// heard is whether routes of the node came
	heard bool
	marks int
	hello time.Duration
	// down is whether the routes are out of use, and losses each reason the handle was given, one after Close included
	down   bool
	losses []babel.LinkLoss
}

func (s *fakeSpeaker) Originated() (routes []babel.OriginatedRoute) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, addr := range addressesOf(s.owners, s.local) {
		if !slices.Contains(s.silent, addr) {
			routes = append(routes, babel.OriginatedRoute{Destination: netip.PrefixFrom(addr, addr.BitLen())})
		}
	}
	return routes
}

func (s *fakeSpeaker) HostRouteExcludingHandoff(addr netip.Addr) (babel.RouteStat, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return babel.RouteStat{Destination: netip.PrefixFrom(addr, addr.BitLen()), Via: s.via}, s.via != "" && !slices.Contains(s.lost, addr)
}

func (s *fakeSpeaker) AddDirectPeer(peer *netstack.Peer, remote identity.Identity, hello time.Duration) directHandle {
	h := &fakeHandle{speaker: s, peer: peer, remote: remote, hello: hello}
	s.mu.Lock()
	if s.direct == nil {
		s.direct = make(map[string]*fakeHandle)
	}
	s.direct[peer.ID] = h
	s.handles = append(s.handles, h)
	s.mu.Unlock()
	if s.met != nil {
		s.met(h)
	}
	return h
}

func (h *fakeHandle) Close() {
	h.speaker.mu.Lock()
	defer h.speaker.mu.Unlock()
	h.closed, h.down = true, true
	if h.speaker.direct[h.peer.ID] == h {
		delete(h.speaker.direct, h.peer.ID)
	}
}

func (h *fakeHandle) HoldsOwnedRoute() bool {
	h.speaker.mu.Lock()
	defer h.speaker.mu.Unlock()
	return h.heard && !h.closed && !h.speaker.routeless && len(addressesOf(h.speaker.owners, h.remote)) > 0
}

func (h *fakeHandle) DirectStat() (stat babel.DirectStat) {
	if h.HoldsOwnedRoute() {
		stat.Hosts = 1
	}
	return stat
}

func (h *fakeHandle) MarkLinkUp() {
	h.speaker.mu.Lock()
	defer h.speaker.mu.Unlock()
	h.marks++
	h.down = h.closed
}

func (h *fakeHandle) Unselect(loss babel.LinkLoss) {
	h.speaker.mu.Lock()
	defer h.speaker.mu.Unlock()
	h.down = true
	h.losses = append(h.losses, loss)
}

func (s *fakeSpeaker) SetDirectOwners(local identity.Identity, x *trustdoc.Index) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.local, s.owners = local, x
}

// registered is every direct neighbor there was, as it is now
func (s *fakeSpeaker) registered() (handles []fakeHandle) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, h := range s.handles {
		handles = append(handles, *h)
	}
	return handles
}

// withdraws has no direct neighbor bring a route from now on
func (s *fakeSpeaker) withdraws() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.routeless = true
}

// neighbors is the paths of the direct neighbors now
func (s *fakeSpeaker) neighbors() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Sorted(maps.Keys(s.direct))
}

// directSpec is a node of a directMesh, with its addresses in the overlay and its addresses on the link under their networks
type directSpec struct {
	id            identity.Identity
	keys          []trustdoc.DeviceSigner
	overlay, link []string
}

// directMesh is nodes that reach each other through a relay and share one link
type directMesh struct {
	t     testing.TB
	nodes []*directNode
	// holders has the node of each overlay address
	holders map[netip.Addr]*directNode
	link    *transport.MemoryNetwork
	mu      sync.Mutex
	// lose says which messages get lost, and nil loses none
	lose func(exchangeMessage) bool
	// passed runs for each other message before it arrives, without the lock
	passed func(exchangeMessage)
	// flight is how long each message is on its way, and with 0 one arrives as it is sent
	flight time.Duration
	// queue takes each message with what has it arrive, for a test that says when and whether it does
	queue func(message exchangeMessage, arrives func())
	// moved is where the relay has the requests of the exchange type moves come from once it is valid, and it hands the node that asked the answers it gets there
	// reached is where it has them go once that is valid
	moved, asker, reached netip.Addr
	moves                 ike.ExchangeType
	messages              []exchangeMessage
}

// exchangeMessage is a message of an exchange on its way through the relay, or one that crosses the wires on the link
type exchangeMessage struct {
	by       *directNode
	link     bool
	from, to netip.Addr
	kind     ike.ExchangeType
	answer   bool
	id       uint32
	// spi is the initiator's of its IKE SA
	spi  uint64
	size int
	at   time.Time
}

// directNode is a node of a directMesh, built without a socket or a speaker that runs
type directNode struct {
	*Client
	directSpec
	direct  *direct
	speaker *fakeSpeaker
	network *directNetwork
	// stops ends run and waits for it
	stops func()
	// demands takes each destination of the node's own traffic
	demands chan netip.Addr
	port    uint16
	// links has the flags and the addresses of the node's interfaces, under mu
	links map[string]fakeLink
	// sent is the mark takePayload reads and clears
	sent atomic.Bool
	mu   sync.Mutex
	// tun holds the packets the relay brought that no exchange took
	tun [][]byte
}

// record is the node's in a trust document
func (n *directNode) record(t testing.TB) trustdoc.Node {
	return signedRecord(t, n.id, n.keys, n.overlay, syntheticEndpoint("0", "ip4", nil, uint32(n.port)), syntheticEndpoint("1", "ip6", nil, uint32(n.port)))
}

// directNetwork is the network watch of a directNode, whose state a test moves while the node runs
type directNetwork struct {
	fakeNetwork
	state kernel.NetworkState
}

func (w *directNetwork) set(state kernel.NetworkState) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.state = state
}

func (w *directNetwork) State() (kernel.NetworkState, kernel.NetworkChange) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.state, kernel.NetworkChange{}
}

// fakeLink is an interface of a directNode
type fakeLink struct {
	index     int
	flags     net.Flags
	addresses []netip.Prefix
}

// interfaceOf is net.InterfaceByName for the node's interfaces, and addressesAt its Addrs
func (n *directNode) interfaceOf(name string) (*net.Interface, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	link, ok := n.links[name]
	if !ok {
		return nil, net.UnknownNetworkError(name)
	}
	return &net.Interface{Index: link.index, Name: name, Flags: link.flags}, nil
}

// interfaceAt is net.InterfaceByIndex for them
func (n *directNode) interfaceAt(index int) (*net.Interface, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for name, link := range n.links {
		if link.index == index {
			return &net.Interface{Index: index, Name: name, Flags: link.flags}, nil
		}
	}
	return nil, net.UnknownNetworkError("no interface has the index")
}

func (n *directNode) addressesAt(iface *net.Interface) (addresses []net.Addr, _ error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, prefix := range n.links[iface.Name].addresses {
		addresses = append(addresses, &net.IPNet{IP: prefix.Addr().AsSlice(), Mask: net.CIDRMask(prefix.Bits(), prefix.Addr().BitLen())})
	}
	return addresses, nil
}

func newDirectMesh(t testing.TB, specs ...directSpec) *directMesh {
	t.Helper()
	link := transport.NewMemoryNetwork()
	return newDirectMeshOn(t, link, func(int) (*transport.Hub, error) { return link.NewHub() }, specs...)
}

// newDirectMeshOn is newDirectMesh with the hub newHub gives each node, and link is nil where that is a socket
func newDirectMeshOn(t testing.TB, link *transport.MemoryNetwork, newHub func(node int) (*transport.Hub, error), specs ...directSpec) *directMesh {
	t.Helper()
	m := &directMesh{t: t, holders: make(map[netip.Addr]*directNode), link: link}
	for i, spec := range specs {
		hub, err := newHub(i)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = hub.Close() })
		n := &directNode{directSpec: spec, speaker: &fakeSpeaker{via: relayPath}, network: &directNetwork{}, demands: make(chan netip.Addr, 64), port: uint16(hub.LocalAddr().(*net.UDPAddr).Port)}
		n.Client = &Client{Mesh: netstack.NewRoutesOnly(), hub: hub, ctx: t.Context(), events: events.New(), network: n.network, privateKeys: spec.keys, sessions: newSessionSet(), workers: 1, started: time.Now()}
		n.sessions.events, n.sessions.trust = n.events, liveTrust{n.Client}
		// a session of hold has no mux, and stays until the test takes it away
		n.sessions.ended = func(sess *ike.Session) bool { return sess.Mux() != nil && sess.Mux().IsClosed() }
		for _, end := range []*func(*ike.Session){&n.sessions.close, &n.sessions.leave} {
			closes := *end
			*end = func(sess *ike.Session) {
				if sess.Mux() != nil {
					closes(sess)
				}
			}
		}
		if n.Client.speaker, err = babel.New(babel.Config{}, babel.Routes{}, babel.Runtime{Events: n.events, ProbeAcked: n.sessions.probeAcked}, n.Mesh); err != nil {
			t.Fatal(err)
		}
		n.serving.Store(&servingState{cfg: &config.Config{Node: spec.id, Link: config.Link{Port: n.port, Endpoints: []config.Endpoint{{Serial: "0", Family: "ip4"}, {Serial: "1", Family: "ip6"}}}}})
		m.setLink(n, spec.link...)
		m.nodes = append(m.nodes, n)
		for _, text := range n.overlay {
			m.holders[netip.MustParseAddr(text)] = n
		}
		n.speaker.met = func(h *fakeHandle) { m.met(n, h) }
	}
	m.sign(m.records()...)
	for _, n := range m.nodes {
		n.direct = newDirect(n.Client, n.speaker, n.demands)
		n.direct.interfaceOf, n.direct.interfaceAt, n.direct.addressesAt = n.interfaceOf, n.interfaceAt, n.addressesAt
		n.direct.takePayload = func(*netstack.Peer) bool { return n.sent.Swap(false) }
		n.sessions.direct = n.direct
		t.Cleanup(func() { _ = n.direct.close() })
		n.hold(t, relayPath, func(sealed [][]byte) error { m.carry(sealed); return nil })
	}
	return m
}

// met has the routes of n and the node of its new neighbor h come to each other once each has the other as a neighbor, over a link that is up at both
func (m *directMesh) met(n *directNode, h *fakeHandle) {
	for _, other := range m.nodes {
		if other.id != h.remote.Node() || !n.up() || !other.up() {
			continue
		}
		other.speaker.mu.Lock()
		back := other.speaker.direct[directPath(n.id, other.id)]
		if back != nil {
			back.heard = true
		}
		other.speaker.mu.Unlock()
		if back != nil {
			n.speaker.mu.Lock()
			h.heard = true
			n.speaker.mu.Unlock()
		}
	}
}

// up reports whether the node holds an address on an interface that is up
func (n *directNode) up() bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, link := range n.links {
		if link.flags&net.FlagUp != 0 && len(link.addresses) > 0 {
			return true
		}
	}
	return false
}

// records is that of each node in order, and the relay's
func (m *directMesh) records() (records []trustdoc.Node) {
	for _, n := range m.nodes {
		records = append(records, n.record(m.t))
	}
	return append(records, signedRecord(m.t, relayNode, []trustdoc.DeviceSigner{relayKey}, nil))
}

// sign has every node serve a document of records
func (m *directMesh) sign(records ...trustdoc.Node) {
	x := signedIndex(m.t, records...)
	for _, n := range m.nodes {
		n.serves(x)
	}
}

// serves has the node go by x, as a reload does
func (n *directNode) serves(x *trustdoc.Index) {
	n.sessions.publishAndRevoke(x, func() { setServingIndex(n.Client, x) })
}

// setLink has the host of n hold addresses on the interface lan, each with the length of its network, and no others
func (m *directMesh) setLink(n *directNode, addresses ...string) {
	link := fakeLink{index: 1, flags: sharedLink}
	for _, text := range addresses {
		link.addresses = append(link.addresses, netip.MustParsePrefix(text))
	}
	m.setLinks(n, map[string]fakeLink{"lan": link})
}

// setLinks has the host of n have links and no others
// its network watch leaves out the ones that are down, and the first one by name has the default routes
func (m *directMesh) setLinks(n *directNode, links map[string]fakeLink) {
	var held []netip.Addr
	var state kernel.NetworkState
	for _, name := range slices.Sorted(maps.Keys(links)) {
		for _, prefix := range links[name].addresses {
			held = append(held, prefix.Addr())
			if links[name].flags&net.FlagUp == 0 {
				continue
			}
			family := &state.IPv4
			if prefix.Addr().Is6() {
				family = &state.IPv6
			}
			family.Addresses = append(family.Addresses, prefix.Addr())
			if count := len(family.Links); count == 0 || family.Links[count-1].Name != name {
				family.Links = append(family.Links, kernel.Link{Name: name})
			}
			last := &family.Links[len(family.Links)-1]
			last.Prefixes = append(last.Prefixes, prefix)
			family.Default.Interface = family.Links[0].Name
		}
	}
	if m.link != nil {
		m.link.Hold(n.hub, held...)
	}
	n.mu.Lock()
	n.links = links
	n.mu.Unlock()
	n.network.set(state)
}

// hold has the node hold a session at path that hands what it sends to transmit in clear
func (n *directNode) hold(t testing.TB, path string, transmit func([][]byte) error) *netstack.Peer {
	driver := testDriver(t, path)
	driver.peer = netstack.NewPeer(path, func(int) (netstack.BatchSealer, error) {
		return func(raw [][]byte, _ []byte, out [][]byte) ([][]byte, error) { return append(out[:0], raw...), nil }, nil
	}, transmit, nil)
	t.Cleanup(driver.peer.Close)
	n.sessions.mu.Lock()
	defer n.sessions.mu.Unlock()
	n.sessions.live[path] = &liveSession{session: &ike.Session{}, peer: relayNode.At("0"), local: n.id.At("0"), key: relayKey.Public(), pmtu: driver}
	return driver.peer
}

// read is the message with its IKE header after the non-ESP marker
func (m *directMesh) read(by *directNode, link bool, from, to netip.Addr, marked []byte) exchangeMessage {
	header := marked[ike.NonESPMarkerLen:]
	return exchangeMessage{by, link, from, to, ike.ExchangeType(header[18]), header[19]&ike.FlagResponse != 0, binary.BigEndian.Uint32(header[20:]), binary.BigEndian.Uint64(header), len(header), time.Now()}
}

// messageFlight has a change that reaches both ends at once be in at each before a message it draws, and two requests that cross arrive before their answers, as between two hosts
const messageFlight = 10 * time.Millisecond

// pass records message and has it arrive, unless it gets lost or waits in the queue
func (m *directMesh) pass(message exchangeMessage, arrives func()) {
	m.mu.Lock()
	m.messages = append(m.messages, message)
	lost, passed, queue, flight := m.lose != nil && m.lose(message), m.passed, m.queue, m.flight
	m.mu.Unlock()
	switch {
	case lost:
	case queue != nil:
		queue(message, arrives)
	default:
		lands := func() {
			if passed != nil {
				passed(message)
			}
			arrives()
		}
		if flight == 0 {
			lands()
			return
		}
		time.AfterFunc(flight, lands)
	}
}

// carry is the relay, which hands each packet to the node that holds its destination
func (m *directMesh) carry(packets [][]byte) {
	for _, raw := range packets {
		raw = slices.Clone(raw)
		from, to, _ := packet.Addrs(raw)
		m.pass(m.read(m.holders[from], false, from, to, overlayPayload(raw)), func() { m.arrives(raw) })
	}
}

// overlayPayload is that of the UDP datagram in raw
func overlayPayload(raw []byte) []byte {
	return raw[map[bool]int{true: 20, false: 40}[raw[0]>>4 == 4]+8:]
}

// arrives hands raw to the node that holds its destination
func (m *directMesh) arrives(raw []byte) {
	from, to, _ := packet.Addrs(raw)
	payload := overlayPayload(raw)
	message := m.read(m.holders[from], false, from, to, payload)
	m.mu.Lock()
	switch {
	case message.kind != m.moves:
	case !message.answer:
		if m.moved.IsValid() {
			m.asker, from = from, m.moved
		}
		if m.reached.IsValid() {
			to = m.reached
		}
		raw = udpPacket(from, to, transport.OverlayPort, transport.OverlayPort, payload)
	case to == m.moved:
		to = m.asker
		raw = udpPacket(from, to, transport.OverlayPort, transport.OverlayPort, payload)
	}
	m.mu.Unlock()
	if n := m.holders[to]; n != nil && !n.direct.deliver(raw) {
		n.mu.Lock()
		n.tun = append(n.tun, raw)
		n.mu.Unlock()
	}
}

// wire puts a socket for each of the first two nodes in between, at its first address on the link and the port its record then signs
// what the two send each other there passes through both, and through lose
func (m *directMesh) wire(t testing.TB) {
	ends, sockets := m.nodes[:2], [2]*transport.MemoryConn{}
	var forwarding sync.WaitGroup
	for i, n := range ends {
		socket, err := m.link.ListenUDP(n.linked()[0].Addr().AsSlice())
		if err != nil {
			t.Fatal(err)
		}
		sockets[i] = socket
	}
	for i, n := range ends {
		n.port = uint16(sockets[i].LocalAddr().(*net.UDPAddr).Port)
		cfg := *n.config()
		cfg.Link.Port = n.port
		n.serving.Store(&servingState{cfg: &cfg, index: n.index()})
	}
	m.sign(m.records()...)
	for i, to := range ends {
		by, hub := ends[1-i], net.UDPAddrFromAddrPort(netip.AddrPortFrom(to.linked()[0].Addr(), uint16(to.hub.LocalAddr().(*net.UDPAddr).Port)))
		forwarding.Go(func() {
			buffer := make([]byte, 1<<16)
			for {
				count, _, err := sockets[i].ReadFromUDP(buffer)
				if err != nil {
					return
				}
				data := slices.Clone(buffer[:count])
				arrives := func() { _, _ = sockets[1-i].WriteToUDP(data, hub) }
				// the octet that opens the way is no message
				if count <= ike.NonESPMarkerLen {
					arrives()
					continue
				}
				m.pass(m.read(by, true, by.linked()[0].Addr(), to.linked()[0].Addr(), data), arrives)
			}
		})
	}
	t.Cleanup(func() {
		for _, socket := range sockets {
			_ = socket.Close()
		}
		forwarding.Wait()
	})
}

// silent has every message over the relay get lost from now on
func (m *directMesh) silent() {
	m.within(func() { m.lose = func(message exchangeMessage) bool { return !message.link } })
}

// sent is every message so far
func (m *directMesh) sent() []exchangeMessage {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.messages)
}

// within runs f under the lock carry runs lose under
func (m *directMesh) within(f func()) {
	m.mu.Lock()
	defer m.mu.Unlock()
	f()
}

// runs has every node answer until the test ends, for a test in a bubble
// a packet goes to the relay without the queue of a session, whose batches a pool hands to one bubble after another
func (m *directMesh) runs(t testing.TB) {
	for _, n := range m.nodes {
		n.direct.transmit = func(_ netip.Addr, raw []byte) error { m.carry([][]byte{raw}); return nil }
	}
	m.starts(t)
	// a message that comes before its hub listens is lost
	synctest.Wait()
}

// starts has every node answer until the test ends, over the queue of its session with the relay
func (m *directMesh) starts(t testing.TB) {
	for _, n := range m.nodes {
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() {
			defer close(done)
			_ = n.direct.run(ctx)
		}()
		n.stops = func() { cancel(); <-done }
		t.Cleanup(n.stops)
	}
}

// after lets time go by until at past start
func after(start time.Time, at time.Duration) {
	time.Sleep(time.Until(start.Add(at)))
	synctest.Wait()
}

// nodeSpec is the node number i of a mesh, with an address of each family in the overlay and on the link, or of IPv6 alone past the hosts of a /24
func nodeSpec(i int) directSpec {
	spec := directSpec{
		id:      identity.MustParse(fmt.Sprintf("example/node-%03d", i)),
		keys:    []trustdoc.DeviceSigner{testSigner(ed25519.NewKeyFromSeed(binary.BigEndian.AppendUint64(make([]byte, 24), uint64(i))))},
		overlay: []string{fmt.Sprintf("2001:db8::%x", i)},
		link:    []string{fmt.Sprintf("3fff:1::%x/64", i)},
	}
	if i < 255 {
		spec.overlay, spec.link = append(spec.overlay, fmt.Sprintf("198.51.100.%d", i)), append(spec.link, fmt.Sprintf("192.0.2.%d/24", i))
	}
	return spec
}

// nodeSpecs is the first count nodes
func nodeSpecs(count int) (specs []directSpec) {
	for i := range count {
		specs = append(specs, nodeSpec(i+1))
	}
	return specs
}

func signersOf(seeds ...byte) (keys []trustdoc.DeviceSigner) {
	for _, seed := range seeds {
		keys = append(keys, testSigner(discoveryKey(seed)))
	}
	return keys
}

// answersAs is the Local of a responder that answers as id alone
func answersAs(id identity.Identity, family ike.Family) func() map[identity.Identity]ike.Family {
	return func() map[identity.Identity]ike.Family { return map[identity.Identity]ike.Family{id: family} }
}

// dialOverlay opens an ordinary IKE SA from the first node to the second between their overlay addresses
func (m *directMesh) dialOverlay(t *testing.T, from, to netip.Addr) (*ike.Session, error) {
	t.Helper()
	near, far := m.nodes[0], m.nodes[1]
	family, serial, nearHub, farHub := ike.IPv6, "1", near.direct.ipv6, far.direct.ipv6
	if to.Is4() {
		family, serial, nearHub, farHub = ike.IPv4, "0", near.direct.ipv4, far.direct.ipv4
	}
	responder, err := ike.NewResponder(ike.ResponderConfig{Hub: farHub.Hub, Local: answersAs(far.id.At(serial), family), LocalPrivateKeys: far.privateKeys, Trust: liveTrust{far.Client}})
	if err != nil {
		t.Fatal(err)
	}
	farHub.Listen()
	go func() {
		_ = responder.Serve(t.Context(), func(sess *ike.Session, _ ike.Accepted) { go func() { _ = sess.Run(t.Context()) }() })
	}()
	return ike.InitiateContext(t.Context(), ike.PeerConfig{Hub: nearHub.Hub, Pair: transport.Pair{Local: from, Remote: netip.AddrPortFrom(to, transport.OverlayPort)},
		Local: near.id.At(serial), LocalPrivateKeys: near.privateKeys, Remote: far.id.At(serial), RemotePublicKeys: []trustdoc.DeviceVerifier{far.keys[0].Public()}})
}

func TestExchangeCrossesTheMeshOverTheOrdinaryRoute(t *testing.T) {
	for _, addresses := range [][2]string{{"198.51.100.1", "198.51.100.2"}, {"2001:db8::1", "2001:db8::2"}} {
		t.Run(addresses[0], func(t *testing.T) {
			m := newDirectMesh(t, nodeSpecs(2)...)
			sess, err := m.dialOverlay(t, netip.MustParseAddr(addresses[0]), netip.MustParseAddr(addresses[1]))
			if err != nil {
				t.Fatal(err)
			}
			go func() { _ = sess.Run(t.Context()) }()
			if err := sess.DeleteIKE(); err != nil {
				t.Errorf("the Delete of the exchange drew no answer: %v", err)
			}
			_ = sess.Mux().Close()
			for _, n := range m.nodes {
				if n.mu.Lock(); len(n.tun) != 0 {
					t.Errorf("%s has %d packets of the exchange on its tun", n.config().Node, len(n.tun))
				}
				n.mu.Unlock()
			}
		})
	}
}

// a packet no session can carry ends the exchange, and one a full queue drops is lost as on the way, which IKE repeats
func TestExchangeEndsWhereNoSessionCarriesIt(t *testing.T) {
	to := netip.MustParseAddr("2001:db8::2")
	for name, test := range map[string]struct {
		change func(n *directNode)
		err    string
	}{
		"no ordinary route": {func(n *directNode) { n.speaker.lost = []netip.Addr{to} }, "no route to 2001:db8::2 but over a direct session"},
		"its session ended": {func(n *directNode) { n.speaker.via = "example/gone:0@0" }, "the session example/gone:0@0 that leads to 2001:db8::2 ended"},
		"a narrow session":  {func(n *directNode) { n.sessions.live[relayPath].pmtu.peer.SetMTU(100) }, "the session example/relay:0@0 carries 100 octets, and the exchange with 2001:db8::2 needs"},
	} {
		t.Run(name, func(t *testing.T) {
			m := newDirectMesh(t, nodeSpecs(2)...)
			test.change(m.nodes[0])
			if _, err := m.dialOverlay(t, netip.MustParseAddr("2001:db8::1"), to); err == nil || !strings.Contains(err.Error(), test.err) {
				t.Errorf("the exchange ended with %v, want %q", err, test.err)
			}
		})
	}
	t.Run("a full queue", func(t *testing.T) {
		m := newDirectMesh(t, nodeSpecs(2)...)
		near := m.nodes[0]
		blocked, carried := make(chan struct{}), make(chan int)
		peer := near.hold(t, relayPath, func(sealed [][]byte) error { <-blocked; carried <- len(sealed); return nil })
		raw := udpPacket(netip.MustParseAddr("2001:db8::1"), to, 9, 9, make([]byte, 1000))
		queued := 0
		for ; ; queued++ {
			place, err := peer.ReserveRawOrDrop(raw, esp.NextHeaderIPv6)
			if err != nil {
				break
			}
			if err := place.Send(); err != nil {
				t.Fatal(err)
			}
		}
		if err := near.direct.send(to, raw); err != nil {
			t.Errorf("a packet a full queue has no room for ended the exchange with %v", err)
		}
		close(blocked)
		for queued > 0 {
			queued -= <-carried
		}
		if err := near.direct.send(to, raw); err != nil || <-carried != 1 {
			t.Errorf("the packet after it was not carried alone, %v", err)
		}
	})
}

// of what a session brings, an exchange takes IKE for an address of this node alone, and all else goes where it goes on a node without one
func TestSessionHandsAnExchangeItsPacketsAlone(t *testing.T) {
	own, other, from := netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::9"), netip.MustParseAddr("2001:db8::2")
	own4, from4 := netip.MustParseAddr("198.51.100.1"), netip.MustParseAddr("198.51.100.2")
	message := unclaimedInit()
	fragment := udpPacket(from4, own4, transport.OverlayPort, transport.OverlayPort, message)
	fragment[6] = 0x20
	fragment[10], fragment[11] = 0, 0
	binary.BigEndian.PutUint16(fragment[10:], ^uint16(packet.Sum(0, fragment[:20])))
	packets := map[string][]byte{
		"IPv6":                udpPacket(from, own, transport.OverlayPort, transport.OverlayPort, message),
		"IPv4":                udpPacket(from4, own4, transport.OverlayPort, transport.OverlayPort, message),
		"for another address": udpPacket(from, other, transport.OverlayPort, transport.OverlayPort, message),
		"for another port":    udpPacket(from, own, transport.OverlayPort, transport.OverlayPort+1, message),
		"from another port":   udpPacket(from, own, transport.OverlayPort+1, transport.OverlayPort, message),
		"a fragment":          fragment,
	}
	for name, raw := range packets {
		for _, makes := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, %t", name, makes), bubble.Run(func(t *testing.T) {
				c := ecnNode(t)
				written := &routeTun{}
				c.Mesh = netstack.NewOnDevice(written)
				t.Cleanup(c.Mesh.Close)
				for _, address := range []netip.Addr{own, other, own4} {
					c.Mesh.Routes.Set(netip.Prefix{}, netip.PrefixFrom(address, address.BitLen()), netstack.Local)
				}
				keys := signersOf(1)
				setServingIndex(c, signedIndex(t, signedRecord(t, c.config().Node, keys, []string{own.String(), own4.String()}, bothFamilies()...)))
				d := newDirectOf(t, c)
				arrived := [...]<-chan transport.Unclaimed{d.ipv4.Listen(), d.ipv6.Listen()}
				made := c.sessions.direct
				t.Cleanup(func() { c.sessions.direct = made })
				if c.sessions.direct = nil; makes {
					c.sessions.direct = d
				}
				newECNSession(t, c, "example/gateway:0@0", tunnelChild(1)).receive(t, [][]byte{raw}, nil)
				synctest.Wait()
				taken := len(arrived[0]) + len(arrived[1])
				want := makes && (name == "IPv6" || name == "IPv4")
				if got := len(written.taken()); (got == 0) != want || (taken == 1) != want {
					t.Errorf("the exchange took %d packets and the tun %d, want the exchange to take it: %t", taken, got, want)
				}
			}))
		}
	}
}

// bubbled is the stack of each goroutine of the caller's bubble
// runtime.NumGoroutine counts one that is just ending as well, and the runtime's own while it runs a finalizer
func bubbled() []string {
	stacks := goroutines()
	header := func(stack string) string { first, _, _ := strings.Cut(stack, "\n"); return first }
	_, mine, _ := strings.Cut(header(stacks[0]), "synctest")
	return slices.DeleteFunc(stacks, func(stack string) bool { return !strings.HasSuffix(header(stack), mine) })
}
