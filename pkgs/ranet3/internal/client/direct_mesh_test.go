// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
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
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/internal/packet"
	"ranet3.com/pkgs/ranet3/transport"
	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

// routeSpeaker stands for the speaker of a node, whose ordinary host routes all lead over the session at via where it holds one
type routeSpeaker struct {
	mu  sync.Mutex
	via string
	// lost is the addresses without such a route
	lost []netip.Addr
}

func (s *routeSpeaker) HostRouteExcludingHandoff(addr netip.Addr) (babel.RouteStat, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return babel.RouteStat{Destination: netip.PrefixFrom(addr, addr.BitLen()), Via: s.via}, s.via != "" && !slices.Contains(s.lost, addr)
}

// relayPath is the path of each node's session with the relay the ordinary routes lead over
const relayPath = "example/relay:0@0"

// directMesh is nodes that reach each other through a relay
type directMesh struct {
	t     testing.TB
	nodes []*directNode
}

// directNode is a node of a directMesh, built without a socket or a speaker that runs
type directNode struct {
	*Client
	direct *direct
	routes *routeSpeaker
	key    trustdoc.DeviceSigner
	mu     sync.Mutex
	// tun holds the packets the relay brought that no exchange took
	tun [][]byte
}

// newDirectMesh joins the node of each record of x whose key is in keys, in that order
func newDirectMesh(t testing.TB, x *trustdoc.Index, ids []identity.Identity, keys []trustdoc.DeviceSigner) *directMesh {
	t.Helper()
	m := &directMesh{t: t}
	for i, id := range ids {
		n := &directNode{routes: &routeSpeaker{via: relayPath}, key: keys[i]}
		n.Client = &Client{Mesh: netstack.NewRoutesOnly(), ctx: t.Context(), events: events.New(), network: &fakeNetwork{}, privateKeys: []trustdoc.DeviceSigner{keys[i]}, sessions: newSessionSet(), workers: 1, started: time.Now()}
		n.sessions.events, n.sessions.trust = n.events, liveTrust{n.Client}
		n.serving.Store(&servingState{cfg: &config.Config{Node: id, Link: config.Link{Port: directPort, Endpoints: []config.Endpoint{{Serial: "0", Family: "ip4"}, {Serial: "1", Family: "ip6"}}}}, index: x})
		n.direct = newDirect(n.Client, n.routes)
		n.sessions.direct = n.direct
		t.Cleanup(func() { _ = n.direct.close() })
		n.hold(t, relayPath, func(sealed [][]byte) error { m.carry(sealed); return nil })
		m.nodes = append(m.nodes, n)
	}
	return m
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
	n.sessions.live[path] = &liveSession{session: &ike.Session{}, peer: identity.MustParse("example/relay:0"), local: n.config().Node.At("0"), pmtu: driver}
	return driver.peer
}

// carry is the relay, which hands each packet to the node that holds its destination
func (m *directMesh) carry(packets [][]byte) {
	for _, raw := range packets {
		_, to, _ := packet.Addrs(raw)
		for _, n := range m.nodes {
			if n.direct.owns(to) && !n.direct.deliver(raw) {
				n.mu.Lock()
				n.tun = append(n.tun, slices.Clone(raw))
				n.mu.Unlock()
			}
		}
	}
}

func signersOf(seeds ...byte) (keys []trustdoc.DeviceSigner) {
	for _, seed := range seeds {
		keys = append(keys, testSigner(discoveryKey(seed)))
	}
	return keys
}

// newDirectPair is two nodes with an overlay address of each family and an endpoint of each
func newDirectPair(t testing.TB) *directMesh {
	t.Helper()
	keys := signersOf(1, 2)
	return newDirectMesh(t, signedIndex(t, signedRecord(t, directSelf, keys[:1], []string{"198.51.100.1", "2001:db8::1"}, bothFamilies()...),
		signedRecord(t, directPeer, keys[1:], []string{"198.51.100.2", "2001:db8::2"}, bothFamilies()...)), []identity.Identity{directSelf, directPeer}, keys)
}

// dialOverlay opens an ordinary IKE SA from the first node to the second between their overlay addresses
func (m *directMesh) dialOverlay(t *testing.T, from, to netip.Addr) (*ike.Session, error) {
	t.Helper()
	near, far := m.nodes[0], m.nodes[1]
	family, serial, nearHub, farHub := ike.IPv6, "1", near.direct.ipv6, far.direct.ipv6
	if to.Is4() {
		family, serial, nearHub, farHub = ike.IPv4, "0", near.direct.ipv4, far.direct.ipv4
	}
	responder, err := ike.NewResponder(ike.ResponderConfig{Hub: farHub.Hub, Local: map[identity.Identity]ike.Family{directPeer.At(serial): family}, LocalPrivateKeys: far.privateKeys, Trust: liveTrust{far.Client}})
	if err != nil {
		t.Fatal(err)
	}
	farHub.Listen()
	go func() {
		_ = responder.Serve(t.Context(), func(sess *ike.Session, _ ike.Accepted) { go func() { _ = sess.Run(t.Context()) }() })
	}()
	return ike.InitiateContext(t.Context(), ike.PeerConfig{Hub: nearHub.Hub, Pair: transport.Pair{Local: from, Remote: netip.AddrPortFrom(to, transport.OverlayPort)},
		Local: directSelf.At(serial), LocalPrivateKeys: near.privateKeys, Remote: directPeer.At(serial), RemotePublicKeys: []trustdoc.DeviceVerifier{far.key.Public()}})
}

func TestExchangeCrossesTheMeshOverTheOrdinaryRoute(t *testing.T) {
	for _, addresses := range [][2]string{{"198.51.100.1", "198.51.100.2"}, {"2001:db8::1", "2001:db8::2"}} {
		t.Run(addresses[0], func(t *testing.T) {
			m := newDirectPair(t)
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
		"no ordinary route": {func(n *directNode) { n.routes.lost = []netip.Addr{to} }, "no route to 2001:db8::2 but over a direct session"},
		"its session ended": {func(n *directNode) { n.routes.via = "example/gone:0@0" }, "the session example/gone:0@0 that leads to 2001:db8::2 ended"},
		"a narrow session":  {func(n *directNode) { n.sessions.live[relayPath].pmtu.peer.SetMTU(100) }, "the session example/relay:0@0 carries 100 octets, and the exchange with 2001:db8::2 needs"},
	} {
		t.Run(name, func(t *testing.T) {
			m := newDirectPair(t)
			test.change(m.nodes[0])
			if _, err := m.dialOverlay(t, netip.MustParseAddr("2001:db8::1"), to); err == nil || !strings.Contains(err.Error(), test.err) {
				t.Errorf("the exchange ended with %v, want %q", err, test.err)
			}
		})
	}
	t.Run("a full queue", func(t *testing.T) {
		m := newDirectPair(t)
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
				if makes {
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
