// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"context"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/ike"
	"ranet3.com/pkgs/ranet3/internal/bubble"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/transport"
)

// observer is the peer beyond the NATs of a natMesh, at observerAddress
var observer = relayNode.At("1")

const observerAddress = "203.0.113.250"

// natMesh is two nodes, each behind a NAT of its own that gives it one port toward everyone, and each with a configured session to one peer beyond both
type natMesh struct {
	*directMesh
	near, far *directNode
	// beyond is the hub of the observer
	beyond *transport.Hub
	// observed is the session of each node with the observer
	observed map[*directNode]*ike.Session
	// inside is where each NAT has its node, door its outer socket, and front the observer's socket toward the node, all under mu
	inside      map[*directNode]*net.UDPAddr
	door, front map[*directNode]*transport.MemoryConn
	// crossed counts what each node sent to the other one's NAT, and deaf has what goes to the observer get lost, both under mu
	crossed map[*directNode]int
	deaf    bool
	// added is how many peers adds gave the nodes, and mute has the next one announce no observations
	added int
	mute  bool
}

func newNATMesh(t *testing.T) *natMesh {
	t.Helper()
	m := &natMesh{directMesh: newDirectMesh(t, nodeSpecs(2)...), observed: make(map[*directNode]*ike.Session), inside: make(map[*directNode]*net.UDPAddr),
		door: make(map[*directNode]*transport.MemoryConn), front: make(map[*directNode]*transport.MemoryConn), crossed: make(map[*directNode]int)}
	m.near, m.far = m.nodes[0], m.nodes[1]
	hub := m.serves(t, observer, ike.IPv4)
	m.beyond = hub
	for i, n := range m.nodes {
		front := m.forwards(t, observerAddress, func(_ uint16, data []byte) {
			var deaf bool
			if m.within(func() { deaf = m.deaf }); deaf {
				return
			}
			m.sends(func() *transport.MemoryConn { return m.door[n] }, data, func() *net.UDPAddr { return loopbackOf(hub) })
		})
		m.within(func() { m.front[n] = front })
		m.moves(t, n, fmt.Sprintf("192.168.%d.2/24", i+1), fmt.Sprintf("203.0.113.%d", i+1))
		m.observed[n] = m.dialsPeer(t, n, observer, n.id.At("0"), observerAddress, front)
	}
	return m
}

// loopbackOf is an address that reaches hub, as every one with its port does
func loopbackOf(hub *transport.Hub) *net.UDPAddr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: portOf(hub)}
}

func portOf(hub *transport.Hub) int { return hub.LocalAddr().(*net.UDPAddr).Port }

// sends has data leave from a socket for an address, both read under mu
func (m *natMesh) sends(from func() *transport.MemoryConn, data []byte, to func() *net.UDPAddr) {
	var socket *transport.MemoryConn
	var address *net.UDPAddr
	m.within(func() { socket, address = from(), to() })
	_, _ = socket.WriteToUDP(data, address)
}

// forwards opens a socket at address and hands each datagram it gets to arrived, with the port it came from
func (m *natMesh) forwards(t *testing.T, address string, arrived func(from uint16, data []byte)) *transport.MemoryConn {
	t.Helper()
	socket, err := m.link.ListenUDP(net.ParseIP(address))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buffer := make([]byte, 1<<16)
		for {
			count, from, err := socket.ReadFromUDP(buffer)
			if err != nil {
				return
			}
			arrived(uint16(from.Port), slices.Clone(buffer[:count]))
		}
	}()
	t.Cleanup(func() { _ = socket.Close(); <-done })
	return socket
}

// moves has the host of n hold inside alone, behind a NAT that gives it a port at outside
func (m *natMesh) moves(t *testing.T, n *directNode, inside, outside string) {
	t.Helper()
	other := m.near
	if n == m.near {
		other = m.far
	}
	door := m.forwards(t, outside, func(from uint16, data []byte) {
		into := func() *net.UDPAddr { return m.inside[n] }
		switch int(from) {
		case portOf(m.beyond):
			m.sends(func() *transport.MemoryConn { return m.front[n] }, data, into)
		case portOf(other.hub):
			m.within(func() { m.crossed[other]++ })
			arrives := func() { m.sends(func() *transport.MemoryConn { return m.door[other] }, data, into) }
			if len(data) <= ike.NonESPMarkerLen {
				arrives()
				return
			}
			m.pass(m.read(other, true, m.outer(other).Addr(), m.outer(n).Addr(), data), arrives)
		}
	})
	m.setLink(n, inside)
	m.within(func() {
		m.door[n] = door
		m.inside[n] = &net.UDPAddr{IP: netip.MustParsePrefix(inside).Addr().AsSlice(), Port: portOf(n.hub)}
	})
}

// outer is the address and port the NAT of n has for it
func (m *natMesh) outer(n *directNode) (outer netip.AddrPort) {
	m.within(func() { outer = m.door[n].LocalAddr().(*net.UDPAddr).AddrPort() })
	return netip.AddrPortFrom(outer.Addr().Unmap(), outer.Port())
}

// asked is when the observer last told each node where it is, zero for one that never asked
func (m *natMesh) asked() (at [2]time.Time) {
	for i, n := range m.nodes {
		_, seen := m.observed[n].SeenState()
		at[i] = seen.At
	}
	return at
}

// crossings is how many datagrams n sent to the NAT of the other node
func (m *natMesh) crossings(n *directNode) (count int) {
	m.within(func() { count = m.crossed[n] })
	return count
}

// public is how many attempts at a public address n counts in its metrics, which no restart of the table takes back
func (n *directNode) public() uint64 {
	n.sessions.mu.Lock()
	defer n.sessions.mu.Unlock()
	return n.direct.counted.public
}

// two nodes no link joins get a session between what their NATs give them, and each asks where it is as the attempt begins and at no other time
func TestPublicAddressesLeadToADirectSession(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		m := newNATMesh(t)
		m.runs(t)
		changes := func() {
			for _, n := range m.nodes {
				n.direct.networkChanged()
			}
			time.Sleep(5 * time.Minute)
			synctest.Wait()
		}
		changes()
		if asked := m.asked(); asked != [2]time.Time{} || m.crossings(m.near)+m.crossings(m.far) != 0 {
			t.Errorf("without traffic the nodes asked at %v, and %d and %d datagrams went", asked, m.crossings(m.near), m.crossings(m.far))
		}
		m.near.wants(m.far.in6())
		at, answered := paired(t, m.near, m.far)
		asked := m.asked()
		for i, n := range m.nodes {
			other, live := m.nodes[1-i], []*liveSession{at, answered}[i]
			if asked[i].IsZero() {
				t.Errorf("%s never asked where it is", n.id)
			}
			endpoint := live.session.Mux().Endpoint()
			if inside := netip.MustParsePrefix([]string{"192.168.1.2/24", "192.168.2.2/24"}[i]).Addr(); endpoint.AddrPort() != m.outer(other) || endpoint.Local() != inside {
				t.Errorf("%s has its session from %s to %s, want %s to %s", n.id, endpoint.Local(), endpoint.AddrPort(), inside, m.outer(other))
			}
			view := n.DebugHandoff()
			if len(view) != 1 || view[0].Session == nil || view[0].Session.Outer != m.outer(n) || view[0].Public.Attempts != 1 {
				t.Errorf("the view of %s has %+v, want the session from %s and one attempt", n.id, view, m.outer(n))
			}
			chosen := recorded(n.events, "handoff.public.chosen")
			if want := map[string]string{"role": ikeRole(i == 0), "own": m.outer(n).String(), "other": m.outer(other).String()}; len(chosen) != 1 || chosen[0].Peer != directPath(other.id, n.id) || !maps.Equal(chosen[0].Attrs, want) {
				t.Errorf("%s records the pair as %+v, want %v", n.id, chosen, want)
			}
			var out strings.Builder
			n.direct.render(&out)
			for _, line := range []string{"ranet3_handoff_public_attempts_total 1", "ranet3_handoff_public_limited_total 0"} {
				if !strings.Contains(out.String(), "\n"+line+"\n") {
					t.Errorf("%s has no metric %s", n.id, line)
				}
			}
		}
		time.Sleep(time.Minute)
		m.near.wants(m.far.in6())
		changes()
		if later := m.asked(); later != asked {
			t.Errorf("beside the session the nodes asked again, at %v", later)
		}
	})(t)
}

// two nodes that a link joins as well take the link, and count no attempt at a public address
func TestLinkComesBeforeAPublicAddress(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		m := newNATMesh(t)
		m.setLink(m.near, "192.168.1.2/24")
		m.setLink(m.far, "192.168.1.3/24")
		m.runs(t)
		m.near.wants(m.far.in6())
		at, _ := paired(t, m.near, m.far)
		if remote := at.session.Mux().Endpoint().AddrPort(); remote != netip.AddrPortFrom(netip.MustParseAddr("192.168.1.3"), m.far.port) {
			t.Errorf("the session goes to %s", remote)
		}
		for _, n := range m.nodes {
			if public, crossed := n.public(), m.crossings(n); public != 0 || crossed != 0 {
				t.Errorf("%s counts %d attempts at a public address and sent %d datagrams there", n.id, public, crossed)
			}
		}
	})(t)
}

// refusedAddresses are those no node may name, each at a port nothing signs, with public ones beside them that a node may
// both hosts are on the network 203.0.113.64/27 and in the overlay
var refusedAddresses = map[string]struct {
	address string
	taken   bool
}{
	"a public one":               {"203.0.113.177:20000", true},
	"the lowest port":            {"203.0.113.177:1024", true},
	"a port of a service":        {"203.0.113.177:1023", false},
	"a private one":              {"10.7.7.7:20000", false},
	"one behind a carrier":       {"100.64.7.7:20000", false},
	"one of a link alone":        {"169.254.7.7:20000", false},
	"a loopback one":             {"127.0.0.1:20000", false},
	"a multicast one":            {"224.0.0.251:20000", false},
	"a broadcast one":            {"255.255.255.255:20000", false},
	"no address":                 {"0.0.0.0:20000", false},
	"an overlay one":             {"198.51.100.77:20000", false},
	"a neighbor of both":         {"203.0.113.90:20000", false},
	"the one of the first host":  {"203.0.113.65:20000", false},
	"the one of the second host": {"203.0.113.66:20000", false},
	"a private one next door":    {"192.168.1.77:20000", false},
	"another private one there":  {"192.168.2.77:20000", false},
}

// onANetworkOfTheirOwn is a natMesh whose hosts have an address on a public network too
func onANetworkOfTheirOwn(t *testing.T) *natMesh {
	m := newNATMesh(t)
	for i, n := range m.nodes {
		m.setLinks(n, map[string]fakeLink{"lan": link(1, sharedLink, fmt.Sprintf("192.168.%d.2/24", i+1)), "wan": link(2, sharedLink, fmt.Sprintf("203.0.113.%d/27", 65+i))})
	}
	return m
}

// trap counts what is sent to address
func (m *natMesh) trap(t *testing.T, address string) *atomic.Int64 {
	t.Helper()
	socket, err := m.link.ListenUDPAt(netip.MustParseAddrPort(address))
	if err != nil {
		t.Fatal(err)
	}
	var caught atomic.Int64
	done := make(chan struct{})
	go func() {
		defer close(done)
		for buffer := make([]byte, 1<<16); ; caught.Add(1) {
			if _, _, err := socket.ReadFromUDP(buffer); err != nil {
				return
			}
		}
	}()
	t.Cleanup(func() { _ = socket.Close(); <-done })
	return &caught
}

// the end that answers sends nothing to an address the other one may not name, though that one proved itself
func TestQuestionWithARefusedAddressDrawsNoDatagram(t *testing.T) {
	for name, test := range refusedAddresses {
		t.Run(name, bubble.Run(func(t *testing.T) {
			m := onANetworkOfTheirOwn(t)
			caught := m.trap(t, test.address)
			m.runs(t)
			exchange := m.opened(t, m.near, m.far)
			answer, _ := question(t, exchange, netip.MustParseAddrPort(test.address))
			time.Sleep(15 * time.Second)
			synctest.Wait()
			if named := answer.Result == ike.LinkPair; named != test.taken || named && answer.Answerer != m.outer(m.far) {
				t.Errorf("the question drew %v, want a pair with %s: %t", answer, m.outer(m.far), test.taken)
			}
			if count := caught.Load(); (count > 0) != test.taken || (m.far.public() == 1) != test.taken {
				t.Errorf("%d datagrams went to %s, and the end that answers counts %d attempts there", count, test.address, m.far.public())
			}
		}))
	}
}

// answersWith has the node prove itself to whoever opens an exchange, and say answer to each question
func (n *directNode) answersWith(t *testing.T, answer func(ike.LinkQuestion) ike.LinkAnswer) {
	t.Helper()
	cfg := n.direct.answering(n.direct.ipv6.Hub, ike.IPv6)
	cfg.LocalPrivateKeys, cfg.LinkExchange = n.keys, true
	responder, err := ike.NewResponder(cfg)
	if err != nil {
		t.Fatal(err)
	}
	n.direct.ipv6.Listen()
	go func() {
		_ = responder.Serve(t.Context(), func(sess *ike.Session, _ ike.Accepted) {
			sess.AnswerLink(answer)
			go func() { _ = sess.Run(t.Context()) }()
		})
	}()
}

// the end that asks dials no address the other one may not name, though that one proved itself
func TestAnswerWithARefusedAddressDrawsNoDatagram(t *testing.T) {
	for name, test := range refusedAddresses {
		t.Run(name, bubble.Run(func(t *testing.T) {
			m := onANetworkOfTheirOwn(t)
			caught := m.trap(t, test.address)
			own := m.outer(m.near)
			m.far.direct.transmit = func(_ netip.Addr, raw []byte) error { m.carry([][]byte{raw}); return nil }
			m.far.answersWith(t, func(question ike.LinkQuestion) ike.LinkAnswer {
				if !slices.Contains(question.Listed, own) {
					t.Errorf("the question lists %v, want %s among them", question.Listed, own)
				}
				return ike.LinkAnswer{Asker: own, Answerer: netip.MustParseAddrPort(test.address)}
			})
			m.nodes = m.nodes[:1]
			m.runs(t)
			m.near.wants(m.far.in6())
			time.Sleep(15 * time.Second)
			synctest.Wait()
			if count := caught.Load(); (count > 0) != test.taken || (m.near.public() == 1) != test.taken {
				t.Errorf("%d datagrams went to %s, and the end that asks counts %d attempts there", count, test.address, m.near.public())
			}
			if !m.near.failed(t, m.far) {
				t.Error("the attempt counts as no failure")
			}
		}))
	}
}

// a node that does not prove itself draws no datagram, whichever of the two asks, and has the one that answers ask nobody where it is
func TestNodeWithoutAProofIsNotListenedTo(t *testing.T) {
	for asks, name := range []string{"the end that asks", "the end that answers"} {
		t.Run(name, bubble.Run(func(t *testing.T) {
			m := newNATMesh(t)
			// the node whose record has another key at the other end, whose name says nothing for it
			doubted, doubts := m.nodes[asks], m.nodes[1-asks]
			records := m.records()
			records[asks] = signedRecord(t, doubted.id, signersOf(3), doubted.overlay, records[asks].Endpoints...)
			doubts.serves(signedIndex(t, records...))
			m.runs(t)
			for range 5 {
				m.near.wants(m.far.in6())
				time.Sleep(2 * time.Minute)
				synctest.Wait()
			}
			if len(m.sent()) == 0 {
				t.Fatal("no exchange was opened")
			}
			// the end that asks proves itself first, and one that does has the other end ask
			if asked := m.asked()[1]; asks == 0 && !asked.IsZero() {
				t.Errorf("the end that answers asked where it is, at %v", asked)
			}
			for _, n := range m.nodes {
				if public, crossed := n.public(), m.crossings(n); public != 0 || crossed != 0 {
					t.Errorf("%s counts %d attempts at a public address and sent %d datagrams there", n.id, public, crossed)
				}
			}
		}))
	}
}

// whatever happens between its attempts, a node gets twelve at a public address within an hour from the other one while its daemon runs, and the next as the first of them is an hour old
func TestPublicAttemptsStopAtTheirShare(t *testing.T) {
	const every = 30 * time.Second
	moves := func(m *natMesh, n *directNode, i int) {
		m.moves(m.t.(*testing.T), n, fmt.Sprintf("192.168.%d.2/24", 10+i%200), fmt.Sprintf("203.0.113.%d", 10+i%200))
		n.hub.NetworkChanged()
		n.direct.networkChanged()
	}
	for name, test := range map[string]struct {
		// passes is whether the dials do
		passes bool
		step   func(m *natMesh, i int)
	}{
		"the network of the end that asks changes": {step: func(m *natMesh, _ int) { m.near.direct.networkChanged() }},
		"both networks change": {step: func(m *natMesh, _ int) {
			for _, n := range m.nodes {
				n.direct.networkChanged()
			}
		}},
		"the end that asks moves, and its session ends":    {passes: true, step: func(m *natMesh, i int) { moves(m, m.near, i) }},
		"the end that answers moves, and its session ends": {passes: true, step: func(m *natMesh, i int) { moves(m, m.far, i); m.near.direct.networkChanged() }},
		"both nodes go down and up": {step: func(m *natMesh, _ int) {
			for _, n := range m.nodes {
				m.rests(n)
			}
			m.near.direct.networkChanged()
		}},
		"the document drops each node and has it back":      {step: func(m *natMesh, _ int) { m.returns(m.near, 1); m.returns(m.far, 0) }},
		"the end that asks forgets what it did, as a start": {step: func(m *natMesh, _ int) { m.near.restarts() }},
		"the end that asks closes each session":             {passes: true, step: func(m *natMesh, _ int) { m.near.restarts() }},
	} {
		t.Run(name, bubble.Run(func(t *testing.T) {
			m := newNATMesh(t)
			if !test.passes {
				m.within(func() { m.lose = func(message exchangeMessage) bool { return message.link } })
			}
			m.runs(t)
			start := time.Now()
			var first time.Duration
			reached := false
			for i := range int(90*time.Minute/every) + 1 {
				after(start, time.Duration(i)*every)
				test.step(m, i)
				m.near.wants(m.far.in6())
				near, far := m.near.public(), m.far.public()
				now := time.Since(start)
				if far > 0 && first == 0 {
					first = now
				}
				if now < first+time.Hour-every && (near > 12 || far > 12) {
					t.Fatalf("after %v %d and %d attempts went to a public address", now, near, far)
				}
				reached = reached || far == 12
			}
			near, far := m.near.public(), m.far.public()
			t.Logf("%d and %d attempts within 90 minutes", near, far)
			if !reached || far <= 12 || far > 24 || near > far {
				t.Errorf("within 90 minutes %d and %d attempts went to a public address, want twelve in the first hour and more after it", near, far)
			}
			// the end that asks names no public address past the share, unless it forgot what it had
			if len(recorded(m.near.events, "handoff.public.limited"))+len(recorded(m.far.events, "handoff.public.limited")) == 0 {
				t.Error("no attempt is recorded as one past the share")
			}
		}))
	}
}

// rests has n leave the mesh and come back, as down and up do
func (m *natMesh) rests(n *directNode) {
	n.stops()
	ctx, cancel := context.WithCancel(m.t.Context())
	done := make(chan struct{})
	go func() { _ = n.direct.run(ctx); close(done) }()
	n.stops = func() { cancel(); <-done }
	m.t.Cleanup(n.stops)
	synctest.Wait()
}

// returns has the trust document of n drop the record at index and have it back
func (m *natMesh) returns(n *directNode, index int) {
	n.serves(signedIndex(m.t, slices.Delete(m.records(), index, index+1)...))
	n.serves(signedIndex(m.t, m.records()...))
}

// a node whose network changes names the outer address it has after the change within a second, where it had no network in between too
func TestChangeOfTheNetworkNamesTheNewOuterAddress(t *testing.T) {
	for _, without := range []time.Duration{0, 5 * time.Second} {
		t.Run(without.String(), bubble.Run(func(t *testing.T) { changesTheOuterAddress(t, without) }))
	}
}

func changesTheOuterAddress(t *testing.T, without time.Duration) {
	m := newNATMesh(t)
	m.near.network.changes = make(chan kernel.NetworkChange)
	m.near.discovery = newDiscovery(m.near.Client)
	m.runs(t)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { m.near.followNetwork(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	m.near.wants(m.far.in6())
	first, _ := paired(t, m.near, m.far)
	time.Sleep(40 * time.Second)
	m.near.wants(m.far.in6())
	changes := func(change func()) {
		before, _ := m.near.network.State()
		change()
		now, _ := m.near.network.State()
		m.near.network.changes <- kernel.NetworkChange{At: time.Now(), Before: before, After: now}
		synctest.Wait()
	}
	// the direct sessions read the interfaces as they are told of the change, and what is asked before the hub counts it says nothing of the new network
	network, interfaceOf := m.near.hub.Network(), m.near.direct.interfaceOf
	var told atomic.Bool
	m.near.direct.interfaceOf = func(name string) (*net.Interface, error) {
		if !told.Swap(true) && m.near.hub.Network() == network {
			t.Error("the direct sessions hear of the change ahead of the hub")
		}
		return interfaceOf(name)
	}
	if without > 0 {
		changes(func() { m.setLinks(m.near, nil) })
		time.Sleep(without)
	}
	changes(func() { m.moves(t, m.near, "192.168.9.2/24", "203.0.113.9") })
	// the probe of each session after a change can go first, and then holds the question back for a moment
	time.Sleep(time.Second)
	synctest.Wait()
	second, answered := paired(t, m.near, m.far)
	if outer := m.outer(m.near); second == first || answered.session.Mux().Endpoint().AddrPort() != outer {
		t.Errorf("the other end has the session with %s, want a new one with %s", answered.session.Mux().Endpoint().AddrPort(), outer)
	}
	if !told.Load() {
		t.Error("no direct session heard of the change")
	}
}

// a host that moves to another network where it has the same address names no outer address of the old one
func TestObservationOfAnotherNetworkIsNotNamed(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		m := newNATMesh(t)
		m.runs(t)
		for _, n := range m.nodes {
			<-n.direct.observes(t.Context())
		}
		if asked := m.asked(); asked[0].IsZero() || asked[1].IsZero() {
			t.Fatalf("the nodes asked at %v", asked)
		}
		m.within(func() { m.deaf = true })
		m.moves(t, m.near, "192.168.1.2/24", "203.0.113.9")
		m.near.hub.NetworkChanged()
		time.Sleep(40 * time.Second)
		m.near.wants(m.far.in6())
		time.Sleep(10 * time.Second)
		synctest.Wait()
		if len(m.sent()) == 0 {
			t.Fatal("no exchange was opened")
		}
		for _, n := range m.nodes {
			if public, crossed := n.public(), m.crossings(n); public != 0 || crossed != 0 {
				t.Errorf("%s counts %d attempts at a public address and sent %d datagrams there", n.id, public, crossed)
			}
		}
	})(t)
}

// the public address an attempt goes to is one the reconciler keeps out of the mesh's routes from the first datagram there to the end of the attempt, and it is woken for both
// a session keeps its address there by what it sends to
func TestPublicAddressIsOneOfTheUnderlayWhileItIsDialed(t *testing.T) {
	for name, lost := range map[string]bool{"the dial fails": true, "the dial leads to a session": false} {
		t.Run(name, bubble.Run(func(t *testing.T) {
			m := newNATMesh(t)
			var dialed, bare int
			m.within(func() {
				m.lose = func(message exchangeMessage) bool {
					if message.link && (message.kind == ike.IKE_SA_INIT || message.kind == ike.IKE_AUTH) {
						dialed++
						if !slices.Contains(message.by.Underlay(), message.to) {
							bare++
						}
					}
					return lost && message.link
				}
			})
			var woken [2]atomic.Int64
			for i, n := range m.nodes {
				n.SetReconciler(Reconciler{Endpoints: func() { woken[i].Add(1) }})
			}
			held := func() (held [2]bool) {
				for i, n := range m.nodes {
					held[i] = slices.Contains(n.Underlay(), m.outer(m.nodes[1-i]).Addr())
				}
				return held
			}
			m.runs(t)
			if held() != [2]bool{} {
				t.Fatal("an address is held ahead of any attempt")
			}
			m.near.wants(m.far.in6())
			if lost {
				if now := held(); now != [2]bool{true, true} || woken[0].Load() == 0 || woken[1].Load() == 0 {
					t.Errorf("while the dial goes on the two ends hold the address %v and were woken %d and %d times", now, woken[0].Load(), woken[1].Load())
				}
			} else {
				for i, live := range [2]*liveSession{m.near.directWith(m.far.id), m.far.directWith(m.near.id)} {
					if live == nil {
						t.Fatalf("%s has no session", m.nodes[i].id)
					}
					if to := live.session.Mux().Sends().Destination; to != m.outer(m.nodes[1-i]).Addr() {
						t.Errorf("the session of %s sends to %s, want %s", m.nodes[i].id, to, m.outer(m.nodes[1-i]))
					}
				}
			}
			time.Sleep(time.Minute)
			synctest.Wait()
			m.within(func() {
				if dialed == 0 || bare != 0 {
					t.Errorf("%d of %d datagrams of a handshake went to an address the reconciler was not told of", bare, dialed)
				}
			})
			if now := held(); now != [2]bool{} || woken[0].Load() < 2 || woken[1].Load() < 2 {
				t.Errorf("after the attempt the two ends hold the address %v and were woken %d and %d times", now, woken[0].Load(), woken[1].Load())
			}
		}))
	}
}

// a host that refuses what goes to a public address until a pass has cut that address out, as darwin does under a mesh route to it, gets its session once the pass came
// where no pass comes the attempt is a failure at both ends, and nothing left either host
func TestPublicAddressIsDialedAgainUntilAPassCutsItOut(t *testing.T) {
	for name, passes := range map[string]bool{"a pass comes": true, "no pass comes": false} {
		t.Run(name, bubble.Run(func(t *testing.T) {
			m := newNATMesh(t)
			for i, n := range m.nodes {
				inside, outer := netip.MustParseAddr(fmt.Sprintf("192.168.%d.2", i+1)), m.outer(m.nodes[1-i]).Addr()
				m.link.Hold(n.hub)
				n.SetReconciler(Reconciler{Endpoints: func() {
					if !passes {
						return
					}
					time.AfterFunc(300*time.Millisecond, func() {
						if slices.Contains(n.Underlay(), outer) {
							m.link.Hold(n.hub, inside)
						}
					})
				}})
			}
			m.runs(t)
			m.near.wants(m.far.in6())
			time.Sleep(5 * time.Second)
			synctest.Wait()
			if passes {
				paired(t, m.near, m.far)
				return
			}
			for _, n := range m.nodes {
				if public, crossed := n.public(), m.crossings(n); crossed != 0 || n == m.far && public != 1 {
					t.Errorf("%s counts %d attempts at a public address and sent %d datagrams there", n.id, public, crossed)
				}
			}
			if !m.near.failed(t, m.far) || !m.far.failed(t, m.near) {
				t.Error("an end counts no failure")
			}
		}))
	}
}

// an attempt whose public address leads nowhere counts as a failure at both ends, and leaves each packet of the exchange to the ordinary route
func TestPublicAddressThatLeadsNowhereIsAFailure(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		m := newNATMesh(t)
		m.within(func() { m.lose = func(message exchangeMessage) bool { return message.link } })
		m.runs(t)
		m.near.wants(m.far.in6())
		row, _ := m.near.about(t, m.far)
		if len(row.Attempts) != 1 || row.Attempts[0].Stage != control.HandoffLink || row.Attempts[0].Outer != m.outer(m.near) {
			t.Errorf("the view of an attempt under way has %+v, want the outer address %s", row, m.outer(m.near))
		}
		time.Sleep(25 * time.Second)
		synctest.Wait()
		for _, n := range m.nodes {
			n.left(t)
			if registered := n.speaker.registered(); len(registered) != 0 || m.crossings(n) == 0 {
				t.Errorf("%s has %d neighbors of a session that never came, after %d datagrams", n.id, len(registered), m.crossings(n))
			}
		}
		if !m.near.failed(t, m.far) || !m.far.failed(t, m.near) {
			t.Error("an end counts no failure")
		}
	})(t)
}
