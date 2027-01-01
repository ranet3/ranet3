// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/ike"
	"ranet3.com/pkgs/ranet3/internal/bubble"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/transport"
	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

const (
	settled = time.Minute
	// peerAsks is the longest a peer that hears nothing goes before it asks, and unanswered how long its check then takes
	peerAsks, unanswered = 20 * time.Second, 62 * time.Second
	// movedEndsMeet is the peer's first request, the check of the address kept with the one send more, and the wait for a dial
	movedEndsMeet = peerAsks + unanswered + 2*time.Second + defaultReconnectDelay
	// bothGiveUp adds the check of the end that answered, which starts once the other end's session is gone, and the wait for its dial
	bothGiveUp = movedEndsMeet + peerAsks + unanswered + defaultReconnectDelay
	// followedEndsMeet is the check of the address kept, which the other end's first request starts as that end moves
	// and from the last answer on the 10 seconds of silence before the other end asks, its check and the wait for its dial
	followedEndsMeet = unanswered + 2*time.Second + 10*time.Second + unanswered + defaultReconnectDelay
	// longAfter is long enough for a session that would end again to do so
	longAfter = 10 * time.Minute
	// followsWithin is ample for the check of a new address, whose answer comes at once
	followsWithin = time.Second
	// inDoubt is before the check of the address in doubt goes again, and checkedAgain is behind that
	inDoubt, checkedAgain = time.Second, 4 * time.Second
)

// roamingMesh is two whole nodes on one memory network, each reached at an address of its own that a move changes
// every datagram goes to an address, which hands it to the node there now from the address the sender has now, and one to an address nobody has is lost
type roamingMesh struct {
	t       *testing.T
	network *transport.MemoryNetwork
	// alpha is the end whose dial both ends prefer
	alpha, bravo *roamingNode
	document     trustdoc.Document

	mu    sync.Mutex
	hosts map[*transport.MemoryConn]*roamingNode
}

type roamingNode struct {
	*loopbackNode
	hub     *net.UDPAddr
	changes chan kernel.NetworkChange
	at      *transport.MemoryConn
}

func portOf(addr net.Addr) int { return addr.(*net.UDPAddr).Port }

func newRoamingMesh(t *testing.T) *roamingMesh {
	t.Helper()
	m := &roamingMesh{t: t, network: transport.NewMemoryNetwork(), hosts: make(map[*transport.MemoryConn]*roamingNode)}
	first, second := m.address(), m.address()
	nodes, key, document := writeMesh(t, [2]uint16{uint16(portOf(first.LocalAddr())), uint16(portOf(second.LocalAddr()))}, [2]string{"127.0.0.1", "127.0.0.1"})
	m.document = document
	for i, at := range []*transport.MemoryConn{first, second} {
		node := &roamingNode{loopbackNode: nodes[i], changes: make(chan kernel.NetworkChange, 1), at: at}
		node.client = buildTestClient(t, node.cfg, key, document, netstack.NewRoutesOnly(), node.events)
		offSockets(node.client)
		hub, err := m.network.NewHub()
		if err != nil {
			t.Fatal(err)
		}
		node.client.hub, node.client.network = hub, &fakeNetwork{changes: node.changes}
		node.hub = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: portOf(hub.LocalAddr())}
		m.mu.Lock()
		m.hosts[at] = node
		m.mu.Unlock()
		if i == 0 {
			m.alpha = node
		} else {
			m.bravo = node
		}
	}
	return m
}

// start runs both nodes until they have settled on a session alpha dialed
// bravo answers from the start and dials only once that session stands, since alpha would stand down behind one of bravo's that came first
func (m *roamingMesh) start() {
	m.t.Helper()
	quiet := *m.bravo.cfg
	quiet.Dial.To = nil
	setServingConfig(m.bravo.client, &quiet)
	run(m.t, m.alpha.loopbackNode, m.bravo.loopbackNode)
	waitFor(m.t, convergeBudget, "both ends holding the session alpha dialed", func() bool {
		_, ok := m.held()
		return ok
	})
	setServingConfig(m.bravo.client, m.bravo.cfg)
	m.bravo.client.syncPeers()
	time.Sleep(settled)
}

// address is a new address nobody has
func (m *roamingMesh) address() *transport.MemoryConn {
	m.t.Helper()
	conn, err := m.network.ListenUDP(net.IPv4(127, 0, 0, 1))
	if err != nil {
		m.t.Fatal(err)
	}
	carried := make(chan struct{})
	m.t.Cleanup(func() {
		conn.Close()
		<-carried
	})
	go func() {
		defer close(carried)
		buf := make([]byte, 65536)
		for {
			n, from, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			m.mu.Lock()
			sender, receiver := m.alpha, m.hosts[conn]
			if from.Port != sender.hub.Port {
				sender = m.bravo
			}
			source := sender.at
			m.mu.Unlock()
			if receiver != nil {
				_, _ = source.WriteToUDP(buf[:n], receiver.hub)
			}
		}
	}()
	return conn
}

// move gives each of nodes a new address, all in one step, and then has their watches see that
// a node told ahead of the other's step can still reach it at its old address, as where one move follows the other
func (m *roamingMesh) move(nodes ...*roamingNode) {
	to := make([]*transport.MemoryConn, len(nodes))
	for i := range nodes {
		to[i] = m.address()
	}
	m.mu.Lock()
	for i, node := range nodes {
		delete(m.hosts, node.at)
		node.at = to[i]
		m.hosts[to[i]] = node
	}
	m.mu.Unlock()
	for _, node := range nodes {
		node.changes <- defaultMove()
	}
}

// followed waits until node sends its session to the address the other end is at
func (m *roamingMesh) followed(node, other *roamingNode) {
	m.t.Helper()
	at := other.at.LocalAddr().String()
	waitFor(m.t, followsWithin, node.name+" following its peer to "+at, func() bool {
		return slices.ContainsFunc(recorded(node.events, "ike.endpoint.moved"), func(moved control.Event) bool { return moved.Attrs["endpoint"] == at })
	})
}

// name has node dial the other end at the address of at
func (m *roamingMesh) name(node *roamingNode, at *transport.MemoryConn) {
	document := m.document
	document.Nodes = slices.Clone(document.Nodes)
	for i := range document.Nodes {
		if document.Nodes[i].Name != "example/"+node.name {
			document.Nodes[i].Endpoints = slices.Clone(document.Nodes[i].Endpoints)
			document.Nodes[i].Endpoints[0].Port = uint32(portOf(at.LocalAddr()))
		}
	}
	setServingIndex(node.client, trust(m.t, document))
}

// held is the Child SA of the one session both ends hold, and false where they hold none or not the same one
func (m *roamingMesh) held() (uint32, bool) {
	a, b := m.alpha.client.sessions.snapshot(), m.bravo.client.sessions.snapshot()
	if len(a) != 1 || len(b) != 1 {
		return 0, false
	}
	near, far := a[0].session.Child(), b[0].session.Child()
	return near.LocalSPI, near.LocalSPI == far.RemoteSPI && near.RemoteSPI == far.LocalSPI
}

func (m *roamingMesh) count(kind string) int {
	return len(recorded(m.alpha.events, kind)) + len(recorded(m.bravo.events, kind))
}

// alpha dialed the session both ends hold, so bravo is the peer it stays with
// the ends move, and then both, one or neither names an address in its trust document that reaches the other
// one session comes back wherever a dial reaches, each end dials no sooner than its reconnect delay allows on the way, and the session stays
// where none reaches, both ends give the session up, and one comes back once an end names the other's address
// each case runs in a process of its own, since netstack pools its batches for the whole process and a batch's channel belongs to the bubble that made it
func TestEndsThatMovedMeetInOneSession(t *testing.T) {
	bravoMoves := func(m *roamingMesh) { m.move(m.bravo) }
	bothMove := func(m *roamingMesh) { m.move(m.alpha, m.bravo) }
	for _, test := range []struct {
		name                       string
		move                       func(m *roamingMesh)
		alphaReaches, bravoReaches bool
		within                     time.Duration
	}{
		{"the end that answered moves, and both reach the other", bravoMoves, true, true, movedEndsMeet},
		{"the end that answered moves, and it alone reaches the other", bravoMoves, false, true, bothGiveUp},
		{"the end that answered moves, and neither reaches the other", bravoMoves, false, false, bothGiveUp},
		{"the end that dialed moves, and both reach the other", func(m *roamingMesh) {
			m.move(m.alpha)
			m.followed(m.bravo, m.alpha)
		}, true, true, 0},
		{"both move at once, and both reach the other", bothMove, true, true, movedEndsMeet},
		{"both move at once, and the end that dialed alone reaches the other", bothMove, true, false, movedEndsMeet},
		{"both move at once, and the end that answered alone reaches the other", bothMove, false, true, movedEndsMeet},
		{"both move at once, and neither reaches the other", bothMove, false, false, bothGiveUp},
		// alpha answers bravo until its own check fails, and bravo asks for the last time after that
		{"the end that answered moves once it followed the other, and it alone reaches the other", func(m *roamingMesh) {
			m.move(m.alpha)
			m.followed(m.bravo, m.alpha)
			m.move(m.bravo)
		}, false, true, followedEndsMeet},
		{"the end that dialed moves as it asks at the other's old address", func(m *roamingMesh) {
			m.move(m.bravo)
			time.Sleep(unanswered / 2)
			m.move(m.alpha)
		}, true, true, movedEndsMeet},
		{"the end that answered moves after the other", func(m *roamingMesh) {
			m.move(m.alpha)
			time.Sleep(settled)
			m.move(m.bravo)
		}, true, true, movedEndsMeet},
	} {
		meet := bubble.Run(func(t *testing.T) {
			m := newRoamingMesh(t)
			nobody := m.address()
			m.start()
			first, ok := m.held()
			if !ok {
				t.Fatal("the ends hold no session in common before a move")
			}
			if live := m.alpha.client.sessions.snapshot()[0]; !live.dialed || live.session.NAT() == ike.NATNone {
				t.Fatalf("alpha dialed the session %v with NAT %s, so this proves nothing", live.dialed, live.session.NAT())
			}

			m.name(m.alpha, nobody)
			m.name(m.bravo, nobody)
			test.move(m)
			if test.alphaReaches {
				m.name(m.alpha, m.bravo.at)
			}
			if test.bravoReaches {
				m.name(m.bravo, m.alpha.at)
			}
			time.Sleep(test.within)
			if !test.alphaReaches && !test.bravoReaches {
				if a, b := m.alpha.client.sessions.paths(), m.bravo.client.sessions.paths(); len(a) != 0 || len(b) != 0 {
					t.Fatalf("%s after the move the ends hold the sessions %v and %v, want none", test.within, a, b)
				}
				m.name(m.alpha, m.bravo.at)
				time.Sleep(movedEndsMeet)
			}
			found, ok := m.held()
			if !ok {
				t.Fatalf("%s after the move the ends hold the sessions %v and %v, want one in common", test.within, m.alpha.client.sessions.paths(), m.bravo.client.sessions.paths())
			}
			if moved := found != first; moved != (test.within != 0) {
				t.Errorf("the ends hold a new session %v, want %v", moved, test.within != 0)
			}
			established := m.count("ike.session.established")
			time.Sleep(longAfter)
			if again, ok := m.held(); !ok || again != found || m.count("ike.session.established") != established {
				t.Errorf("the session the ends met in did not stay")
			}
			for _, node := range []*roamingNode{m.alpha, m.bravo} {
				node.dialsApart(t)
			}
		})
		t.Run(test.name, func(t *testing.T) {
			if inOwnProcess(t) {
				meet(t)
			}
		})
	}
}

// the node that dialed shows the doubt in its sessions and in debug nat while the other's old address reaches nobody, and neither once it reaches the other again
func TestSessionsShowAnOpenDoubt(t *testing.T) {
	if !inOwnProcess(t) {
		return
	}
	bubble.Run(func(t *testing.T) {
		m := newRoamingMesh(t)
		m.start()
		shown := func(node *roamingNode) *control.EndpointDoubt {
			t.Helper()
			sessions := node.client.Sessions()
			asked, err := node.client.DebugNAT(t.Context(), "", true)
			if err != nil || len(sessions) != 1 || len(asked) != 1 {
				t.Fatalf("%s shows %d sessions and %d in debug nat, %v, want one in each", node.name, len(sessions), len(asked), err)
			}
			if a, b := sessions[0].Doubt, asked[0].Doubt; (a == nil) != (b == nil) || a != nil && *a != *b {
				t.Errorf("%s shows the doubt %+v in its sessions and %+v in debug nat", node.name, a, b)
			}
			return sessions[0].Doubt
		}
		if got := shown(m.alpha); got != nil {
			t.Fatalf("alpha shows the doubt %+v before a move", got)
		}

		old := m.bravo.at
		m.move(m.bravo)
		time.Sleep(inDoubt)
		from := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(portOf(m.bravo.at.LocalAddr())))
		if got := shown(m.alpha); got == nil || got.From != from || got.Age != control.Duration(inDoubt) {
			t.Errorf("%s after bravo moved to %s alpha shows the doubt %+v", inDoubt, from, got)
		}
		if got := shown(m.bravo); got != nil {
			t.Errorf("bravo, which follows, shows the doubt %+v", got)
		}
		// a move publishes the new endpoint before it ends the doubt, and here the endpoint alone changes, as a view between the two finds it
		mux := m.alpha.client.sessions.snapshot()[0].session.Mux()
		kept := mux.Endpoint()
		if !mux.AdoptEndpoint(m.bravo.client.sessions.snapshot()[0].session.Mux().Endpoint()) {
			t.Fatal("alpha's endpoint did not change, so this proves nothing")
		}
		if got := m.alpha.client.Sessions()[0]; got.Doubt == nil || got.Remote != kept.AddrPort().String() {
			t.Errorf("alpha shows the doubt %+v beside %s, want one beside %s, which it is about", got.Doubt, got.Remote, kept.AddrPort())
		}
		mux.AdoptEndpoint(kept)

		m.mu.Lock()
		m.hosts[old] = m.bravo
		m.mu.Unlock()
		waitFor(t, checkedAgain, "alpha's doubt to end once bravo answers at its old address", func() bool {
			sessions := m.alpha.client.Sessions()
			return len(sessions) == 1 && sessions[0].Doubt == nil
		})
		if got := shown(m.alpha); got != nil {
			t.Errorf("alpha shows the doubt %+v after bravo answered at its old address", got)
		}
	})(t)
}

// dialsApart checks that each dial of node's came its reconnect delay after the one before and after the end of a session it dialed, or at a wake
func (n *roamingNode) dialsApart(t *testing.T) {
	t.Helper()
	dials, wakes := recorded(n.events, "dial.attempt"), recorded(n.events, "dial.woken")
	ends := slices.DeleteFunc(recorded(n.events, "ike.session.ended"), func(ended control.Event) bool { return ended.Attrs["role"] != "initiator" })
	for i, dial := range dials {
		woken := slices.ContainsFunc(wakes, func(wake control.Event) bool { return wake.At.Equal(dial.At) })
		for _, before := range slices.Concat(ends, dials[:i]) {
			if apart := dial.At.Sub(before.At); apart >= 0 && apart < defaultReconnectDelay && !woken {
				t.Errorf("%s dialed %s after its %s, want %s", n.name, apart, before.Kind, defaultReconnectDelay)
			}
		}
	}
}
