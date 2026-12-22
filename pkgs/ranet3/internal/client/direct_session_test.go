// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"errors"
	"fmt"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/internal/babel"
	"ranet3.com/pkgs/ranet3/internal/bubble"
	"ranet3.com/pkgs/ranet3/internal/handoff"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/transport"
)

// directPair is a mesh of two nodes with a direct session the one at asking asked the other for
func directPair(t *testing.T, asking int) (m *directMesh, near, far *directNode) {
	t.Helper()
	m = newDirectMesh(t, nodeSpecs(2)...)
	near, far = m.nodes[asking], m.nodes[1-asking]
	m.runs(t)
	near.wants(far.in6())
	paired(t, near, far)
	return m, near, far
}

// a session that brought no route 20 seconds after its registration is over at both ends, whichever of them misses the route, and each counts a failure
func TestSessionWithoutARouteEnds(t *testing.T) {
	for name, routeless := range map[string][]int{"neither end misses one": nil, "the end that asked": {0}, "the end that answered": {1}, "both ends": {0, 1}} {
		t.Run(name, bubble.Run(func(t *testing.T) {
			start := time.Now()
			m, near, far := directPair(t, 0)
			for _, n := range routeless {
				m.nodes[n].speaker.withdraws()
			}
			for _, n := range m.nodes {
				if hello := n.speaker.registered()[0].hello; hello != 2*time.Second {
					t.Errorf("%s has a Hello interval of %s on the session", n.id, hello)
				}
			}
			after(start, 19900*time.Millisecond)
			paired(t, near, far)
			after(start, 20*time.Second)
			stays := routeless == nil
			for i, n := range m.nodes {
				if held := n.directWith(m.nodes[1-i].id) != nil; held != stays || len(n.speaker.neighbors()) != map[bool]int{true: 1}[stays] {
					t.Errorf("%s holds the session: %t, want %t", n.id, held, stays)
				}
			}
			for i, n := range m.nodes {
				if failed := n.failed(t, m.nodes[1-i]); failed == stays {
					t.Errorf("%s counts a failure: %t", n.id, failed)
				}
			}
		}))
	}
}

// a session whose registration is held back is no neighbor and carries nothing, and one held back for a minute ends without a failure
func TestRegistrationWaitsForWhatHoldsItBack(t *testing.T) {
	for name, test := range map[string]struct {
		held time.Duration
		ends bool
	}{"for 56 seconds": {held: 56 * time.Second}, "for more than a minute": {held: 61 * time.Second, ends: true}} {
		t.Run(name, bubble.Run(func(t *testing.T) {
			m, start := newDirectMesh(t, nodeSpecs(2)...), time.Now()
			near, far := m.nodes[0], m.nodes[1]
			for i, n := range m.nodes {
				n.direct.holds = func(node identity.Identity) bool {
					if node != m.nodes[1-i].id {
						t.Errorf("%s asks for %s", n.id, node)
					}
					return time.Since(start) < test.held
				}
				n.speaker.withdraws()
			}
			m.runs(t)
			near.wants(far.in6())
			after(start, test.held-500*time.Millisecond)
			for _, n := range m.nodes {
				if len(n.speaker.registered()) != 0 {
					t.Errorf("%s registered the session", n.id)
				}
			}
			if test.ends {
				after(start, test.held)
			} else {
				after(start, test.held)
				paired(t, near, far)
				for _, n := range m.nodes {
					if len(n.speaker.neighbors()) != 1 || n.speaker.registered()[0].hello != 2*time.Second {
						t.Errorf("%s has no neighbor once nothing holds it back", n.id)
					}
				}
				// the wait for a route begins there
				after(start, test.held+19900*time.Millisecond)
				paired(t, near, far)
				after(start, test.held+20*time.Second)
			}
			for i, n := range m.nodes {
				if n.directWith(m.nodes[1-i].id) != nil {
					t.Errorf("%s still holds the session", n.id)
				}
				if failed := n.failed(t, m.nodes[1-i]); failed == test.ends {
					t.Errorf("%s counts a failure: %t", n.id, failed)
				}
			}
		}))
	}
}

// restarts has the node forget its direct sessions and attempts and tell nobody, as a process that is killed and started again
func (n *directNode) restarts() {
	n.sessions.mu.Lock()
	var muxes []*transport.Mux
	for _, live := range n.sessions.live {
		if live.direct != nil {
			muxes = append(muxes, live.session.Mux())
			n.direct.ended(live, handoff.Dropped)
		}
	}
	n.direct.table, n.direct.limit = handoff.NewTable(n.id), handoff.Limit{}
	n.sessions.mu.Unlock()
	for _, mux := range muxes {
		_ = mux.Close()
	}
	synctest.Wait()
}

// the end of a session by its peer says nothing of the link while this end still waits to register it
func TestEndAheadOfTheRegistrationIsNoFailure(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		m, start := newDirectMesh(t, nodeSpecs(2)...), time.Now()
		near, far := m.nodes[0], m.nodes[1]
		near.direct.holds = func(identity.Identity) bool { return true }
		m.runs(t)
		near.wants(far.in6())
		after(start, 20*time.Second)
		if near.directWith(far.id) != nil || far.directWith(near.id) != nil {
			t.Fatal("the session outlives its peer's wait for a route")
		}
		if near.failed(t, far) || !far.failed(t, near) {
			t.Error("the end that waited counts a failure, or the one that had no route counts none")
		}
	})(t)
}

// the newest session of two nodes stays, whichever end asked for it and whichever has the lower name, and the end that did not restart learns of it by that session
func TestNewerDirectSessionReplacesTheOlder(t *testing.T) {
	for asking, name := range []string{"the lower name asked", "the higher name asked"} {
		for _, again := range []bool{true, false} {
			for _, wait := range []time.Duration{5 * time.Second, 30 * time.Second} {
				t.Run(fmt.Sprintf("%s and restarts %t, after %s", name, again, wait), bubble.Run(func(t *testing.T) {
					start := time.Now()
					_, restarted, other := directPair(t, asking)
					if !again {
						restarted, other = other, restarted
					}
					old := other.directWith(restarted.id)
					after(start, wait)
					restarted.restarts()
					restarted.keepsWanting(t, other.in6())
					if again && wait < 10*time.Second {
						// the end that answered keeps the place of the exchange for ten seconds, so the first question draws busy
						if restarted.directWith(other.id) != nil {
							t.Fatal("the restarted end has a session while the other one keeps the place")
						}
						after(start, wait+64*time.Second)
					}
					_, live := paired(t, restarted, other)
					// nobody answers the Delete of the older one
					time.Sleep(2 * time.Second)
					synctest.Wait()
					if live == old || !old.session.Mux().IsClosed() {
						t.Error("the older session stays")
					}
					handles := other.speaker.registered()
					if len(handles) != 2 || !handles[0].closed || handles[1].closed || len(other.speaker.neighbors()) != 1 {
						t.Errorf("the end that did not restart made %d registrations, want the second one alone to hold", len(handles))
					}
					if other.failed(t, restarted) {
						t.Error("the replacement counts as a failure")
					}
				}))
			}
		}
	}
}

// the close of an older session waits two seconds for a peer that restarted, and neither the exchange of the newer one nor its wait for a route waits for that
func TestNewerSessionWaitsForNoCloseOfTheOlder(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		start := time.Now()
		_, near, far := directPair(t, 0)
		after(start, 30*time.Second)
		near.restarts()
		far.speaker.withdraws()
		near.wants(far.in6())
		after(start, 30500*time.Millisecond)
		paired(t, near, far)
		far.left(t)
		after(start, 49900*time.Millisecond)
		paired(t, near, far)
		after(start, 50*time.Second)
		if far.directWith(near.id) != nil {
			t.Error("the session outlives the 20 seconds after its registration")
		}
	})(t)
}

// a session that lost its path before it was registered leaves the neighbor to the one that took it
func TestReplacedSessionRegistersNoMore(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		m, start := newDirectMesh(t, nodeSpecs(2)...), time.Now()
		near, far := m.nodes[0], m.nodes[1]
		held := true
		far.direct.holds = func(identity.Identity) bool { return held }
		m.runs(t)
		near.wants(far.in6())
		// ahead of the other end's wait for a route
		after(start, 15*time.Second)
		near.restarts()
		near.wants(far.in6())
		_, live := paired(t, near, far)
		far.sessions.mu.Lock()
		held = false
		far.sessions.mu.Unlock()
		after(start, 30*time.Second)
		if len(far.speaker.registered()) != 1 || far.speaker.registered()[0].peer != live.direct.peer {
			t.Errorf("%d sessions were registered, want the newest alone", len(far.speaker.registered()))
		}
	})(t)
}

// a session lasts while payload goes in either direction at least once in ten minutes
func TestIdleSessionEnds(t *testing.T) {
	for name, test := range map[string]struct {
		every  time.Duration
		by     []int
		stays  bool
		failed bool
	}{
		"every 5 minutes": {every: 5 * time.Minute, by: []int{0, 1}, stays: true},
		"every 9 minutes by the end that asked alone":   {every: 9 * time.Minute, by: []int{0}, stays: true},
		"every 9 minutes by the end that answered only": {every: 9 * time.Minute, by: []int{1}, stays: true},
		"every 12 minutes": {every: 12 * time.Minute, by: []int{0, 1}},
		"never":            {every: 12 * time.Minute, failed: true},
	} {
		t.Run(name, bubble.Run(func(t *testing.T) {
			start := time.Now()
			m, near, far := directPair(t, 0)
			at, _ := paired(t, near, far)
			ended := time.Duration(0)
			// the first flow begins with the session
			for passed := time.Duration(0); passed < time.Hour && ended == 0; passed += test.every {
				for _, i := range test.by {
					from, to := m.nodes[i], m.nodes[1-i]
					from.sent.Store(true)
					if live := to.directWith(from.id); live != nil {
						live.direct.received.Store(true)
					}
				}
				for range test.every / (10 * time.Second) {
					time.Sleep(10 * time.Second)
					synctest.Wait()
					if ended == 0 && near.directWith(far.id) != at {
						ended = time.Since(start)
					}
				}
			}
			if stays := ended == 0; stays != test.stays {
				t.Fatalf("the session ended after %s, want it to stay: %t", ended, test.stays)
			}
			if test.stays {
				return
			}
			// each of them has its last payload at the start
			if ended < 10*time.Minute || ended > 11*time.Minute {
				t.Errorf("the session ended %s after the last payload, want 10 to 11 minutes", ended)
			}
			for i, n := range m.nodes {
				if n.directWith(m.nodes[1-i].id) != nil {
					t.Errorf("%s still holds the session", n.id)
				}
				if failed := n.failed(t, m.nodes[1-i]); failed != test.failed {
					t.Errorf("%s counts a failure: %t, want %t", n.id, failed, test.failed)
				}
			}
		}))
	}
}

// receivesAt has c hold a direct session with example/peer that is no neighbor yet, and returns it with what its peer seals
func receivesAt(t *testing.T, c *Client) (*liveSession, *ecnSession) {
	t.Helper()
	d := newDirectOf(t, c)
	c.sessions.direct = d
	path := "example/peer@"
	peer := netstack.NewPeer(path, func(int) (netstack.BatchSealer, error) { return nil, errors.New("this peer sends nothing") }, func([][]byte) error { return nil }, nil)
	t.Cleanup(peer.Close)
	live := &liveSession{peer: identity.MustParse("example/peer:0"), direct: &directSession{peer: peer}}
	c.sessions.live[path], d.peers[peer] = live, live.direct
	child := tunnelChild(1)
	session := &ecnSession{tunnel: &tunnel{replayWindow: 4096}, remote: remoteSA(t, child)}
	session.emit = c.inboundEmit(path, func() {}, session.tunnel, peer)
	if err := session.tunnel.install(child); err != nil {
		t.Fatal(err)
	}
	return live, session
}

// what the mesh would get from a direct session is dropped and counted until its peer is a neighbor, and again once a document forbids it, and all else goes on
func TestPayloadNeedsARegistration(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		own, from := netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2")
		c, written := ecnNode(t), &routeTun{}
		c.Mesh = netstack.NewOnDevice(written)
		t.Cleanup(c.Mesh.Close)
		c.Mesh.Routes.Set(netip.Prefix{}, netip.PrefixFrom(own, own.BitLen()), netstack.Local)
		setServingIndex(c, signedIndex(t, signedRecord(t, c.config().Node, signersOf(1), []string{own.String()}, bothFamilies()...)))
		live, session := receivesAt(t, c)
		d := c.sessions.direct
		exchanges := d.ipv6.Listen()
		batch := [][]byte{udpPacket(from, own, 9, 9, []byte("payload")), udpPacket(from, own, transport.OverlayPort, transport.OverlayPort, unclaimedInit())}
		dropped := 0
		for _, state := range []struct {
			name    string
			change  func()
			carries bool
		}{
			{"ahead of the registration", func() {}, false},
			{"registered", func() { d.register(live) }, true},
			{"forbidden", func() { d.revokes(live) }, false},
		} {
			c.sessions.mu.Lock()
			state.change()
			c.sessions.mu.Unlock()
			session.receive(t, batch, nil)
			synctest.Wait()
			if !state.carries {
				dropped++
			}
			if got := len(written.taken()); (got == 1) != state.carries || live.direct.received.Swap(false) != state.carries || c.inboundDropCauses().Other != uint64(dropped) {
				t.Errorf("%s: the tun got %d packets, and %d were dropped so far, want it to carry: %t", state.name, got, c.inboundDropCauses().Other, state.carries)
			}
			select {
			case <-exchanges:
			default:
				t.Errorf("%s: the exchange got nothing", state.name)
			}
		}
	})(t)
}

// a node that carries transit relays no packet its peer sent over a direct session
func TestDirectSessionsRelayNothing(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		from, other := netip.MustParseAddr("2001:db8::2"), netip.MustParseAddr("2001:db8::9")
		c := ecnNode(t)
		c.Mesh = netstack.NewOnDevice(&routeTun{})
		t.Cleanup(c.Mesh.Close)
		c.Mesh.SetTransit(true)
		live, session := receivesAt(t, c)
		c.Mesh.Routes.Set(netip.Prefix{}, netip.PrefixFrom(other, other.BitLen()), live.direct.peer)
		c.sessions.mu.Lock()
		c.sessions.direct.register(live)
		c.sessions.mu.Unlock()
		session.receive(t, [][]byte{udpPacket(from, other, 9, 9, []byte("payload"))}, nil)
		if got := c.Mesh.TransitCounters(); got != (netstack.TransitCounters{Refused: 1}) {
			t.Errorf("the mesh counted %+v, want the packet refused", got)
		}
	})(t)
}

// a packet the mesh gets marks a direct session as used, and neither Babel's nor an exchange's does
func TestPayloadAloneMarksASession(t *testing.T) {
	own, from := netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2")
	data := udpPacket(from, own, 9, 9, []byte("payload"))
	exchange := udpPacket(from, own, transport.OverlayPort, transport.OverlayPort, unclaimedInit())
	speaker := udpPacket(netip.MustParseAddr("fe80::2"), netip.MustParseAddr("ff02::1:6"), babel.Port, babel.Port, []byte{42, 2, 0, 0})
	for name, test := range map[string]struct {
		batch [][]byte
		marks bool
	}{
		"payload":                {[][]byte{data}, true},
		"payload among the rest": {[][]byte{speaker, exchange, data, speaker}, true},
		"forwarded":              {[][]byte{udpPacket(from, netip.MustParseAddr("2001:db8::9"), 9, 9, []byte("payload"))}, true},
		"an exchange":            {[][]byte{exchange, exchange}, false},
		"Babel":                  {[][]byte{speaker}, false},
	} {
		t.Run(name, bubble.Run(func(t *testing.T) {
			c := ecnNode(t)
			setServingIndex(c, signedIndex(t, signedRecord(t, c.config().Node, signersOf(1), []string{own.String()}, bothFamilies()...)))
			live, session := receivesAt(t, c)
			live.direct.carries.Store(true)
			session.receive(t, test.batch, nil)
			if marked := live.direct.received.Load(); marked != test.marks {
				t.Errorf("the session is marked: %t, want %t", marked, test.marks)
			}
		}))
	}
}

// a node can hold a direct session with each other node that has a key of its own, and each end of one takes less than the bound here
// the neighbor it is to the speaker is not in that
func TestDirectSessionsHoldBoundedMemory(t *testing.T) {
	// the runtime takes stacks in whole spans, so what one session alone seems to take varies by more than half
	const count, most = 200, 256 << 10
	bubble.Run(func(t *testing.T) {
		m := newDirectMesh(t, nodeSpecs(1+count)...)
		near := m.nodes[0]
		m.runs(t)
		before := heapHeld()
		for _, n := range m.nodes[1:] {
			near.wants(n.in6())
		}
		time.Sleep(22 * time.Second)
		synctest.Wait()
		near.left(t)
		for _, n := range m.nodes[1:] {
			paired(t, near, n)
		}
		m.messages = nil
		// both ends of each are in this process
		each := (heapHeld() - before) / (2 * count)
		t.Logf("%d direct sessions take %d octets each at one end, %d in all there", count, each, each*count)
		if each > most {
			t.Errorf("one takes %d octets, want at most %d", each, most)
		}
	})(t)
}
