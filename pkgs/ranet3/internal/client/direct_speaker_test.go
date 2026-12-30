// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"context"
	"maps"
	"math/rand/v2"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/internal/babel"
	"ranet3.com/pkgs/ranet3/internal/bubble"
	"ranet3.com/pkgs/ranet3/internal/handoff"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

// speaking is bubble.Run for nodes whose speakers send
// a session takes the batch of a packet from a pool of the process, and one made in a bubble has a channel that panics outside of it
// two collections empty the pool ahead of the next test
func speaking(body func(*testing.T)) func(*testing.T) {
	return func(t *testing.T) {
		defer func() { runtime.GC(); runtime.GC() }()
		bubble.Run(body)(t)
	}
}

// speaks has the direct sessions of every node go by its own speaker, which runs until the test ends
// each one originates its addresses, and the relay between them has a speaker as well
func (m *directMesh) speaks(t testing.TB) {
	t.Helper()
	relay, err := babel.New(babel.Config{}, babel.Routes{}, babel.Runtime{}, netstack.NewRoutesOnly())
	if err != nil {
		t.Fatal(err)
	}
	speakers := []*babel.Speaker{relay}
	for _, n := range m.nodes {
		var there *netstack.Peer
		here := n.hold(t, relayPath, func(packets [][]byte) error {
			for _, raw := range packets {
				if !relay.Receive(there, slices.Clone(raw)) {
					m.carry([][]byte{raw})
				}
			}
			return nil
		})
		there = netstack.NewPeer(n.id.String(), func(int) (netstack.BatchSealer, error) {
			return func(raw [][]byte, _ []byte, out [][]byte) ([][]byte, error) { return append(out[:0], raw...), nil }, nil
		}, func(packets [][]byte) error {
			for _, raw := range packets {
				n.Client.speaker.Receive(here, slices.Clone(raw))
			}
			return nil
		}, nil)
		t.Cleanup(there.Close)
		n.originates(n.overlay...)
		n.sessions.mu.Lock()
		n.direct.speaker = babelSpeaker{n.Client.speaker}
		n.direct.setOwners(n.index())
		n.sessions.mu.Unlock()
		t.Cleanup(n.Client.speaker.AddPeer(here, relayNode.At("0")).Close)
		t.Cleanup(relay.AddPeer(there, n.id.At("0")).Close)
		speakers = append(speakers, n.Client.speaker)
	}
	ctx, cancel := context.WithCancel(t.Context())
	var running sync.WaitGroup
	for _, speaker := range speakers {
		running.Go(func() { _ = speaker.Run(ctx) })
	}
	t.Cleanup(func() { cancel(); running.Wait() })
}

// originates has the node hold addresses and announce them, and no others
func (n *directNode) originates(addresses ...string) {
	var assigned []netip.Addr
	var routes []babel.OriginatedRoute
	for _, text := range addresses {
		address := netip.MustParseAddr(text)
		assigned = append(assigned, address)
		routes = append(routes, babel.OriginatedRoute{Destination: netip.PrefixFrom(address, address.BitLen())})
	}
	n.Client.speaker.SetAssigned(assigned)
	n.Client.speaker.SetOriginated(routes)
}

// over is the session the node sends to address by, and nil where it has no route there
func (n *directNode) over(address netip.Addr) *netstack.Peer {
	peer, verdict, _ := n.Mesh.Routes.Resolve(n.in6(), address)
	if verdict != netstack.RoutePeer {
		return nil
	}
	return peer
}

// goes fails the test unless the node sends to address over the session at path
// it goes on after that, since a caller can hold the set's mu
func (n *directNode) goes(t *testing.T, address netip.Addr, path string) {
	t.Helper()
	if peer := n.over(address); peer == nil || peer.ID != path {
		t.Errorf("%s sends to %s over %+v, want %s", n.id, address, peer, path)
	}
}

// meet fails the test unless each of the two nodes sends to the other over the direct session they hold
func meet(t *testing.T, a, b *directNode) {
	t.Helper()
	at, far := paired(t, a, b)
	if a.over(b.in6()) != at.direct.peer || b.over(a.in6()) != far.direct.peer {
		t.Fatalf("beside their direct session %s sends to %s over %v, and that one over %v", a.id, b.id, a.over(b.in6()), b.over(a.in6()))
	}
}

const (
	// speakersMeet is the time after which every speaker of these tests has a route to each address over the transit node
	speakersMeet = 20 * time.Second
	// sessionStarts is the time after which demand has led to a direct session with a route
	sessionStarts = 3 * time.Second
)

// speakingPair is a mesh of two nodes with their own speakers that send to each other over the direct session the first one asked for
func speakingPair(t *testing.T) (m *directMesh, near, far *directNode) {
	t.Helper()
	m = newDirectMesh(t, nodeSpecs(2)...)
	near, far = m.nodes[0], m.nodes[1]
	m.speaks(t)
	m.runs(t)
	time.Sleep(speakersMeet)
	synctest.Wait()
	near.goes(t, far.in6(), relayPath)
	far.goes(t, near.in6(), relayPath)
	near.wants(far.in6())
	time.Sleep(sessionStarts)
	synctest.Wait()
	meet(t, near, far)
	return m, near, far
}

// unplugged is links with every interface down and its addresses in place
func unplugged(links map[string]fakeLink) map[string]fakeLink {
	down := maps.Clone(links)
	for name, link := range down {
		link.flags &^= net.FlagUp
		down[name] = link
	}
	return down
}

// the routes of a direct session go with its link at once, and come back once the link was up for the rest of the hold and the peer answered on it
func TestRoutesOfTheSpeakerFollowTheLink(t *testing.T) {
	speaking(func(t *testing.T) {
		m, near, far := speakingPair(t)
		at, _ := paired(t, near, far)
		// past the look for a route
		time.Sleep(routeWait)
		up, lost := near.links, time.Now()
		m.setLinks(near, unplugged(up))
		near.direct.networkChanged()
		near.goes(t, far.in6(), relayPath)
		after(lost, time.Second)
		m.setLinks(near, up)
		near.direct.networkChanged()
		after(lost, 9900*time.Millisecond)
		near.goes(t, far.in6(), relayPath)
		after(lost, 10100*time.Millisecond)
		meet(t, near, far)
		if near.directWith(far.id) != at {
			t.Error("another session took the place of the one whose link came back")
		}
		if got := near.Client.speaker.Stats().Handoff; got.Holddowns != 1 || !maps.Equal(got.Signaled, map[string]uint64{"link_down": 1}) {
			t.Errorf("the speaker recorded %+v, want one hold for one loss of the link", got)
		}
	})(t)
}

// a session that ended while its link was down leaves the wait for that link to the next one, whose peer answers on it
func TestNextSessionProvesTheLinkTheLastOneLost(t *testing.T) {
	speaking(func(t *testing.T) {
		m, near, far := speakingPair(t)
		at, _ := paired(t, near, far)
		time.Sleep(routeWait)
		up, lost := near.links, time.Now()
		m.setLinks(near, unplugged(up))
		near.direct.networkChanged()
		near.direct.drop(directPath(far.id, near.id), at, handoff.Dropped)
		after(lost, time.Second)
		if near.directWith(far.id) != nil {
			t.Fatal("the session is still held")
		}
		m.setLinks(near, up)
		near.direct.networkChanged()
		near.keepsWanting(t, far.in6())
		// the hold is over by then, and so is the place of the last exchange
		after(lost, 40*time.Second)
		meet(t, near, far)
		if got := near.Client.speaker.Stats().Handoff; got.Holddowns != 1 || !maps.Equal(got.Signaled, map[string]uint64{"link_down": 1}) {
			t.Errorf("the speaker recorded %+v, want one hold for one loss of the link", got)
		}
	})(t)
}

// an address that comes and goes has the routes of each next session wait longer, though every session on it is a new one
func TestAddressThatComesAndGoesHoldsTheNextSession(t *testing.T) {
	speaking(func(t *testing.T) {
		m, near, far := speakingPair(t)
		near.keepsWanting(t, far.in6())
		up := []map[string]fakeLink{near.links, far.links}
		var at *liveSession
		for turn, hold := range []time.Duration{10 * time.Second, 20 * time.Second, 40 * time.Second} {
			time.Sleep(time.Minute)
			before, _ := paired(t, near, far)
			if before == at {
				t.Fatalf("turn %d: the session is the one of the turn before", turn)
			}
			at = before
			meet(t, near, far)
			lost := time.Now()
			for _, links := range [][]map[string]fakeLink{{nil, nil}, up} {
				for i, n := range m.nodes {
					m.setLinks(n, links[i])
					n.direct.networkChanged()
				}
				time.Sleep(time.Second)
				synctest.Wait()
			}
			after(lost, hold-100*time.Millisecond)
			near.goes(t, far.in6(), relayPath)
			far.goes(t, near.in6(), relayPath)
			if held := near.directWith(far.id) != nil; !held && hold > 30*time.Second {
				t.Errorf("turn %d: no session came within the hold", turn)
			}
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		meet(t, near, far)
		for _, n := range m.nodes {
			if got := n.Client.speaker.Stats().Handoff; got.Holddowns != 3 || !maps.Equal(got.Signaled, map[string]uint64{"address_removed": 3}) {
				t.Errorf("the speaker of %s recorded %+v, want a hold for each loss of the address", n.id, got)
			}
		}
	})(t)
}

// a link that goes down as its session begins starts a hold at the end that has the session by then, and the other end takes none over it
func TestLinkLostAsItsSessionBegins(t *testing.T) {
	for which, name := range []string{"ahead of the registration", "after the registration"} {
		t.Run(name, speaking(func(t *testing.T) {
			specs := nodeSpecs(2)
			for i := range specs {
				specs[i].link = specs[i].link[1:]
			}
			m := newDirectMesh(t, specs...)
			m.wire(t)
			near, far, moves := m.nodes[0], m.nodes[1], m.nodes[which]
			m.speaks(t)
			var last func()
			m.within(func() {
				m.queue = func(message exchangeMessage, arrives func()) {
					if last == nil && directSteps[stepLinkProved].is(message, near) {
						last = arrives
						return
					}
					arrives()
				}
			})
			m.runs(t)
			time.Sleep(speakersMeet)
			synctest.Wait()
			near.wants(far.in6())
			if last == nil || near.directWith(far.id) != nil || far.directWith(near.id) == nil {
				t.Fatal("the end that asked waits for no last answer")
			}
			up, lost := moves.links, time.Now()
			for _, links := range []map[string]fakeLink{unplugged(up), up} {
				m.setLinks(moves, links)
				moves.direct.networkChanged()
			}
			last()
			synctest.Wait()
			signaled, holds := map[string]uint64{}, uint64(0)
			if which == 0 {
				if near.directWith(far.id) != nil {
					t.Error("the end that lost the link took the session")
				}
				// the change has the node asked again once the place of the last exchange is gone
				after(lost, 25*time.Second)
			} else {
				signaled, holds = map[string]uint64{"link_down": 1}, 1
				after(lost, 9900*time.Millisecond)
				moves.goes(t, near.in6(), relayPath)
				after(lost, 10100*time.Millisecond)
			}
			meet(t, near, far)
			if got := moves.Client.speaker.Stats().Handoff; got.Holddowns != holds || !maps.Equal(got.Signaled, signaled) {
				t.Errorf("the speaker recorded %+v, want %d holds for %v", got, holds, signaled)
			}
		}))
	}
}

// a document that forbids a session takes its routes ahead of its publication and holds nothing against the link, so the next session's are in use at once
func TestForbiddenSessionStartsNoHoldOfTheSpeaker(t *testing.T) {
	speaking(func(t *testing.T) {
		m, near, far := speakingPair(t)
		x := signedIndex(t, append(m.records(), signedRecord(t, directThird, far.keys, nil))...)
		near.sessions.publishAndRevoke(x, func() {
			near.goes(t, far.in6(), relayPath)
			setServingIndex(near.Client, x)
		})
		m.sign(m.records()...)
		near.keepsWanting(t, far.in6())
		time.Sleep(25 * time.Second)
		synctest.Wait()
		meet(t, near, far)
		if got := near.Client.speaker.Stats().Handoff; got.Holddowns != 0 || !maps.Equal(got.Signaled, map[string]uint64{"session_forbidden": 1}) {
			t.Errorf("the speaker recorded %+v, want one forbidden session and no hold", got)
		}
	})(t)
}

// a redial of the other end's node closes the direct session alone at both ends, and traffic goes over the transit node until the next packet leads to a new one, which under traffic it does at once
// it starts no hold and ends none, and a redial of every peer closes the session with the transit node as well
func TestRedialClosesTheDirectSessionOfItsNode(t *testing.T) {
	speaking(func(t *testing.T) {
		m, near, far := speakingPair(t)
		direct := directPath(far.id, near.id)
		relayed := func() *liveSession {
			near.sessions.mu.Lock()
			defer near.sessions.mu.Unlock()
			return near.sessions.live[relayPath]
		}
		kept := relayed()
		redials := func() {
			t.Helper()
			at, answered := paired(t, near, far)
			result, err := near.Redial(t.Context(), far.id.String(), false)
			if err != nil || !slices.Equal(result.Acted, []string{direct}) {
				t.Fatalf("the redial acted on %v with %v, want %s", result.Acted, err, direct)
			}
			synctest.Wait()
			if near.directWith(far.id) == at || far.directWith(near.id) == answered || !at.session.Mux().IsClosed() || !answered.session.Mux().IsClosed() {
				t.Fatal("an end still holds the direct session")
			}
			if kept == nil || relayed() != kept {
				t.Error("the session with the transit node is another one")
			}
			near.goes(t, far.in6(), relayPath)
		}
		// past the place the other end keeps for the last exchange
		time.Sleep(time.Minute)
		redials()
		if near.directWith(far.id) != nil || far.directWith(near.id) != nil {
			t.Fatal("an end holds another direct session without traffic")
		}
		far.goes(t, near.in6(), relayPath)
		near.keepsWanting(t, far.in6())
		time.Sleep(sessionStarts)
		synctest.Wait()
		meet(t, near, far)
		time.Sleep(time.Minute)
		up, lost := near.links, time.Now()
		for _, links := range []map[string]fakeLink{unplugged(up), up} {
			m.setLinks(near, links)
			near.direct.networkChanged()
		}
		redials()
		after(lost, 9900*time.Millisecond)
		if near.directWith(far.id) == nil {
			t.Error("no session came within the hold")
		}
		near.goes(t, far.in6(), relayPath)
		after(lost, 10100*time.Millisecond)
		meet(t, near, far)
		if got := near.Client.speaker.Stats().Handoff; got.Holddowns != 1 || !maps.Equal(got.Signaled, map[string]uint64{"link_down": 1}) {
			t.Errorf("the speaker recorded %+v, want the hold of the link alone", got)
		}
		for n, cause := range map[*directNode]string{near: "dropped", far: "unused"} {
			if _, causes, _ := n.counted(t); !maps.Equal(causes, map[string]int{cause: 2}) {
				t.Errorf("%s counts the ends %v, want 2 as %s", n.id, causes, cause)
			}
		}
		result, err := near.Redial(t.Context(), "", true)
		if err != nil || !slices.Equal(result.Acted, []string{direct, relayPath}) || relayed() != nil {
			t.Errorf("the redial of every peer acted on %v with %v, want both sessions", result.Acted, err)
		}
	})(t)
}

// the look for a route 20 seconds after the registration counts one that the link holds back, and none that the peer took back
func TestSessionStaysForAnOwnedRouteOfTheSpeaker(t *testing.T) {
	for name, test := range map[string]struct {
		change func(m *directMesh, near, far *directNode)
		stays  bool
	}{
		"in use": {func(*directMesh, *directNode, *directNode) {}, true},
		"held back": {func(m *directMesh, near, _ *directNode) {
			m.setLinks(near, unplugged(near.links))
			near.direct.networkChanged()
		}, true},
		"taken back": {func(_ *directMesh, _, far *directNode) { far.originates() }, false},
	} {
		t.Run(name, speaking(func(t *testing.T) {
			m, near, far := speakingPair(t)
			at, _ := paired(t, near, far)
			test.change(m, near, far)
			// speakingPair is 3 seconds past the registration
			time.Sleep(routeWait - 4*time.Second)
			synctest.Wait()
			if near.directWith(far.id) != at {
				t.Fatal("the session ended ahead of the look for a route")
			}
			time.Sleep(2 * time.Second)
			synctest.Wait()
			if stays := near.directWith(far.id) == at; stays != test.stays {
				t.Errorf("the session stays: %t, want %t", stays, test.stays)
			}
		}))
	}
}

// at no moment is a direct session the way to an address that the document about to be in force gives another node or none, though its peer goes on announcing it
func TestSpeakerRoutesByTheOwnersOfTheNextDocument(t *testing.T) {
	speaking(func(t *testing.T) {
		const moved = "2001:db8::77"
		m, near, far := speakingPair(t)
		address, direct := netip.MustParseAddr(moved), directPath(far.id, near.id)
		owned := func(owner int) *trustdoc.Index {
			records := m.records()
			if owner >= 0 {
				records[owner].Addresses = append(records[owner].Addresses, trustdoc.HostAddress{Address: moved})
			}
			return signedIndex(t, records...)
		}
		far.serves(owned(1))
		far.originates(append(slices.Clone(far.overlay), moved)...)
		near.keepsWanting(t, far.in6())
		way := func() string {
			if peer := near.over(address); peer != nil {
				return peer.ID
			}
			return ""
		}
		for turn, owner := range []int{1, 2, 1, 0, 1, -1} {
			x := owned(owner)
			near.sessions.publishAndRevoke(x, func() {
				if got := way(); got == direct {
					t.Errorf("turn %d: ahead of the publication %s is reached over the direct session", turn, moved)
				}
				near.goes(t, far.in6(), direct)
				setServingIndex(near.Client, x)
			})
			// past the next periodic update of the peer
			time.Sleep(speakersMeet)
			synctest.Wait()
			if got := way() == direct; got != (owner == 1) {
				t.Errorf("turn %d: %s is reached over the direct session: %t", turn, moved, got)
			}
			near.goes(t, far.in6(), direct)
		}
	})(t)
}

// what still reaches the older of two sessions at one path touches nothing of the newer one
func TestReplacedSessionLeavesTheSpeakerAlone(t *testing.T) {
	speaking(func(t *testing.T) {
		_, near, far := speakingPair(t)
		old, _ := paired(t, near, far)
		// the other end keeps the place of the last exchange for a while
		time.Sleep(time.Minute)
		far.restarts()
		far.keepsWanting(t, near.in6())
		time.Sleep(sessionStarts)
		synctest.Wait()
		live, _ := paired(t, near, far)
		if live == old {
			t.Fatal("no newer session came")
		}
		meet(t, near, far)
		near.sessions.mu.Lock()
		near.direct.revokes(old)
		for _, loss := range []babel.LinkLoss{babel.LinkDown, babel.AddressRemoved} {
			old.direct.neighbor.Unselect(loss)
		}
		old.direct.neighbor.MarkLinkUp()
		near.sessions.mu.Unlock()
		meet(t, near, far)
		if old.direct.neighbor.HoldsOwnedRoute() || !live.direct.neighbor.HoldsOwnedRoute() {
			t.Error("the older session has a route, or the newer one has none")
		}
		if got := near.Client.speaker.Stats().Handoff; got.Holddowns != 0 || len(got.Signaled) != 0 {
			t.Errorf("the speaker recorded %+v for a session that was replaced", got)
		}
	})(t)
}

// every direct session with a node has one path, whichever endpoint, family and link it goes by, which bounds what the speaker remembers of that node
func TestDirectSessionsWithANodeShareOnePath(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		m, start := newDirectMesh(t, nodeSpecs(2)...), time.Now()
		near, far := m.nodes[0], m.nodes[1]
		m.setLinks(far, map[string]fakeLink{"lan": link(1, sharedLink, "192.0.2.2/24", "3fff:1::2/64"), "wlan": link(2, sharedLink, "3fff:2::2/64")})
		changes := []map[string]fakeLink{
			{"lan": link(1, sharedLink, "192.0.2.1/24")}, {"lan": link(1, sharedLink, "3fff:1::1/64")}, {"wlan": link(2, sharedLink, "3fff:2::1/64")},
		}
		m.setLinks(near, changes[0])
		m.runs(t)
		near.keepsWanting(t, far.in6())
		for i, links := range changes {
			after(start, time.Duration(i)*time.Minute)
			if i == len(changes)-1 {
				records := m.records()
				records[1] = signedRecord(t, far.id, far.keys, far.overlay, syntheticEndpoint("1", "ip6", nil, uint32(far.port)))
				m.sign(records...)
			}
			m.setLinks(near, links)
			near.direct.networkChanged()
			// a new attempt waits until the place of the last exchange is gone at the other end
			after(start, time.Duration(i)*time.Minute+25*time.Second)
			paired(t, near, far)
		}
		var endpoints []identity.Identity
		for _, handle := range near.speaker.registered() {
			endpoints = append(endpoints, handle.remote)
			if want := directPath(far.id, near.id); handle.peer.ID != want {
				t.Errorf("registered %s, want %s alone", handle.peer.ID, want)
			}
		}
		if want := []identity.Identity{far.id.At("0"), far.id.At("0"), far.id.At("1")}; !slices.Equal(endpoints, want) {
			t.Errorf("registered sessions with %v, want %v", endpoints, want)
		}
	})(t)
}

// sessions come and go while documents and changes of the network reach both nodes at once and everyone reads the speaker, and once that is over the two are back on their link
// both lose their addresses together, since a speaker finds a silent neighbor by the clock of the host, which has the bubble wait for 7 seconds of real time
func TestDirectSessionsComeAndGoWithTheSpeaker(t *testing.T) {
	speaking(func(t *testing.T) {
		m, near, far := speakingPair(t)
		near.keepsWanting(t, far.in6())
		far.keepsWanting(t, near.in6())
		allows := signedIndex(t, m.records()...)
		forbids := signedIndex(t, append(m.records(), signedRecord(t, directThird, far.keys, nil))...)
		plugged := []map[string]fakeLink{near.links, far.links}
		rng := rand.New(rand.NewPCG(20, 1))
		seen := make(map[*liveSession]struct{})
		change := func(links func(i int) map[string]fakeLink, x func() *trustdoc.Index) {
			var under sync.WaitGroup
			for i, n := range m.nodes {
				m.setLinks(n, links(i))
				next := x()
				under.Go(n.direct.networkChanged)
				under.Go(func() { n.serves(next) })
				under.Go(func() {
					n.Client.speaker.Stats()
					n.Client.speaker.RouteDump()
					n.DebugHandoff()
				})
			}
			under.Wait()
		}
		for range 80 {
			gone := rng.IntN(5) == 0
			change(func(i int) map[string]fakeLink {
				switch {
				case gone:
					return nil
				case rng.IntN(4) == 0:
					return unplugged(plugged[i])
				}
				return plugged[i]
			}, func() *trustdoc.Index {
				if rng.IntN(5) == 0 {
					return forbids
				}
				return allows
			})
			time.Sleep(time.Duration(rng.IntN(40)) * time.Second)
			synctest.Wait()
			if live := near.directWith(far.id); live != nil {
				seen[live] = struct{}{}
			}
		}
		if len(seen) < 5 {
			t.Errorf("the two held %d sessions, too few to say anything", len(seen))
		}
		for range 2 {
			change(func(i int) map[string]fakeLink { return plugged[i] }, func() *trustdoc.Index { return allows })
			time.Sleep(time.Minute)
		}
		// past the longest hold
		time.Sleep(3 * time.Minute)
		synctest.Wait()
		meet(t, near, far)
		for _, n := range m.nodes {
			n.left(t)
		}
		t.Logf("%d sessions, %+v", len(seen), near.Client.speaker.Stats().Handoff)
	})(t)
}

// the neighbor a direct session is to the speaker takes less than the bound here beside it, with a route to every host it can bring
func TestDirectNeighborsHoldBoundedMemory(t *testing.T) {
	const neighbors, hosts, most = 200, 64, 64 << 10
	hostOf := func(neighbor, host int) netip.Addr {
		return netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 5: byte(neighbor + 1), 15: byte(host + 1)})
	}
	records := []trustdoc.Node{signedRecord(t, directSelf, nil, []string{"2001:db8:ffff::1"})}
	peers := make([]*netstack.Peer, neighbors)
	for i := range peers {
		var addresses []string
		for host := range hosts {
			addresses = append(addresses, hostOf(i, host).String())
		}
		id := nodeSpec(i + 1).id
		records = append(records, signedRecord(t, id, nil, addresses))
		peers[i] = sinkPeer(t, directPath(id, directSelf))
	}
	index := signedIndex(t, records...)
	speaker, err := babel.New(babel.Config{}, babel.Routes{}, babel.Runtime{}, netstack.NewRoutesOnly())
	if err != nil {
		t.Fatal(err)
	}
	speaker.SetDirectOwners(directSelf, index)
	before := heapHeld()
	for i, peer := range peers {
		id := nodeSpec(i + 1).id
		handle := babelSpeaker{speaker}.AddDirectPeer(peer, id, 0)
		t.Cleanup(handle.Close)
		handle.MarkLinkUp()
		for host := range hosts {
			if !speaker.Receive(peer, babelPacket(babel.EncodeRouterID([8]byte{1, byte(i)}), babel.EncodeUpdate(babel.Update{
				AE: babel.AEIPv6, Plen: 128, Prefix: hostOf(i, host).AsSlice(), Seqno: 1, Interval: 1500,
			}))) {
				t.Fatal("the speaker took no update")
			}
		}
		if !handle.HoldsOwnedRoute() {
			t.Fatal("the neighbor brought no route")
		}
	}
	each := (heapHeld() - before) / neighbors
	t.Logf("%d direct neighbors with %d hosts each take %d octets each", neighbors, hosts, each)
	if each > most {
		t.Errorf("one takes %d octets, want at most %d", each, most)
	}
	runtime.KeepAlive(speaker)
}

// heapHeld is the memory in use on the heap and the stacks once nothing is left to collect
// it is signed, since what an earlier test left can go between two of its readings
func heapHeld() int64 {
	var stats runtime.MemStats
	runtime.GC()
	runtime.GC()
	runtime.ReadMemStats(&stats)
	return int64(stats.HeapAlloc + stats.StackInuse)
}
