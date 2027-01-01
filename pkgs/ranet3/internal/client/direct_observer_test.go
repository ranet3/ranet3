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

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/ike"
	"ranet3.com/pkgs/ranet3/internal/bubble"
	"ranet3.com/pkgs/ranet3/internal/handoff"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/transport"
	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

// vantage is one more peer beyond the NAT of a node of a natMesh, which sees the node at outer
type vantage struct {
	session *ike.Session
	outer   netip.AddrPort
	// late is how long what goes to it is under way, and silent has that get lost, both under the mesh's mu
	late   time.Duration
	silent bool
}

// adds gives n a configured session with one more peer, which n has at address, and which sees n at outside and answers it at inside
// the family of outside is that of the endpoints, since NAT64 has a host reach an IPv4 one at an IPv6 address
func (m *natMesh) adds(t *testing.T, n *directNode, address, outside, inside string) *vantage {
	t.Helper()
	m.added++
	peer, local, family := relayNode.At(fmt.Sprint(1+m.added)), n.id.At("0"), ike.IPv4
	if netip.MustParseAddr(outside).Is6() {
		local, family = n.id.At("1"), ike.IPv6
	}
	hub := m.serves(t, peer, family)
	v := &vantage{}
	var front, door *transport.MemoryConn
	door = m.forwards(t, outside, func(_ uint16, data []byte) {
		m.sends(func() *transport.MemoryConn { return front }, data, func() *net.UDPAddr { return &net.UDPAddr{IP: net.ParseIP(inside), Port: portOf(n.hub)} })
	})
	v.outer = netip.AddrPortFrom(netip.MustParseAddr(outside), uint16(door.LocalAddr().(*net.UDPAddr).Port))
	socket := m.forwards(t, address, func(_ uint16, data []byte) {
		var late time.Duration
		var silent bool
		m.within(func() { late, silent = v.late, v.silent })
		arrives := func() {
			m.sends(func() *transport.MemoryConn { return door }, data, func() *net.UDPAddr { return loopbackOf(hub) })
		}
		switch {
		case silent:
		case late > 0:
			time.AfterFunc(late, arrives)
		default:
			arrives()
		}
	})
	m.within(func() { front = socket })
	v.session = m.dialsPeer(t, n, peer, local, address, socket)
	return v
}

// sees reports whether v told its node where it is
func (v *vantage) sees() bool { _, seen := v.session.SeenState(); return !seen.At.IsZero() }

// dual gives the host of n an address of each family on its link
func (m *natMesh) dual(n *directNode) {
	m.setLinks(n, map[string]fakeLink{"lan": link(1, sharedLink, "192.168.1.2/24", "3fff:1:1::2/64")})
}

// an attempt asks two peers of each family where it is, and none that announced nothing, has no public address or is on a network of the host
func TestAttemptAsksTwoPeersOfEachFamily(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		m := newNATMesh(t)
		m.dual(m.near)
		var usable, left []*vantage
		for i := range 3 {
			usable = append(usable, m.adds(t, m.near, fmt.Sprintf("3fff:9::%d", i+1), "3fff:8::7", "3fff:1:1::2"))
		}
		for i := range 2 {
			usable = append(usable, m.adds(t, m.near, fmt.Sprintf("203.0.113.%d", 251+i), "203.0.113.200", "192.168.1.2"))
		}
		for _, address := range []string{"10.9.9.9", "100.64.9.9", "192.168.1.77", "198.51.100.77"} {
			left = append(left, m.adds(t, m.near, address, "203.0.113.200", "192.168.1.2"))
		}
		// a public address, and one of the network the host is on
		left = append(left, m.adds(t, m.near, "3fff:1:1::77", "3fff:8::7", "3fff:1:1::2"))
		m.mute = true
		left = append(left, m.adds(t, m.near, "203.0.113.240", "203.0.113.200", "192.168.1.2"))
		m.runs(t)
		if observers := m.near.direct.observers(m.near.direct.host()); len(observers) != len(usable)+1 {
			t.Errorf("%d peers count as those that can tell, want %d", len(observers), len(usable)+1)
		}
		m.near.wants(m.far.in6())
		time.Sleep(time.Second)
		synctest.Wait()
		var asked [2]int
		for i, v := range usable {
			if v.sees() {
				asked[i/3]++
			}
		}
		if !m.asked()[0].IsZero() {
			asked[1]++
		}
		if asked != [2]int{2, 2} {
			t.Errorf("the attempt asked %d peers over IPv6 and %d over IPv4, want 2 of each", asked[0], asked[1])
		}
		for i, v := range left {
			if v.sees() {
				t.Errorf("the attempt asked peer %d of those that cannot tell", i)
			}
		}
	})(t)
}

// where two peers see a node at two addresses, it names the one it was told last
func TestLastObservationIsNamed(t *testing.T) {
	for name, earlier := range map[string]bool{"the other peer answers last": false, "the other peer answered before": true} {
		t.Run(name, bubble.Run(func(t *testing.T) {
			m := newNATMesh(t)
			other := m.adds(t, m.near, "203.0.113.251", "203.0.113.200", "192.168.1.2")
			m.runs(t)
			want := other.outer
			if earlier {
				want = m.outer(m.near)
				if ask := other.session.AskSeen(t.Context()); !ask.Started() {
					t.Fatalf("the peer was not asked, %s", ask.NotAsked)
				}
				time.Sleep(time.Second)
			} else {
				m.within(func() { other.late = time.Second })
			}
			m.near.wants(m.far.in6())
			time.Sleep(5 * time.Second)
			synctest.Wait()
			chosen := recorded(m.far.events, "handoff.public.chosen")
			if len(chosen) != 1 || chosen[0].Attrs["other"] != want.String() {
				t.Errorf("the other end pairs with %+v, want %s", chosen, want)
			}
		}))
	}
}

// a host that reaches an IPv4 peer through NAT64 names no IPv4 address for its IPv6 one, however late that peer answers
func TestObservationOfTheOtherFamilyIsNotNamed(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		m := newNATMesh(t)
		m.dual(m.near)
		straight := m.adds(t, m.near, "3fff:9::1", "3fff:8::7", "3fff:1:1::2")
		translated := m.adds(t, m.near, "3fff:64::1", "203.0.113.200", "3fff:1:1::2")
		m.within(func() { translated.late = time.Second })
		<-m.near.direct.observes(t.Context())
		if _, seen := translated.session.SeenState(); seen.Address != translated.outer || !seen.Local.Addr().Is6() {
			t.Fatalf("the peer behind NAT64 told %+v, want %s to an IPv6 address", seen, translated.outer)
		}
		port := uint16(portOf(m.near.hub))
		want := []handoff.Outer{
			{Address: m.outer(m.near), Link: "lan", Local: netip.AddrPortFrom(netip.MustParseAddr("192.168.1.2"), port)},
			{Address: straight.outer, Link: "lan", Local: netip.AddrPortFrom(netip.MustParseAddr("3fff:1:1::2"), port)},
		}
		if outer := m.near.direct.host().Outer; !slices.Equal(outer, want) {
			t.Errorf("the host has the outer addresses %+v, want %+v", outer, want)
		}
	})(t)
}

// an address no other host can reach takes the place of none that one can, however late a peer tells it
func TestUnreachableObservationHidesNoOther(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		m := newNATMesh(t)
		m.dual(m.near)
		ipv6 := m.adds(t, m.near, "3fff:9::1", "3fff:8::7", "3fff:1:1::2")
		later := []*vantage{m.adds(t, m.near, "203.0.113.251", "100.64.0.9", "192.168.1.2"), m.adds(t, m.near, "3fff:9::2", "fd00::9", "3fff:1:1::2")}
		m.within(func() {
			for _, v := range later {
				v.late = time.Second
			}
		})
		<-m.near.direct.observes(t.Context())
		for _, v := range later {
			if _, seen := v.session.SeenState(); seen.Address != v.outer {
				t.Fatalf("a peer told %+v, want %s", seen, v.outer)
			}
		}
		port := uint16(portOf(m.near.hub))
		want := []handoff.Outer{
			{Address: m.outer(m.near), Link: "lan", Local: netip.AddrPortFrom(netip.MustParseAddr("192.168.1.2"), port)},
			{Address: ipv6.outer, Link: "lan", Local: netip.AddrPortFrom(netip.MustParseAddr("3fff:1:1::2"), port)},
		}
		if outer := m.near.direct.host().Outer; !slices.Equal(outer, want) {
			t.Errorf("the host has the outer addresses %+v, want %+v", outer, want)
		}
	})(t)
}

// a peer that never answers holds an attempt back for three seconds, and the address another one told is named then
func TestSilentPeerHoldsAnAttemptForThreeSeconds(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		m := newNATMesh(t)
		silent := m.adds(t, m.near, "203.0.113.251", "203.0.113.200", "192.168.1.2")
		m.within(func() { silent.silent = true })
		m.runs(t)
		m.near.wants(m.far.in6())
		time.Sleep(2900 * time.Millisecond)
		synctest.Wait()
		if live := m.near.directWith(m.far.id); live != nil {
			t.Error("the attempt waited for no peer")
		}
		time.Sleep(200 * time.Millisecond)
		synctest.Wait()
		paired(t, m.near, m.far)
	})(t)
}

// asker answers the questions put to it by turns, and the last one again
type asker struct {
	turns []ike.SeenAsk
	asked int
}

func (a *asker) AskSeen(context.Context) ike.SeenAsk {
	a.asked++
	return a.turns[min(a.asked, len(a.turns))-1]
}

// a peer whose session holds the question back is asked again beside one that never answers
func TestHeldPeerIsAskedAgainBesideASilentOne(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		answered := make(chan struct{})
		close(answered)
		held := &asker{turns: []ike.SeenAsk{{NotAsked: ike.SeenOutstanding}, {NotAsked: ike.SeenHeld}, {Answered: answered}}}
		silent := &asker{turns: []ike.SeenAsk{{Answered: make(chan struct{})}}}
		spent := &asker{turns: []ike.SeenAsk{{NotAsked: ike.SeenInterval}}}
		start := time.Now()
		m := newNATMesh(t)
		done := m.near.direct.told(t.Context(), []seenAsker{silent, held, spent})
		time.Sleep(time.Second)
		synctest.Wait()
		if held.asked != 3 {
			t.Errorf("the peer that held the question back was asked %d times within a second, want 3", held.asked)
		}
		<-done
		if waited := time.Since(start); waited != 3*time.Second {
			t.Errorf("the attempt waited %v for the silent peer, want 3 seconds", waited)
		}
		if silent.asked != 1 || spent.asked != 1 {
			t.Errorf("the silent peer was asked %d times and the one asked before %d times, want once each", silent.asked, spent.asked)
		}
	})(t)
}

// a node that goes down while peers say where it is, and comes back, asks the other end again as its place there is free, and not before
func TestDownWhilePeersAreAskedKeepsTheWaitForThePlace(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		m := newNATMesh(t)
		m.within(func() { m.deaf = true })
		m.runs(t)
		start := time.Now()
		m.near.wants(m.far.in6())
		time.Sleep(time.Second)
		m.rests(m.near)
		m.near.keepsWanting(t, m.far.in6())
		time.Sleep(time.Minute)
		synctest.Wait()
		var asked []time.Duration
		for _, message := range m.of(m.near, ike.IKE_SA_INIT) {
			if !message.answer {
				asked = append(asked, message.at.Sub(start).Round(time.Second))
			}
		}
		if want := []time.Duration{0, 22 * time.Second}; !slices.Equal(asked, want) {
			t.Errorf("exchanges began %v after the first one, want %v", asked, want)
		}
	})(t)
}

// a public pair whose address stands on the loopback leaves the interface to the route, since no packet leaves by that one
func TestPublicPairOnTheLoopbackNamesNoInterface(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		m := newNATMesh(t)
		m.setLinks(m.near, map[string]fakeLink{"lo": link(1, net.FlagUp|net.FlagLoopback, "203.0.113.65/32"), "wan": link(2, sharedLink, "10.0.0.2/30")})
		d, other := m.near.direct, netip.MustParseAddrPort("203.0.113.177:20000")
		for name, want := range map[string]int{"lo": 0, "wan": 2} {
			prefix := m.near.links[name].addresses[0]
			a := &directAttempt{Attempt: &handoff.Attempt{Node: m.far.id}}
			own := netip.AddrPortFrom(netip.MustParseAddr("203.0.113.65"), 13000)
			d.client.sessions.mu.Lock()
			pair, err := d.pair(a, handoff.Meeting{Pair: handoff.Pair{Link: name, Local: prefix.Addr(), Remote: other.Addr()}, Own: own, Other: other}, other.Port())
			d.client.sessions.mu.Unlock()
			if err != nil || pair != (transport.Pair{Local: prefix.Addr(), Interface: want, Remote: other}) {
				t.Errorf("the pair on %s is %+v, %v, want interface %d", name, pair, err, want)
			}
			if a.link != (directLink{name, m.near.links[name].index, prefix.Addr()}) {
				t.Errorf("the attempt on %s has the link %+v", name, a.link)
			}
		}
	})(t)
}

// spends has node ask for an attempt with n, whose host is host, that gets a public address and then ends
func (n *directNode) spends(t *testing.T, host handoff.Host, node identity.Identity) {
	t.Helper()
	d := n.direct
	d.client.sessions.mu.Lock()
	defer d.client.sessions.mu.Unlock()
	a, _ := d.table.Admit(node, false, d.now())
	if a == nil || a.Answer != handoff.Addresses {
		t.Fatalf("%s got no place", node)
	}
	if _, ok := d.table.Meet(a, host, nil, []netip.AddrPort{netip.MustParseAddrPort("203.0.113.177:20000")}, d.now()); !ok {
		t.Errorf("%s got no attempt at a public address", node)
	}
	d.table.Cancel(a.Node)
	d.table.Release(a)
}

// a node that has attempts of the last hour with 1,024 others makes none with a further one, and records that as it does the twelfth
func TestFullTableOfPublicAttemptsIsRecorded(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		m := newNATMesh(t)
		m.runs(t)
		d := m.near.direct
		<-d.observes(t.Context())
		host := d.host()
		for i := range 1024 {
			// each place is free ten seconds after it was taken
			if i%32 == 0 {
				time.Sleep(10 * time.Second)
			}
			m.near.spends(t, host, identity.MustParse(fmt.Sprintf("example/other-%d", i)))
		}
		time.Sleep(30 * time.Second)
		m.near.wants(m.far.in6())
		time.Sleep(25 * time.Second)
		synctest.Wait()
		public := 0
		for _, node := range m.near.DebugHandoff() {
			if node.Node == m.far.id.String() {
				public = node.Public.Attempts
			}
		}
		var out strings.Builder
		d.render(&out)
		if limited := recorded(m.near.events, "handoff.public.limited"); len(limited) != 1 || public != 0 || !strings.Contains(out.String(), "\nranet3_handoff_public_limited_total 1\n") {
			t.Errorf("the attempt with one more node left %+v and %d attempts at a public address", limited, public)
		}
	})(t)
}

// an attempt past the twelfth names no public address, and one that a link leads to a session is no failure, so neither the metric nor an event tells of it
func TestLimitedAttemptWithASessionOnALinkIsNotCounted(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		m := newNATMesh(t)
		m.setLink(m.far, "192.168.1.3/24")
		m.runs(t)
		<-m.near.direct.observes(t.Context())
		host := m.near.direct.host()
		for range 12 {
			m.near.spends(t, host, m.far.id)
			// its place is free ten seconds after it was taken
			time.Sleep(10 * time.Second)
		}
		// and the other end holds none of the last one after 22
		time.Sleep(30 * time.Second)
		m.near.wants(m.far.in6())
		time.Sleep(25 * time.Second)
		synctest.Wait()
		if at, _ := paired(t, m.near, m.far); !at.direct.attempt.Limited {
			t.Error("the attempt was not past the share of its node")
		}
		if results, _, _ := m.near.counted(t); !maps.Equal(results, map[string]int{"session": 1}) {
			t.Errorf("the attempts count as %v, want one session", results)
		}
		var out strings.Builder
		m.near.direct.render(&out)
		if limited := recorded(m.near.events, "handoff.public.limited"); len(limited) != 0 || !strings.Contains(out.String(), "\nranet3_handoff_public_limited_total 0\n") {
			t.Errorf("the attempt counts as one that failed for its share, and left %+v", limited)
		}
	})(t)
}

// a change of the network soon after a question leaves the next attempt without a public address, and the one after it comes with the delay after a failure
func TestChangeSoonAfterAQuestionLeavesNoPublicAddress(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		m := newNATMesh(t)
		m.near.network.changes = make(chan kernel.NetworkChange)
		m.near.discovery = newDiscovery(m.near.Client)
		m.runs(t)
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() { m.near.followNetwork(ctx); close(done) }()
		defer func() { cancel(); <-done }()
		m.near.keepsWanting(t, m.far.in6())
		first, _ := paired(t, m.near, m.far)
		time.Sleep(25 * time.Second)
		before, _ := m.near.network.State()
		m.moves(t, m.near, "192.168.9.2/24", "203.0.113.9")
		now, _ := m.near.network.State()
		moved := time.Now()
		m.near.network.changes <- kernel.NetworkChange{At: moved, Before: before, After: now}
		after(moved, time.Minute)
		if live := m.near.directWith(m.far.id); live != nil && live != first || m.near.public() != 1 {
			t.Errorf("a minute after the change the two have the session %p and %d attempts at a public address, want none of the new network", live, m.near.public())
		}
		after(moved, 70*time.Second)
		if again, _ := paired(t, m.near, m.far); again == first || m.near.public() != 2 {
			t.Errorf("70 seconds after the change the two have the session they had, and %d attempts at a public address", m.near.public())
		}
	})(t)
}

// an attempt begins under the set's mu, so what it reads of the host and of the sessions may not take that lock again
// the test runs in no bubble, whose clock stands while a goroutine waits for a lock
func TestAttemptBeginsWithTheLockOfTheSessionsHeld(t *testing.T) {
	// lockWait is far longer than begin takes, which returns at once unless it waits for its own lock
	const lockWait = 10 * time.Second
	for name, flags := range map[string]net.Flags{"an address on a link": sharedLink, "peers that see the host alone": net.FlagUp | net.FlagPointToPoint} {
		t.Run(name, func(t *testing.T) {
			m := newNATMesh(t)
			m.setLinks(m.near, map[string]fakeLink{"lan": link(1, flags, "192.168.1.2/24")})
			d, set, began := m.near.direct, m.near.sessions, make(chan struct{})
			d.demand(m.far.in6())
			go func() {
				defer close(began)
				d.begin(t.Context())
			}()
			select {
			case <-began:
			case <-time.After(lockWait):
				t.Fatal("begin waits for a lock it holds")
			}
			set.mu.Lock()
			attempts := len(d.attempts)
			d.shut()
			set.mu.Unlock()
			d.working.Wait()
			if attempts != 1 {
				t.Errorf("%d attempts began, want 1", attempts)
			}
		})
	}
}

// a host off the network, whose loopback alone is up, asks nobody where it is, and has the one question of its session left as it comes back
func TestHostOffTheNetworkKeepsItsQuestion(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		m := newNATMesh(t)
		m.setLinks(m.near, nil)
		m.runs(t)
		m.near.wants(m.far.in6())
		after(time.Now(), 5*time.Second)
		if asked := m.asked()[0]; !asked.IsZero() || len(m.sent()) != 0 {
			t.Errorf("the host asked where it is, at %v, and sent %d messages", asked, len(m.sent()))
		}
		if ask := m.observed[m.near].AskSeen(t.Context()); !ask.Started() {
			t.Errorf("the session has no question left, %s", ask.NotAsked)
		}
	})(t)
}

// a node whose one interface is excluded asks nobody where it is, and no attempt goes to a public address, whichever end it is
func TestExcludedInterfaceLeadsToNoPublicAddress(t *testing.T) {
	for which, end := range []string{"the end that asks", "the end that is asked"} {
		for entry, leaves := range map[string]bool{"lan": false, "l*": false, "wlan": true} {
			t.Run(entry+" at "+end, bubble.Run(func(t *testing.T) {
				m := newNATMesh(t)
				for _, n := range m.nodes {
					m.link.Arrive(n.hub, n.links["lan"].index)
				}
				m.nodes[which].excludes(entry)
				m.runs(t)
				m.near.wants(m.far.in6())
				time.Sleep(22 * time.Second)
				synctest.Wait()
				if leaves {
					paired(t, m.near, m.far)
					return
				}
				if asked := m.asked()[which]; !asked.IsZero() {
					t.Errorf("%s asked where it is, at %v", end, asked)
				}
				if opened := len(m.sent()) != 0; opened != (which == 1) {
					t.Errorf("an exchange was opened: %t", opened)
				}
				for _, n := range m.nodes {
					if public, crossed := n.public(), m.crossings(n); public != 0 || crossed != 0 {
						t.Errorf("%s counts %d attempts at a public address and sent %d datagrams there", n.id, public, crossed)
					}
				}
			}))
		}
	}
}

// an address on the loopback is the loopback's, so an entry for the interface its packets leave by keeps no attempt from a public address, and one for the loopback does, in each family and whichever end has it
func TestExcludedLoopbackLeadsToNoPublicAddress(t *testing.T) {
	for family, name := range []string{"IPv4", "IPv6"} {
		for which, end := range []string{"the end that asks", "the end that is asked"} {
			for entry, leaves := range map[string]bool{"": true, "wan": true, "lo": false} {
				t.Run(fmt.Sprintf("%s, %q at %s", name, entry, end), bubble.Run(func(t *testing.T) {
					m, outer := newNATMesh(t), make(map[*directNode]string)
					for i, n := range m.nodes {
						// the other interface has a private address, since a public one of its own is one to name
						lo, wan := fmt.Sprintf("192.168.%d.2/32", i+1), fmt.Sprintf("10.0.%d.2/30", i+1)
						if outer[n] = m.outer(n).String(); family == 1 {
							lo, wan = fmt.Sprintf("3fff:1:%d::2/128", i+1), fmt.Sprintf("fd00:%d::2/64", i+1)
							outer[n] = m.adds(t, n, fmt.Sprintf("3fff:9::%d", i+1), fmt.Sprintf("3fff:8::%d", i+1), fmt.Sprintf("3fff:1:%d::2", i+1)).outer.String()
						}
						m.setLinks(n, map[string]fakeLink{"lo": link(1, net.FlagUp|net.FlagLoopback, lo), "wan": link(2, sharedLink, wan)})
						m.link.Arrive(n.hub, 2)
					}
					if entry != "" {
						m.nodes[which].excludes(entry)
					}
					m.runs(t)
					m.near.wants(m.far.in6())
					after(time.Now(), 10*time.Second)
					for _, n := range m.nodes {
						var from, want []string
						for _, chosen := range recorded(n.events, "handoff.public.chosen") {
							from = append(from, chosen.Attrs["own"])
						}
						if leaves {
							want = []string{outer[n]}
						}
						if !slices.Equal(from, want) {
							t.Errorf("%s has attempts from the public addresses %v, want %v", n.id, from, want)
						}
					}
				}))
			}
		}
	}
}

// seenBehindTwoLinks gives the near node a LAN and an exchange, and returns where two peers of each family saw it, IPv4 first, the one behind the LAN ahead of the one behind the exchange
func (m *natMesh) seenBehindTwoLinks(t *testing.T) [2][2]handoff.Outer {
	t.Helper()
	m.setLinks(m.near, map[string]fakeLink{
		"exchange": link(exchangeIndex, sharedLink, "203.0.113.65/27", "3fff:2:2::2/64"),
		"lan":      link(lanIndex, sharedLink, "192.168.1.2/24", "3fff:1:1::2/64"),
	})
	behind := m.adds(t, m.near, "3fff:9::1", "3fff:8::7", "3fff:1:1::2")
	ipv4 := m.adds(t, m.near, "203.0.113.251", "203.0.113.200", "203.0.113.65")
	ipv6 := m.adds(t, m.near, "3fff:9::2", "3fff:8::8", "3fff:2:2::2")
	m.within(func() { ipv4.late, ipv6.late = time.Second, time.Second })
	<-m.near.direct.observes(t.Context())
	at := func(address string) netip.AddrPort {
		return netip.AddrPortFrom(netip.MustParseAddr(address), uint16(portOf(m.near.hub)))
	}
	return [2][2]handoff.Outer{
		{{Address: m.outer(m.near), Link: "lan", Local: at("192.168.1.2")}, {Address: ipv4.outer, Link: "exchange", Local: at("203.0.113.65")}},
		{{Address: behind.outer, Link: "lan", Local: at("3fff:1:1::2")}, {Address: ipv6.outer, Link: "exchange", Local: at("3fff:2:2::2")}},
	}
}

// in each family a host names the address a peer saw behind an interface it may use, though another peer saw it later behind an excluded one
// an address of the excluded interface's network stays one that no node may name as public
func TestExcludedInterfaceHidesNoOuterAddress(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		m := newNATMesh(t)
		seen := m.seenBehindTwoLinks(t)
		for _, test := range []struct {
			excludes []string
			want     []handoff.Outer
		}{
			{nil, []handoff.Outer{seen[0][1], seen[1][1]}},
			{[]string{"exchange"}, []handoff.Outer{seen[0][0], seen[1][0]}},
			{[]string{"exch*", "lan"}, nil},
		} {
			m.near.excludes(test.excludes...)
			host := m.near.direct.host()
			if !slices.Equal(host.Outer, test.want) {
				t.Errorf("without %v the host has the outer addresses %+v, want %+v", test.excludes, host.Outer, test.want)
			}
			for _, neighbor := range []string{"203.0.113.90", "3fff:2:2::90"} {
				if host.Public(netip.MustParseAddr(neighbor)) {
					t.Errorf("without %v a node may name %s, a neighbor on the exchange", test.excludes, neighbor)
				}
			}
		}
		// a list that comes once the addresses are read takes those behind its interfaces out again
		m.near.excludes()
		if outer := without(m.near.direct.host(), func(name string) bool { return name == "exchange" }).Outer; len(outer) != 0 {
			t.Errorf("the host has the outer addresses %+v behind an interface it leaves out", outer)
		}
	})(t)
}

// a host names no outer address where an excluded interface has the local one too, in either family and whichever of the two comes first
func TestExcludedHolderLeavesNoOuterAddress(t *testing.T) {
	for _, second := range []string{"exchange", "wlan"} {
		for excluded, want := range map[string]int{"spare": 2, "lan": 0, second: 0} {
			t.Run(fmt.Sprintf("lan and %s without %s", second, excluded), bubble.Run(func(t *testing.T) {
				m := newNATMesh(t)
				m.near.direct.oneHolder = false
				m.dual(m.near)
				m.adds(t, m.near, "3fff:9::1", "3fff:8::7", "3fff:1:1::2")
				links := maps.Clone(m.near.links)
				links[second] = link(2, sharedLink, "192.168.1.2/24", "3fff:1:1::2/64")
				m.setLinks(m.near, links)
				m.near.excludes(excluded)
				<-m.near.direct.observes(t.Context())
				if outer := m.near.direct.host().Outer; len(outer) != want {
					t.Errorf("the host has the outer addresses %+v, want %d", outer, want)
				}
			}))
		}
	}
}

// a host that sends from an IPv4 address of two interfaces by either of them, as darwin does, names none that a peer saw behind it
func TestAddressOfTwoInterfacesHasNoOuterAddress(t *testing.T) {
	for oneHolder, want := range map[bool]int{false: 1, true: 0} {
		t.Run(fmt.Sprintf("one holder %t", oneHolder), bubble.Run(func(t *testing.T) {
			m := newNATMesh(t)
			m.near.direct.oneHolder = oneHolder
			links := maps.Clone(m.near.links)
			links["wlan"] = link(2, sharedLink, links["lan"].addresses[0].String())
			m.setLinks(m.near, links)
			<-m.near.direct.observes(t.Context())
			if outer := m.near.direct.host().Outer; len(outer) != want {
				t.Errorf("the host has the outer addresses %+v, want %d", outer, want)
			}
		}))
	}
}

// an exclusion between the question and its answer holds for a public pair as for one on a link, so the attempt loses no address, ends as forbidden and sends nothing there
// a list that comes then ends the attempt at once, and learn finds an address that moved to an interface the list matches already, ahead of its look at the port of the other end, which nothing signs here
func TestExclusionAheadOfTheAnswerForbidsAPublicPair(t *testing.T) {
	for name, test := range map[string]struct{ holds, moves bool }{
		"a NAT has the address": {},
		"the interface has it":  {holds: true},
		"the address moves":     {holds: true, moves: true},
	} {
		t.Run(name, bubble.Run(func(t *testing.T) {
			m := newNATMesh(t)
			if test.holds {
				m.moves(t, m.near, "203.0.113.65/27", "203.0.113.9")
			}
			comes := func() { m.near.excludes("lan") }
			if test.moves {
				m.near.excludes("spare")
				moved := map[string]fakeLink{"spare": m.near.links["lan"]}
				comes = func() { m.setLinks(m.near, moved) }
			}
			m.flight = messageFlight
			var came atomic.Bool
			m.within(func() {
				m.passed = func(message exchangeMessage) {
					if directSteps[stepQuestion+1].is(message, m.near) && came.CompareAndSwap(false, true) {
						comes()
					}
				}
			})
			m.runs(t)
			m.near.wants(m.far.in6())
			after(time.Now(), 25*time.Second)
			if !came.Load() {
				t.Fatal("no answer came")
			}
			if results, _, _ := m.near.counted(t); !maps.Equal(results, map[string]int{"forbidden": 1}) {
				t.Errorf("the attempt counts as %v, want forbidden", results)
			}
			if public, crossed := m.near.public(), m.crossings(m.near); public != 0 || crossed != 0 {
				t.Errorf("the end counts %d attempts at a public address and sent %d datagrams there", public, crossed)
			}
			chosen := recorded(m.far.events, "handoff.public.chosen")
			if want := netip.AddrPortFrom(netip.MustParseAddr("203.0.113.65"), m.near.port).String(); len(chosen) != 1 || (chosen[0].Attrs["other"] == want) != test.holds {
				t.Errorf("the other end pairs with %+v, want the address of the interface: %t", chosen, test.holds)
			}
		}))
	}
}

// a session between two public addresses has the interface it leaves from as its link, so a reload that excludes that one ends it as it ends one on a link, without a failure at that end
func TestExclusionEndsAPublicSession(t *testing.T) {
	for which, end := range []string{"the end that asked", "the end that answered"} {
		t.Run(end, bubble.Run(func(t *testing.T) {
			m := newNATMesh(t)
			m.runs(t)
			m.near.wants(m.far.in6())
			paired(t, m.near, m.far)
			moves, other := m.nodes[which], m.nodes[1-which]
			moves.excludes("lan")
			synctest.Wait()
			if moves.directWith(other.id) != nil {
				t.Error("the session is held")
			}
			if moves.failed(t, other) {
				t.Error("the end counts as a failure")
			}
		}))
	}
}

// serves has a hub of the link answer as peer for as long as the test runs
func (m *natMesh) serves(t *testing.T, peer identity.Identity, family ike.Family) *transport.Hub {
	t.Helper()
	hub, err := m.link.NewHub()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = hub.Close() })
	responder, err := ike.NewResponder(ike.ResponderConfig{Hub: hub, Local: map[identity.Identity]ike.Family{peer: family}, LocalPrivateKeys: []trustdoc.DeviceSigner{relayKey}, Trust: liveTrust{m.near.Client}, LinkExchange: m.mute})
	if err != nil {
		t.Fatal(err)
	}
	hub.Listen()
	go func() {
		_ = responder.Serve(t.Context(), func(sess *ike.Session, _ ike.Accepted) { go func() { _ = sess.Run(t.Context()) }() })
	}()
	return hub
}

// dialsPeer gives n a configured session with peer, whose socket toward n is front at address
func (m *natMesh) dialsPeer(t *testing.T, n *directNode, peer, local identity.Identity, address string, front *transport.MemoryConn) *ike.Session {
	t.Helper()
	sess, err := ike.InitiateContext(t.Context(), ike.PeerConfig{Hub: n.hub, RemoteAddr: net.ParseIP(address), RemotePort: front.LocalAddr().(*net.UDPAddr).Port,
		Local: local, LocalPrivateKeys: n.keys, Remote: peer, RemotePublicKeys: []trustdoc.DeviceVerifier{relayKey.Public()}})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = sess.Run(t.Context()) }()
	path := identity.Path(peer, local)
	if _, taken := n.sessions.take(path, &liveSession{session: sess, peer: peer, local: local, key: relayKey.Public(), pmtu: testDriver(t, path)}, time.Time{}, nil); !taken {
		t.Fatalf("the session with %s was refused", peer)
	}
	return sess
}
