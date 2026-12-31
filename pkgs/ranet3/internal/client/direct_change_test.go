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
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/ike"
	"ranet3.com/pkgs/ranet3/internal/babel"
	"ranet3.com/pkgs/ranet3/internal/bubble"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/transport"
	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

// link is the interface at index with flags and addresses
func link(index int, flags net.Flags, addresses ...string) fakeLink {
	out := fakeLink{index: index, flags: flags}
	for _, text := range addresses {
		out.addresses = append(out.addresses, netip.MustParsePrefix(text))
	}
	return out
}

// a session keeps to one address on one interface, and what becomes of the two decides whether it stays, and whether its routes are in use
func TestSessionFollowsItsLink(t *testing.T) {
	const first4, first6, down = "192.0.2.1/24", "3fff:1::1/64", net.FlagBroadcast
	for name, test := range map[string]struct {
		family int
		links  map[string]fakeLink
		// oneHolder is true on darwin
		oneHolder   bool
		stays, uses bool
	}{
		"nothing moved":                  {links: map[string]fakeLink{"lan": link(1, sharedLink, first6)}, stays: true, uses: true},
		"another address came":           {links: map[string]fakeLink{"lan": link(1, sharedLink, first6, "3fff:1::5/64")}, stays: true, uses: true},
		"the address went":               {links: map[string]fakeLink{"lan": link(1, sharedLink, "3fff:1::5/64")}},
		"the interface went":             {links: nil},
		"another interface has its name": {links: map[string]fakeLink{"lan": link(2, sharedLink, first6)}},
		"the address moved":              {links: map[string]fakeLink{"lan": link(1, sharedLink), "wlan": link(2, sharedLink, first6)}},
		"down with its address":          {family: 1, links: map[string]fakeLink{"lan": link(1, down, first4)}, stays: true},
		"down without its address":       {links: map[string]fakeLink{"lan": link(1, down)}},
		"a second holder":                {family: 1, links: map[string]fakeLink{"lan": link(1, sharedLink, first4), "wlan": link(2, sharedLink, first4)}, stays: true, uses: true},
		"a second holder on darwin":      {family: 1, oneHolder: true, links: map[string]fakeLink{"lan": link(1, sharedLink, first4), "wlan": link(2, sharedLink, first4)}},
		"a second holder of IPv6 on darwin": {oneHolder: true, links: map[string]fakeLink{"lan": link(1, sharedLink, first6), "wlan": link(2, sharedLink, first6)},
			stays: true, uses: true},
	} {
		t.Run(name, bubble.Run(func(t *testing.T) {
			specs := nodeSpecs(2)
			for i := range specs {
				specs[i].link = specs[i].link[test.family:][:1]
			}
			m := newDirectMesh(t, specs...)
			near, far := m.nodes[0], m.nodes[1]
			near.direct.oneHolder = test.oneHolder
			m.runs(t)
			near.wants(far.in6())
			at, _ := paired(t, near, far)
			m.setLinks(near, test.links)
			for range 2 {
				near.direct.networkChanged()
			}
			synctest.Wait()
			if stays := near.directWith(far.id) == at && !at.session.Mux().IsClosed(); stays != test.stays {
				t.Fatalf("the session stays: %t, want %t", stays, test.stays)
			}
			handle := near.speaker.registered()[0]
			if test.stays && handle.down == test.uses || handle.closed == test.stays {
				t.Errorf("the routes over the link are out of use: %t, and gone: %t", handle.down, handle.closed)
			}
			var losses []babel.LinkLoss
			switch {
			case !test.stays:
				losses = []babel.LinkLoss{babel.AddressRemoved}
			case !test.uses:
				losses = []babel.LinkLoss{babel.LinkDown}
			}
			if !slices.Equal(handle.losses, losses) {
				t.Errorf("the speaker heard of the losses %v, want %v", handle.losses, losses)
			}
			if test.stays && !test.uses {
				m.setLinks(near, map[string]fakeLink{"lan": link(1, sharedLink, specs[0].link[0])})
				near.direct.networkChanged()
				if handle := near.speaker.registered()[0]; handle.down || handle.marks != 2 {
					t.Error("the link is up again and its routes stay out of use")
				}
			}
			if !test.stays && near.failed(t, far) {
				t.Error("the end counts as a failure")
			}
		}))
	}
}

// no attempt starts from an IPv4 address that two interfaces hold on darwin, in either role, and one starts from another address where there is one
func TestAttemptLeavesOutAddressOfTwoInterfaces(t *testing.T) {
	const twice, once, six = "192.0.2.7/24", "192.0.2.9/24", "3fff:1::7/64"
	for name, test := range map[string]struct {
		links map[string]fakeLink
		// linux names the interface of each send
		linux    bool
		excludes []string
		// from is the address and the interface of the session, and none is held where it is empty
		from, on string
	}{
		"another address beside it":       {links: map[string]fakeLink{"lan": link(1, sharedLink, twice), "wlan": link(2, sharedLink, twice, once)}, from: once, on: "wlan"},
		"another interface":               {links: map[string]fakeLink{"lan": link(1, sharedLink, twice), "usb": link(3, sharedLink, once), "wlan": link(2, sharedLink, twice)}, from: once, on: "usb"},
		"one of the two is excluded":      {links: map[string]fakeLink{"lan": link(1, sharedLink, twice), "usb": link(3, sharedLink, once), "wlan": link(2, sharedLink, twice)}, excludes: []string{"wlan"}, from: once, on: "usb"},
		"no other address":                {links: map[string]fakeLink{"lan": link(1, sharedLink, twice), "wlan": link(2, sharedLink, twice)}},
		"an IPv6 address of two":          {links: map[string]fakeLink{"lan": link(1, sharedLink, six), "wlan": link(2, sharedLink, six)}, from: six, on: "lan"},
		"an IPv4 address of two on linux": {links: map[string]fakeLink{"lan": link(1, sharedLink, twice), "wlan": link(2, sharedLink, twice, once)}, linux: true, from: twice, on: "lan"},
	} {
		for which, role := range []string{"asks", "is asked"} {
			t.Run(name+", the node "+role, bubble.Run(func(t *testing.T) {
				m := newDirectMesh(t, nodeSpecs(2)...)
				near, far, holder := m.nodes[0], m.nodes[1], m.nodes[which]
				holder.direct.oneHolder = !test.linux
				m.setLinks(holder, test.links)
				m.link.Arrive(holder.hub, test.links[test.on].index)
				holder.excludes(test.excludes...)
				m.runs(t)
				near.wants(far.in6())
				if test.from == "" {
					after(time.Now(), 25*time.Second)
					if near.directWith(far.id) != nil || far.directWith(near.id) != nil {
						t.Error("a session is held")
					}
				} else {
					at, answered := paired(t, near, far)
					want := directLink{test.on, test.links[test.on].index, netip.MustParsePrefix(test.from).Addr()}
					if got := []*liveSession{at, answered}[which].direct.attempt.link; got != want {
						t.Errorf("the session is at %v, want %v", got, want)
					}
				}
				holder.sessions.mu.Lock()
				defer holder.sessions.mu.Unlock()
				if lost := holder.direct.counted.results[stopResults[byLostAddress]]; lost != 0 {
					t.Errorf("%d attempts count as ended by the network", lost)
				}
			}))
		}
	}
}

// an attempt ends as its link goes down, though the interface keeps the address and is up again before the next message
// so a link was up from the choice of its addresses to the registration of the session on it, and the speaker has no loss to hear of there
func TestAttemptEndsAsItsLinkGoesDown(t *testing.T) {
	for which := range 2 {
		for i := stepQuestion + 2; i < stepLinkProved; i++ {
			for _, late := range []bool{false, true} {
				t.Run(fmt.Sprintf("node %d, %d, %s, once the network is read %t", which+1, i, directSteps[i].name, late), bubble.Run(func(t *testing.T) {
					specs := nodeSpecs(2)
					for i := range specs {
						// linux keeps an IPv4 address on an interface that is down
						specs[i].link = specs[i].link[1:]
					}
					m := newDirectMesh(t, specs...)
					m.wire(t)
					near, far, moves, other := m.nodes[0], m.nodes[1], m.nodes[which], m.nodes[1-which]
					up := moves.links
					var falls, fell atomic.Bool
					moves.direct.interfaceOf = func(name string) (*net.Interface, error) {
						iface, err := moves.interfaceOf(name)
						if falls.CompareAndSwap(true, false) {
							m.setLinks(moves, unplugged(up))
						}
						return iface, err
					}
					var lost []*directAttempt
					m.within(func() {
						m.passed = func(message exchangeMessage) {
							if !directSteps[i].is(message, near) || !fell.CompareAndSwap(false, true) {
								return
							}
							moves.sessions.mu.Lock()
							for _, a := range moves.direct.attempts {
								if a.link != (directLink{}) {
									lost = append(lost, a)
								}
							}
							moves.sessions.mu.Unlock()
							if falls.Store(late); !late {
								m.setLinks(moves, unplugged(up))
							}
							moves.direct.networkChanged()
							m.setLinks(moves, up)
							moves.direct.networkChanged()
						}
					})
					m.runs(t)
					near.wants(far.in6())
					time.Sleep(22 * time.Second)
					synctest.Wait()
					if len(lost) != 1 || lost[0].held != nil {
						t.Errorf("%d attempts had the link that went down, want one, which led to no session", len(lost))
					}
					for _, handle := range moves.speaker.registered() {
						if handle.marks != 1 || len(handle.losses) != 0 {
							t.Errorf("the speaker heard of %d links that are up and of the losses %v", handle.marks, handle.losses)
						}
					}
					if moves.failed(t, other) {
						t.Error("the attempt counts as a failure")
					}
				}))
			}
		}
	}
}

// a send the host refuses can come ahead of the network watch, and ends the session where its interface has the address no longer, without a failure
func TestRefusedSourceEndsASessionWithoutItsAddress(t *testing.T) {
	for name, gone := range map[string]bool{"the address went": true, "a refusal that passes": false} {
		t.Run(name, bubble.Run(func(t *testing.T) {
			for asking := range 2 {
				m, near, far := directPair(t, asking)
				at, answered := paired(t, near, far)
				for n, live := range map[*directNode]*liveSession{near: at, far: answered} {
					links := n.links
					if gone {
						m.setLinks(n, nil)
					} else {
						m.link.Hold(n.hub)
					}
					live.session.Probe()
					time.Sleep(time.Second)
					synctest.Wait()
					if ended := live.session.Mux().IsClosed(); ended != gone {
						t.Errorf("the session of %s ended: %t, want %t", n.id, ended, gone)
					}
					var losses []babel.LinkLoss
					if gone {
						losses = []babel.LinkLoss{babel.AddressRemoved}
					}
					if got := n.speaker.registered()[0].losses; !slices.Equal(got, losses) {
						t.Errorf("the speaker of %s heard of the losses %v, want %v", n.id, got, losses)
					}
					m.setLinks(n, links)
				}
				if gone && (near.failed(t, far) || far.failed(t, near)) {
					t.Error("the end counts as a failure")
				}
			}
		}))
	}
}

// a host that leaves one link of the other node for another one has a session on the one it is on, each time, though the other node hears of no change
func TestHostThatMovesGetsASessionOnItsNewLink(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		m, start := newDirectMesh(t, nodeSpecs(2)...), time.Now()
		near, far := m.nodes[0], m.nodes[1]
		m.setLinks(far, map[string]fakeLink{"lan": link(1, sharedLink, "3fff:1::2/64"), "wlan": link(2, sharedLink, "3fff:2::2/64")})
		docked := map[string]fakeLink{"lan": link(1, sharedLink, "3fff:1::1/64")}
		undocked := map[string]fakeLink{"wlan": link(2, sharedLink, "3fff:2::1/64")}
		m.setLinks(near, docked)
		m.runs(t)
		near.keepsWanting(t, far.in6())
		for i, links := range []map[string]fakeLink{docked, undocked, docked} {
			after(start, time.Duration(i)*time.Minute)
			m.setLinks(near, links)
			near.direct.networkChanged()
			// a new attempt waits until the place of the last exchange is gone at the other end
			after(start, time.Duration(i)*time.Minute+25*time.Second)
			at, _ := paired(t, near, far)
			want := slices.Collect(maps.Values(links))[0].addresses[0].Addr()
			if local := at.session.Mux().Endpoint().Local(); local != want {
				t.Errorf("after change %d the session is from %s, want %s", i, local, want)
			}
			if neighbors := far.speaker.neighbors(); len(neighbors) != 1 {
				t.Errorf("after change %d the other node hears %v", i, neighbors)
			}
		}
		if near.failed(t, far) || far.failed(t, near) {
			t.Error("a change of the network counts as a failure")
		}
	})(t)
}

// an IPv6 address held as a host, as DHCPv6 gives one, gets a session where main routes a network to its link's neighbors, at the end that asks and at the other one
func TestHostAddressGetsASessionOnItsNeighborsNetwork(t *testing.T) {
	for which, end := range []string{"the end that asks", "the end that answers"} {
		for _, routed := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, routed %t", end, routed), bubble.Run(func(t *testing.T) {
				m := newDirectMesh(t, nodeSpecs(2)...)
				near, far, host := m.nodes[0], m.nodes[1], m.nodes[which]
				m.setLink(near, near.link[0])
				m.setLink(far, far.link[0])
				address := netip.MustParsePrefix(host.link[0])
				m.setLink(host, netip.PrefixFrom(address.Addr(), address.Addr().BitLen()).String())
				if routed {
					network, _ := host.network.State()
					network.IPv6.Links[0].OnLink = []netip.Prefix{address}
					host.network.set(network)
				}
				m.runs(t)
				near.wants(far.in6())
				if !routed {
					if near.directWith(far.id) != nil || far.directWith(near.id) != nil {
						t.Error("a session is held without a network of both")
					}
					return
				}
				at, _ := paired(t, near, far)
				if mux := at.session.Mux().Endpoint(); mux.Local() != netip.MustParsePrefix(near.link[0]).Addr() || mux.AddrPort().Addr() != netip.MustParsePrefix(far.link[0]).Addr() {
					t.Errorf("the session goes from %s to %s", mux.Local(), mux.AddrPort())
				}
			}))
		}
	}
}

// a change of the network has a node asked again that traffic went to within the last minute, though none goes there after it
func TestChangeOfTheNetworkAsksForRecentTraffic(t *testing.T) {
	for name, since := range map[string]time.Duration{"after 5 seconds": 5 * time.Second, "after 61 seconds": 61 * time.Second} {
		t.Run(name, bubble.Run(func(t *testing.T) {
			start := time.Now()
			m, near, far := directPair(t, 0)
			after(start, 30*time.Second)
			near.wants(far.in6())
			after(start, 30*time.Second+since)
			m.setLinks(near, map[string]fakeLink{"lan": link(1, sharedLink, "3fff:1::9/64")})
			near.direct.networkChanged()
			synctest.Wait()
			if asked := len(m.begun(near, start)) == 2; asked != (since < time.Minute) || (near.directWith(far.id) != nil) != asked {
				t.Errorf("the node was asked again: %t, and a session is held: %t", asked, near.directWith(far.id) != nil)
			}
		}))
	}
}

// a change of the network asks no node that this one cannot prove itself to by now, since a dial without a key would be a failure
func TestChangeOfTheNetworkAsksNobodyWithoutAKey(t *testing.T) {
	for name, shared := range map[string]int{"this node's": 0, "the other node's": 1} {
		t.Run(name, bubble.Run(func(t *testing.T) {
			m := newDirectMesh(t, nodeSpecs(2)...)
			near, far := m.nodes[0], m.nodes[1]
			links := near.links
			m.setLinks(near, nil)
			m.runs(t)
			near.wants(far.in6())
			m.sign(append(m.records(), signedRecord(t, directThird, m.nodes[shared].keys, nil))...)
			m.setLinks(near, links)
			near.direct.networkChanged()
			after(time.Now(), 10*time.Second)
			if sent := m.sent(); len(sent) != 0 {
				t.Errorf("%d messages went", len(sent))
			}
			near.left(t)
			m.sign(m.records()...)
			if near.failed(t, far) {
				t.Error("the change counts as a failure")
			}
		}))
	}
}

// an end that lost its address on the link by the time of the question asks none, and has no failure of it
func TestAttemptWithNothingToListIsNoFailure(t *testing.T) {
	for i, step := range directSteps[:stepQuestion] {
		t.Run(fmt.Sprintf("%d, %s", i, step.name), bubble.Run(func(t *testing.T) {
			m := newDirectMesh(t, nodeSpecs(2)...)
			near, far := m.nodes[0], m.nodes[1]
			links := near.links
			m.within(func() {
				m.passed = func(message exchangeMessage) {
					if step.is(message, near) {
						m.setLinks(near, nil)
						near.direct.networkChanged()
					}
				}
			})
			m.runs(t)
			near.wants(far.in6())
			after(time.Now(), 22*time.Second)
			for _, message := range m.sent() {
				if message.kind == ike.INFORMATIONAL && message.size > bareSize {
					t.Error("the question went out")
				}
			}
			near.left(t)
			m.setLinks(near, links)
			if near.failed(t, far) {
				t.Error("the attempt counts as a failure")
			}
		}))
	}
}

// an address that goes in an attempt and is back before that attempt is over ended it, which is no failure at the end that lost it
func TestAddressGoneForAMomentIsNoFailure(t *testing.T) {
	for i := stepQuestion + 2; i < stepLinkProved; i++ {
		t.Run(directSteps[i].name, bubble.Run(func(t *testing.T) {
			m := newDirectMesh(t, nodeSpecs(2)...)
			m.wire(t)
			near, far := m.nodes[0], m.nodes[1]
			// the end that is about to send is the one that loses it
			moves, other := near, far
			if !directSteps[i].answer {
				moves, other = far, near
			}
			links := moves.links
			var gone atomic.Bool
			m.within(func() {
				m.passed = func(message exchangeMessage) {
					if directSteps[i].is(message, near) && gone.CompareAndSwap(false, true) {
						// nobody hears of the end, so the exchange stays open for its Delete
						m.silent()
						m.setLinks(moves, nil)
					}
				}
			})
			m.runs(t)
			near.wants(far.in6())
			time.Sleep(time.Second)
			m.setLinks(moves, links)
			if moves.failed(t, other) {
				t.Error("the attempt counts as a failure")
			}
			if moves.directWith(other.id) != nil {
				t.Error("the attempt led to a session")
			}
		}))
	}
}

// an attempt ends where another interface took the name and the address of its own, as a session there does, and counts as no failure at the end it happens at
func TestAttemptEndsWithItsInterface(t *testing.T) {
	for which := range 2 {
		for i := stepQuestion + 2; i < stepLinkProved; i++ {
			t.Run(fmt.Sprintf("node %d, %d, %s", which+1, i, directSteps[i].name), bubble.Run(func(t *testing.T) {
				m := newDirectMesh(t, nodeSpecs(2)...)
				m.wire(t)
				near, far, moves, other := m.nodes[0], m.nodes[1], m.nodes[which], m.nodes[1-which]
				var replaced atomic.Bool
				m.within(func() {
					m.passed = func(message exchangeMessage) {
						if directSteps[i].is(message, near) && replaced.CompareAndSwap(false, true) {
							m.setLinks(moves, map[string]fakeLink{"lan": link(2, sharedLink, moves.link...)})
							moves.direct.networkChanged()
						}
					}
				})
				m.runs(t)
				near.wants(far.in6())
				time.Sleep(22 * time.Second)
				synctest.Wait()
				if !replaced.Load() {
					t.Fatal("the step was never reached")
				}
				if live := moves.directWith(other.id); live != nil && live.direct.attempt.link.index != 2 {
					t.Error("the attempt led to a session on the interface that went")
				}
				if moves.failed(t, other) {
					t.Error("the attempt counts as a failure")
				}
			}))
		}
	}
}

// the network watch tells the direct sessions of every change
func TestNetworkWatchReachesDirectSessions(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		m, near, far := directPair(t, 0)
		near.network.changes = make(chan kernel.NetworkChange)
		near.discovery = newDiscovery(near.Client)
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() { near.followNetwork(ctx); close(done) }()
		defer func() { cancel(); <-done }()
		m.setLinks(near, nil)
		near.network.changes <- kernel.NetworkChange{At: time.Now()}
		synctest.Wait()
		if near.directWith(far.id) != nil {
			t.Error("the session outlives its address")
		}
	})(t)
}

// a new trust document ends a direct session as it is published where an end no longer proves itself by it, and leaves every other one
func TestDocumentEndsASessionItForbids(t *testing.T) {
	for name, test := range map[string]struct {
		change func(t *testing.T, m *directMesh, records []trustdoc.Node) []trustdoc.Node
		stays  bool
		// back is how long after the first document is back there is a session again
		back time.Duration
	}{
		"another node came": {func(t *testing.T, _ *directMesh, records []trustdoc.Node) []trustdoc.Node {
			return append(records, signedRecord(t, directThird, signersOf(3), nil))
		}, true, 0},
		"the node has one more address": {func(t *testing.T, m *directMesh, records []trustdoc.Node) []trustdoc.Node {
			records[1] = signedRecord(t, m.nodes[1].id, m.nodes[1].keys, append(slices.Clone(m.nodes[1].overlay), "2001:db8::77"), records[1].Endpoints...)
			return records
		}, true, 0},
		// the wait after the last exchange goes with it, and the first question draws busy
		"the record went": {func(_ *testing.T, _ *directMesh, records []trustdoc.Node) []trustdoc.Node {
			return slices.Delete(records, 1, 2)
		}, false, 65 * time.Second},
		"another key": {func(t *testing.T, m *directMesh, records []trustdoc.Node) []trustdoc.Node {
			records[1] = signedRecord(t, m.nodes[1].id, signersOf(3), m.nodes[1].overlay, records[1].Endpoints...)
			return records
		}, false, 23 * time.Second},
		"its key is another's too": {func(t *testing.T, m *directMesh, records []trustdoc.Node) []trustdoc.Node {
			return append(records, signedRecord(t, directThird, m.nodes[1].keys, nil))
		}, false, 23 * time.Second},
		"this end's key is another's too": {func(t *testing.T, m *directMesh, records []trustdoc.Node) []trustdoc.Node {
			return append(records, signedRecord(t, directThird, m.nodes[0].keys, nil))
		}, false, 23 * time.Second},
		"the address of the exchange moved": {func(_ *testing.T, _ *directMesh, records []trustdoc.Node) []trustdoc.Node {
			records[1].Addresses, records[2].Addresses = nil, records[1].Addresses
			return records
		}, false, 23 * time.Second},
		"this end's address moved": {func(_ *testing.T, _ *directMesh, records []trustdoc.Node) []trustdoc.Node {
			records[0].Addresses, records[2].Addresses = nil, records[0].Addresses
			return records
		}, false, 23 * time.Second},
	} {
		t.Run(name, bubble.Run(func(t *testing.T) {
			m, near, far := directPair(t, 0)
			at, _ := paired(t, near, far)
			near.serves(signedIndex(t, test.change(t, m, m.records())...))
			held := near.directWith(far.id) == at && !at.session.Mux().IsClosed()
			synctest.Wait()
			if heard := len(near.speaker.neighbors()) == 1; held != test.stays || heard != test.stays {
				t.Fatalf("the session is held: %t, and its peer a neighbor: %t, want %t", held, heard, test.stays)
			}
			if test.stays {
				return
			}
			// back to the first document, by which the two prove themselves again
			m.sign(m.records()...)
			near.keepsWanting(t, far.in6())
			time.Sleep(test.back)
			synctest.Wait()
			paired(t, near, far)
		}))
	}
}

// strongerKex is lists of cap.crypto that no session of these tests meets
var strongerKex = ike.IKESuites{Kex: []string{"p384+mlkem1024"}, PQ: ike.PQPolicy{Kex: "required"}}

// lists has the node go by the lists of crypto, as a reload does
func (n *directNode) lists(crypto ike.Crypto) {
	n.sessions.publishAndRevoke(nil, func() {
		cfg := *n.config()
		cfg.Cap.Crypto = &crypto
		n.serving.Store(&servingState{cfg: &cfg, index: n.index()})
	})
}

// the routes over a session that a document or the lists of cap.crypto forbid are gone with it, though its close waits two seconds for a peer that answers nothing
func TestReloadTakesTheRoutesAheadOfTheClose(t *testing.T) {
	for name, reload := range map[string]func(*testing.T, *directMesh, *directNode){
		"a document": func(t *testing.T, m *directMesh, near *directNode) {
			near.serves(signedIndex(t, append(m.records(), signedRecord(t, directThird, m.nodes[1].keys, nil))...))
		},
		"the lists": func(_ *testing.T, _ *directMesh, near *directNode) { near.lists(ike.Crypto{IKE: strongerKex}) },
		"lists without its PRF": func(_ *testing.T, _ *directMesh, near *directNode) {
			near.lists(ike.Crypto{IKE: ike.IKESuites{PRF: []string{"sha256"}}})
		},
	} {
		t.Run(name, bubble.Run(func(t *testing.T) {
			m, near, far := directPair(t, 0)
			start, live := time.Now(), near.directWith(far.id)
			far.restarts()
			done := make(chan struct{})
			go func() { reload(t, m, near); close(done) }()
			after(start, time.Second)
			if handle := near.speaker.registered()[0]; !slices.Equal(handle.losses, []babel.LinkLoss{babel.SessionForbidden}) || !handle.closed || live.direct.carries.Load() {
				t.Errorf("a second after the reload the speaker was told %v, the neighbor is closed: %t, and payload is taken: %t", handle.losses, handle.closed, live.direct.carries.Load())
			}
			select {
			case <-done:
				t.Error("the close waited for nobody, so it says nothing of the time before it")
			default:
				<-done
			}
		}))
	}
}

// a session that the lists forbid is told to the speaker as such and takes no payload where another close has let go of it and not yet of its neighbor
func TestListsStopASessionThatAlreadyCloses(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		_, near, far := directPair(t, 0)
		live, done := near.directWith(far.id), make(chan struct{})
		near.sessions.mu.Lock()
		near.sessions.retire(directPath(far.id, near.id), live)
		near.sessions.mu.Unlock()
		go func() { near.lists(ike.Crypto{IKE: strongerKex}); close(done) }()
		synctest.Wait()
		if losses := near.speaker.registered()[0].losses; !slices.Equal(losses, []babel.LinkLoss{babel.SessionForbidden}) || live.direct.carries.Load() {
			t.Errorf("the speaker was told %v, and payload is taken: %t", losses, live.direct.carries.Load())
		}
		near.sessions.finish(live, near.sessions.close)
		<-done
	})(t)
}

// a session that a document forbids takes no payload and is no route from before that document is in force, one whose close waits already included, and one it leaves alone goes on
func TestDocumentStopsASessionAheadOfItsPublication(t *testing.T) {
	for name, change := range map[string]func(*testing.T, *directMesh, []trustdoc.Node) []trustdoc.Node{
		"nothing changed": nil,
		"another key": func(t *testing.T, m *directMesh, records []trustdoc.Node) []trustdoc.Node {
			records[1] = signedRecord(t, m.nodes[1].id, signersOf(3), m.nodes[1].overlay, records[1].Endpoints...)
			return records
		},
		"its key is another's too": func(t *testing.T, m *directMesh, records []trustdoc.Node) []trustdoc.Node {
			return append(records, signedRecord(t, directThird, m.nodes[1].keys, nil))
		},
	} {
		for _, closes := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, its close waits %t", name, closes), bubble.Run(func(t *testing.T) {
				m, near, far := directPair(t, 0)
				live, records := near.directWith(far.id), m.records()
				if closes {
					far.restarts()
					go near.sessions.closeHeld(directPath(far.id, near.id), live.session)
					synctest.Wait()
				}
				forbids := change != nil
				if forbids {
					records = change(t, m, records)
				}
				x := signedIndex(t, records...)
				near.sessions.publishAndRevoke(x, func() {
					_, waits := near.sessions.closing[live]
					if handle := near.speaker.registered()[0]; waits != closes || live.direct.carries.Load() == forbids || handle.down != (forbids || closes) {
						t.Errorf("as the document comes into force the close waits: %t, payload is taken: %t, and the routes are out of use: %t", waits, live.direct.carries.Load(), handle.down)
					}
					setServingIndex(near.Client, x)
				})
				if handle := near.speaker.registered()[0]; forbids && !slices.Equal(handle.losses, []babel.LinkLoss{babel.SessionForbidden}) {
					t.Errorf("the speaker was told %v of the end", handle.losses)
				}
			}))
		}
	}
}

// an exchange that waits for its question ends with the document that let its ends prove themselves
func TestDocumentEndsAnExchangeItForbids(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		m := newDirectMesh(t, nodeSpecs(3)...)
		near, far, third := m.nodes[0], m.nodes[1], m.nodes[2]
		m.runs(t)
		exchange, other := m.opened(t, near, far), m.opened(t, third, far)
		far.serves(signedIndex(t, append(m.records(), signedRecord(t, directThird, near.keys, nil))...))
		synctest.Wait()
		if !exchange.Mux().IsClosed() || other.Mux().IsClosed() || far.underWay() != 1 {
			t.Errorf("the exchange is closed: %t, that of a node it leaves alone: %t, and %d are held", exchange.Mux().IsClosed(), other.Mux().IsClosed(), far.underWay())
		}
	})(t)
}

// a document or lists that forbid an attempt, or an exclusion of its interface, end it for good at each step, though the ones before are back at once, and no failure is counted however long the end takes, but an end that has its session already counts one as the attempt of the other end deletes it
// both ends have settled as a message arrives, so no lists change here in the very moment an exchange or a session begins
func TestReloadForAMomentEndsAnAttempt(t *testing.T) {
	signs := func(change func(m *directMesh, records []trustdoc.Node) []trustdoc.Node) func(m *directMesh) {
		return func(m *directMesh) {
			m.sign(change(m, m.records())...)
			m.sign(m.records()...)
		}
	}
	lists := func(crypto ike.Crypto) func(m *directMesh) {
		return func(m *directMesh) {
			for _, crypto := range []ike.Crypto{crypto, {}} {
				for _, n := range m.nodes {
					n.lists(crypto)
				}
			}
		}
	}
	chacha := []string{"chacha20poly1305"}
	for name, test := range map[string]struct {
		forbids func(m *directMesh)
		from    int
		// counts is the step at which the end that answers holds its session as the attempt of the other one ends, which deletes it, and zero where there is none
		counts int
	}{
		"a key": {forbids: signs(func(m *directMesh, records []trustdoc.Node) []trustdoc.Node {
			return append(records, signedRecord(m.t, directThird, m.nodes[1].keys, nil))
		})},
		"an address": {forbids: signs(func(_ *directMesh, records []trustdoc.Node) []trustdoc.Node {
			records[0].Addresses, records[2].Addresses = nil, records[0].Addresses
			return records
		})},
		"a record": {forbids: signs(func(_ *directMesh, records []trustdoc.Node) []trustdoc.Node { return slices.Delete(records, 1, 2) })},
		"the lists leave out the algorithm of the keys": {forbids: lists(ike.Crypto{IKE: ike.IKESuites{Sig: []string{"mldsa65"}}})},
		// the handshake reads the lists itself, with the ones before back by then, so no attempt ends ahead of the answer to the proof, and at that one the end that answers has an exchange to end
		"the lists leave out the key exchange": {forbids: lists(ike.Crypto{IKE: strongerKex}), from: stepQuestion},
		// a session would rekey either of its SAs, and an exchange has no rekey
		"the lists leave out the cipher of the IKE SA":   {forbids: lists(ike.Crypto{IKE: ike.IKESuites{Cipher: chacha}}), from: stepQuestion, counts: stepLinkProved},
		"the lists leave out the cipher of the Child SA": {forbids: lists(ike.Crypto{ESP: ike.ESPSuites{Cipher: chacha}}), from: stepQuestion, counts: stepLinkProved},
		// ahead of the dial one end has no interface yet
		"its interface is excluded": {from: stepQuestion + 2, forbids: func(m *directMesh) {
			for _, n := range m.nodes {
				n.excludes("lan")
				n.excludes()
			}
		}},
	} {
		// ahead of the first request's arrival the end that answers has nothing to end
		for i, step := range directSteps[:stepDelete] {
			if i < test.from {
				continue
			}
			t.Run(fmt.Sprintf("%s, %d, %s", name, i, step.name), bubble.Run(func(t *testing.T) {
				m := newDirectMesh(t, nodeSpecs(2)...)
				m.wire(t)
				m.flight = messageFlight
				near, far := m.nodes[0], m.nodes[1]
				var reached, back atomic.Bool
				m.within(func() {
					m.passed = func(message exchangeMessage) {
						if step.is(message, near) && reached.CompareAndSwap(false, true) {
							// no Delete arrives, so each end waits for its answer
							m.within(func() {
								m.lose = func(message exchangeMessage) bool {
									return !message.link && message.kind == ike.INFORMATIONAL && message.size <= bareSize
								}
							})
							test.forbids(m)
							back.Store(true)
						}
					}
				})
				m.runs(t)
				near.wants(far.in6())
				after(time.Now(), 22*time.Second)
				if !reached.Load() || !back.Load() {
					t.Fatalf("the step was reached: %t, and the change came back: %t", reached.Load(), back.Load())
				}
				if test.counts != 0 && i == test.counts {
					answersWithinItsDelay(t, m, near, far)
					return
				}
				// both are asked at this moment, since failed lets time pass, and what the second one still holds could be gone behind it
				ends := [][2]*directNode{{near, far}, {far, near}}
				for _, end := range ends {
					end[0].left(t)
					if end[0].directWith(end[1].id) != nil {
						t.Errorf("%s holds a session", end[0].id)
					}
				}
				for _, end := range ends {
					if end[0].failed(t, end[1]) {
						t.Errorf("%s counts a failure", end[0].id)
					}
				}
			}))
		}
	}
}

// answersWithinItsDelay wants no session and one failure, at far, whose delay holds back its own questions and no answer to near
func answersWithinItsDelay(t *testing.T, m *directMesh, near, far *directNode) {
	t.Helper()
	for _, end := range []struct {
		n, peer *directNode
		delay   time.Duration
	}{{near, far, 0}, {far, near, 62 * time.Second}} {
		end.n.left(t)
		if end.n.directWith(end.peer.id) != nil {
			t.Errorf("%s holds a session", end.n.id)
		}
		if row, _ := end.n.about(t, end.peer); time.Duration(row.Delay) != end.delay {
			t.Errorf("%s has a delay of %s after a failure, want %s", end.n.id, time.Duration(row.Delay), end.delay)
		}
	}
	// the place of the first exchange is free by then
	time.Sleep(time.Second)
	far.wants(near.in6())
	time.Sleep(time.Second)
	near.wants(far.in6())
	time.Sleep(time.Second)
	synctest.Wait()
	if begun := m.begun(far, time.Now()); len(begun) != 0 {
		t.Errorf("%s began %d exchanges within its delay", far.id, len(begun))
	}
	paired(t, near, far)
}

// a handshake may use each key its two ends have as it is signed, so one that goes meanwhile ends the attempt, and leaves an exchange that another one proved
func TestDocumentEndsAHandshakeWhoseKeyWent(t *testing.T) {
	for name, test := range map[string]struct {
		step int
		ends bool
	}{
		"before the exchange is proved": {step: stepProved - 1, ends: true},
		"in the exchange":               {step: stepQuestion},
		"in the handshake on the link":  {step: stepLinkProved - 1, ends: true},
	} {
		t.Run(name, bubble.Run(func(t *testing.T) {
			specs := nodeSpecs(2)
			// each AUTH is under the first one
			unused := trustdoc.DeviceSigner{Algorithm: trustdoc.MLDSA65, Key: discoveryMLDSA(t, 7)}
			specs[1].keys = append(specs[1].keys, unused)
			m := newDirectMesh(t, specs...)
			m.wire(t)
			near, far := m.nodes[0], m.nodes[1]
			x := signedIndex(t, append(m.records(), signedRecord(t, directThird, []trustdoc.DeviceSigner{unused}, nil))...)
			var reached atomic.Bool
			m.within(func() {
				m.passed = func(message exchangeMessage) {
					if directSteps[test.step].is(message, near) && reached.CompareAndSwap(false, true) {
						near.serves(x)
					}
				}
			})
			m.runs(t)
			near.wants(far.in6())
			time.Sleep(15 * time.Second)
			synctest.Wait()
			if held := near.directWith(far.id) != nil; !reached.Load() || held == test.ends {
				t.Errorf("the step was reached: %t, and a session is held: %t, want %t", reached.Load(), held, !test.ends)
			}
			if near.failed(t, far) {
				t.Error("the attempt counts as a failure")
			}
		}))
	}
}

// a node that leaves the trust document takes the delay after its failures with it
func TestDocumentForgetsANodeItDrops(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		m, start := newDirectMesh(t, nodeSpecs(2)...), time.Now()
		near, far := m.nodes[0], m.nodes[1]
		m.setLink(far, "3fff:2::2/64")
		m.runs(t)
		near.wants(far.in6())
		after(start, 30*time.Second)
		near.wants(far.in6())
		if begun := m.begun(near, start); len(begun) != 1 {
			t.Fatalf("%d exchanges were begun ahead of the delay", len(begun))
		}
		near.serves(signedIndex(t, slices.Delete(m.records(), 1, 2)...))
		near.serves(signedIndex(t, m.records()...))
		near.wants(far.in6())
		if begun := m.begun(near, start); len(begun) != 2 {
			t.Errorf("%d exchanges were begun with the node back, want one more", len(begun)-1)
		}
	})(t)
}

// an attempt whose source goes ahead of the network watch ends at its next send, and counts as no failure
func TestAttemptThatLosesItsSourceIsNoFailure(t *testing.T) {
	for i := stepQuestion + 3; i < stepLinkProved; i += 2 {
		t.Run(directSteps[i].name, bubble.Run(func(t *testing.T) {
			m := newDirectMesh(t, nodeSpecs(2)...)
			m.wire(t)
			near, far := m.nodes[0], m.nodes[1]
			m.within(func() {
				m.passed = func(message exchangeMessage) {
					if directSteps[i].is(message, near) {
						m.setLinks(near, nil)
					}
				}
			})
			m.runs(t)
			near.wants(far.in6())
			if near.underWay() != 0 {
				t.Error("the attempt goes on without its source")
			}
			if near.failed(t, far) {
				t.Error("the attempt counts as a failure")
			}
		}))
	}
}

// the speaker has the owners of a trust document before anything else goes by it, so at no moment a direct session is the way to an address another node owns
func TestSpeakerHasTheOwnersFirst(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		m, near, far := directPair(t, 0)
		if near.speaker.owners != near.index() {
			t.Error("the speaker has no owners before the first change")
		}
		// way is whether the speaker takes a route of far to address, of all that far may offer
		way := func(address netip.Addr) bool {
			near.speaker.mu.Lock()
			defer near.speaker.mu.Unlock()
			owner, ok := near.speaker.owners.Owner(address)
			return near.speaker.direct[directPath(far.id, near.id)] != nil && ok && owner == far.id
		}
		moved := netip.MustParseAddr("2001:db8::77")
		for turn, owner := range []int{1, 2, 1, 0, 1} {
			records := m.records()
			records[owner].Addresses = append(records[owner].Addresses, signedRecord(t, directThird, nil, []string{moved.String()}).Addresses...)
			x := signedIndex(t, records...)
			near.sessions.publishAndRevoke(x, func() {
				if before := way(moved); before != (owner == 1) {
					t.Errorf("turn %d: ahead of the publication the session is the way to %s: %t", turn, moved, before)
				}
				setServingIndex(near.Client, x)
			})
			if way(moved) != (owner == 1) || !way(far.in6()) {
				t.Errorf("turn %d: the session is the way to %s: %t, and to its peer's own address: %t", turn, moved, way(moved), way(far.in6()))
			}
		}
		// a sweep under the document that stays in force
		near.sessions.revoke()
		if near.speaker.owners != near.index() {
			t.Error("the sweep took the owners from the speaker")
		}
	})(t)
}

// a node that goes ends what is direct in each state of an attempt within the time a close may take, and begins nothing until it is back
func TestNodeThatGoesLeavesNothingDirect(t *testing.T) {
	for _, end := range []string{"down", "stop"} {
		for i, step := range append(slices.Clone(directSteps), directStep{name: "a session"}) {
			t.Run(end+", "+step.name, bubble.Run(func(t *testing.T) {
				for which := range 2 {
					m := newDirectMesh(t, nodeSpecs(2)...)
					m.wire(t)
					near, far := m.nodes[0], m.nodes[1]
					going := m.nodes[which]
					var left atomic.Bool
					done, began := make(chan struct{}), time.Time{}
					leave := func() {
						began = time.Now()
						// the sessions that carry the exchanges go with the node
						m.within(func() { m.lose = func(message exchangeMessage) bool { return !message.link } })
						go func() {
							defer close(done)
							if end == "stop" {
								going.stops()
							}
							going.sessions.closeAll()
						}()
					}
					m.within(func() {
						m.passed = func(message exchangeMessage) {
							if step.is(message, near) && left.CompareAndSwap(false, true) {
								leave()
							}
						}
					})
					m.runs(t)
					near.wants(far.in6())
					if i == len(directSteps) {
						paired(t, near, far)
						leave()
					}
					<-done
					if took := time.Since(began); took > 4*time.Second {
						t.Errorf("node %d took %s to go", which, took)
					}
					time.Sleep(time.Until(began.Add(4 * time.Second)))
					synctest.Wait()
					going.left(t)
					if len(going.speaker.neighbors()) != 0 {
						t.Errorf("node %d keeps a direct session", which)
					}
					if end == "down" {
						// the set lists the session with the relay until its close is over, so there is a way to ask until then
						going.hold(t, relayPath, func(sealed [][]byte) error { m.carry(sealed); return nil })
						begun := len(m.begun(going, began))
						going.wants(m.nodes[1-which].in6())
						if len(m.begun(going, began)) != begun {
							t.Errorf("node %d asks while it is down", which)
						}
						m.within(func() { m.lose = nil })
						other := m.nodes[1-which]
						ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
						if _, err := other.asks(ctx, other.in6(), going.in6(), going.id); err == nil {
							t.Errorf("node %d takes an exchange while it is down", which)
						}
						cancel()
						going.left(t)
					}
					near.stops()
					far.stops()
				}
			}))
		}
	}
}

// a node that goes in the handshake of an exchange leaves nothing of it at either end once a close had its time, no goroutine, no SPI and no mux
// nor does one that goes while the exchange waits for the answer to its Delete, since the two ends share no cipher
func TestNodeThatGoesLeavesNothingHalfOpen(t *testing.T) {
	for i := range stepQuestion + 1 {
		step, name := directSteps[min(i, stepProved)], directSteps[i].name
		if i == stepQuestion {
			name = "the Delete after a refused Child SA"
		}
		t.Run(name, bubble.Run(func(t *testing.T) {
			m := newDirectMesh(t, nodeSpecs(2)...)
			near, far, start := m.nodes[0], m.nodes[1], time.Now()
			if i == stepQuestion {
				for n, cipher := range map[*directNode]string{near: "aes256gcm", far: "chacha20poly1305"} {
					cfg := *n.config()
					cfg.Cap.Crypto = &ike.Crypto{ESP: ike.ESPSuites{Cipher: []string{cipher}}}
					n.serving.Store(&servingState{cfg: &cfg, index: n.index()})
				}
			}
			muxes := make(map[*directNode][]*transport.Mux)
			for _, n := range m.nodes {
				contact := n.sessions.contact
				n.sessions.contact = func(sess *ike.Session, peer identity.Identity) bool {
					n.mu.Lock()
					defer n.mu.Unlock()
					muxes[n] = append(muxes[n], sess.Mux())
					return contact(sess, peer)
				}
			}
			m.runs(t)
			before := len(bubbled())
			m.within(func() {
				m.passed = func(message exchangeMessage) {
					if step.is(message, near) {
						m.silent()
					}
				}
			})
			near.wants(far.in6())
			opened := len(bubbled())
			near.sessions.closeAll()
			far.sessions.closeAll()
			after(start, 2100*time.Millisecond)
			if left := len(bubbled()); opened == before || left != before {
				t.Errorf("%d goroutines more ran in step %d, and %d are left once the nodes are down", opened-before, i, left-before)
			}
			spi := m.sent()[0].spi
			for _, n := range m.nodes {
				n.left(t)
				probe, err := n.direct.ipv6.NewMuxFrom(transport.Pair{Local: n.in6(), Remote: netip.AddrPortFrom(m.nodes[0].in6(), transport.OverlayPort)})
				if err != nil {
					t.Fatal(err)
				}
				if err := probe.RegisterIKE(spi); err != nil {
					t.Errorf("%s still holds the SPI of the exchange: %v", n.id, err)
				}
				_ = probe.Close()
				for _, mux := range muxes[n] {
					if !mux.IsClosed() {
						t.Errorf("%s still holds a mux of the exchange", n.id)
					}
				}
			}
		}))
	}
}

// the end of run ends an attempt as a node that leaves does, and nothing is left or counted as a failure
func TestAttemptEndsWithRunWithoutAFailure(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		m := newDirectMesh(t, nodeSpecs(2)...)
		near, far := m.nodes[0], m.nodes[1]
		m.silent()
		m.runs(t)
		near.wants(far.in6())
		if near.underWay() != 1 {
			t.Fatal("no attempt began")
		}
		near.stops()
		near.left(t)
		if near.failed(t, far) {
			t.Error("the attempt counts as a failure")
		}
	})(t)
}
