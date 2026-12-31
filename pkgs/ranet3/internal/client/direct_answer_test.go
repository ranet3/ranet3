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
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/ike"
	"ranet3.com/pkgs/ranet3/internal/bubble"
	"ranet3.com/pkgs/ranet3/internal/handoff"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/transport"
	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

// in6 is the node's IPv6 address in the overlay
func (n *directNode) in6() netip.Addr { return netip.MustParseAddr(n.overlay[0]) }

// linked is the node's addresses on the link, with its port
func (n *directNode) linked() (out []netip.AddrPort) {
	for _, text := range n.link {
		out = append(out, netip.AddrPortFrom(netip.MustParsePrefix(text).Addr(), n.port))
	}
	return out
}

// asks opens an exchange from one address to another as the asking end does, and runs it until the test ends
func (n *directNode) asks(ctx context.Context, from, to netip.Addr, far identity.Identity) (*ike.Session, error) {
	hub := n.direct.ipv6
	if to.Is4() {
		hub = n.direct.ipv4
	}
	sess, err := ike.InitiateContext(ctx, ike.PeerConfig{Hub: hub.Hub, Pair: transport.Pair{Local: from, Remote: netip.AddrPortFrom(to, transport.OverlayPort)},
		Local: n.id.At("0"), Remote: far.At("0"), Authority: n.keysToward(far, from, to), LinkExchange: true, InitialContact: n.direct.contact})
	if err == nil {
		go func() { _ = sess.Run(context.WithoutCancel(ctx)) }()
	}
	return sess, err
}

// keysToward is the authority of an attempt with far between two overlay addresses that a test makes in place of the table
func (n *directNode) keysToward(far identity.Identity, own, other netip.Addr) ike.Authority {
	return n.direct.authority(&directAttempt{Attempt: &handoff.Attempt{Node: far.Node()}, own: own, other: other})
}

// opened is asks between the overlay addresses of IPv6, which has to prove both ends
func (m *directMesh) opened(t *testing.T, near, far *directNode) *ike.Session {
	t.Helper()
	sess, err := near.asks(t.Context(), near.in6(), far.in6(), far.id)
	if err != nil {
		t.Fatalf("%s opened no exchange with %s: %v", near.id, far.id, err)
	}
	// the end that answers takes the exchange only after its proof is on the way
	synctest.Wait()
	return sess
}

// question asks what address of the other end reaches one of listed
func question(t *testing.T, sess *ike.Session, listed ...netip.AddrPort) (ike.LinkAnswer, ike.TagKey) {
	t.Helper()
	answer, key, err := sess.AskLink(t.Context(), listed)
	if err != nil {
		t.Fatal(err)
	}
	return answer, key
}

// dials is the asking end's handshake on the link, whose session has the routes of this node as one of its own would
func (n *directNode) dials(ctx context.Context, far *directNode, answer ike.LinkAnswer, key ike.TagKey) (*ike.Session, error) {
	sess, err := ike.InitiateContext(ctx, ike.PeerConfig{Hub: n.hub, Pair: transport.Pair{Local: answer.Asker.Addr(), Remote: answer.Answerer},
		Local: n.id.At("0"), Remote: far.id.At("0"), Authority: n.keysToward(far.id, n.in6(), far.in6()), Tag: &key, InitialContact: n.direct.contact})
	if err == nil {
		n.speaker.AddDirectPeer(&netstack.Peer{ID: directPath(far.id, n.id)}, far.id, 0)
		go func() { _ = sess.Run(context.WithoutCancel(ctx)) }()
	}
	return sess, err
}

// directWith is the direct session the node holds with peer
func (n *directNode) directWith(peer identity.Identity) *liveSession {
	n.sessions.mu.Lock()
	defer n.sessions.mu.Unlock()
	return n.sessions.live[directPath(peer, n.id)]
}

// underWay is how many attempts and refusals the node holds, without the exchanges whose peer has not proved itself
func (n *directNode) underWay() (count int) {
	n.sessions.mu.Lock()
	defer n.sessions.mu.Unlock()
	for _, a := range n.direct.attempts {
		if a.exchange != nil || a.settled != nil {
			count++
		}
	}
	return count
}

// only is the one attempt the node holds
func (n *directNode) only(t *testing.T) *directAttempt {
	t.Helper()
	synctest.Wait()
	n.sessions.mu.Lock()
	defer n.sessions.mu.Unlock()
	if len(n.direct.attempts) != 1 {
		t.Fatalf("%s holds %d attempts, want 1", n.id, len(n.direct.attempts))
	}
	return slices.Collect(maps.Values(n.direct.attempts))[0]
}

// givesUp has the node end its attempt with peer
func (n *directNode) givesUp(t *testing.T, peer *directNode) {
	t.Helper()
	n.sessions.mu.Lock()
	defer n.sessions.mu.Unlock()
	for _, a := range n.direct.attempts {
		if a.Node == peer.id {
			a.end()
			return
		}
	}
	t.Fatalf("%s has no attempt with %s", n.id, peer.id)
}

// left fails the test where anything of an attempt is still there, or of a session that ended, and where a session keeps the exchange that led to it
func (n *directNode) left(t *testing.T) {
	t.Helper()
	n.sessions.mu.Lock()
	held := len(n.direct.attempts)
	for _, session := range n.direct.peers {
		closing := false
		for live := range n.sessions.closing {
			closing = closing || live.direct == session
		}
		if live := n.sessions.live[session.peer.ID]; !closing && (live == nil || live.direct != session) {
			t.Errorf("%s still knows the peer of a session that ended", n.id)
		}
	}
	for path, live := range n.sessions.live {
		if live.direct != nil && live.direct.attempt.exchange != nil {
			t.Errorf("%s keeps the closed exchange beside the session at %s", n.id, path)
		}
	}
	n.sessions.mu.Unlock()
	if contacts := n.contacts(); held != 0 || contacts != 0 {
		t.Errorf("%s still holds %d attempts and %d handshakes", n.id, held, contacts)
	}
}

// failed reports whether the node counts a failure against peer, by its delay after one more
// it comes last in a test, since the times it gives the table lie ahead of the clock
func (n *directNode) failed(t *testing.T, peer *directNode) bool {
	t.Helper()
	// an exchange still open is over then
	time.Sleep(22 * time.Second)
	synctest.Wait()
	n.sessions.mu.Lock()
	defer n.sessions.mu.Unlock()
	table, later := n.direct.table, n.direct.now()+2*time.Minute
	table.Demand(peer.id, peer.in6(), later)
	later += 10 * time.Second
	attempt := table.Ask(later, func(node identity.Identity) bool { return node == peer.id })
	if attempt == nil {
		t.Fatalf("%s still has an attempt with %s", n.id, peer.id)
	}
	table.Fail(attempt, later)
	table.Release(attempt)
	return table.Demand(peer.id, peer.in6(), later+63*time.Second+30*time.Second) == handoff.Delayed
}

// contacts is how many handshakes the node counts for INITIAL_CONTACT that no session came of yet
func (n *directNode) contacts() int {
	n.sessions.mu.Lock()
	defer n.sessions.mu.Unlock()
	return len(n.sessions.handshakes)
}

func TestAnsweredQuestionLeadsToADirectSession(t *testing.T) {
	for _, overlay := range []int{0, 1} {
		for _, link := range []int{0, 1} {
			specs := nodeSpecs(2)
			t.Run(specs[1].overlay[overlay]+" "+specs[1].link[link], bubble.Run(func(t *testing.T) {
				m := newDirectMesh(t, specs...)
				near, far := m.nodes[0], m.nodes[1]
				m.runs(t)
				from, to := netip.MustParseAddr(near.overlay[overlay]), netip.MustParseAddr(far.overlay[overlay])
				exchange, err := near.asks(t.Context(), from, to, far.id)
				if err != nil {
					t.Fatal(err)
				}
				answer, key := question(t, exchange, near.linked()[link])
				if want := (ike.LinkAnswer{Asker: near.linked()[link], Answerer: far.linked()[link]}); answer != want {
					t.Fatalf("the question drew %v, want %v", answer, want)
				}
				sess, err := near.dials(t.Context(), far, answer, key)
				if err != nil {
					t.Fatal(err)
				}
				synctest.Wait()
				live := far.directWith(near.id)
				path := near.id.String() + "@"
				if live == nil || live.direct == nil || live.peer != near.id.At("0") || live.session.Mux().Endpoint().AddrPort() != answer.Asker || live.session.Mux().Endpoint().Local() != answer.Answerer.Addr() {
					t.Fatalf("the answering end holds %v, want the session between the pair", live)
				}
				if got := far.speaker.neighbors(); !slices.Equal(got, []string{path}) || len(far.speaker.registered()) != 1 || far.speaker.registered()[0].marks != 1 || far.speaker.registered()[0].remote.Node() != near.id {
					t.Errorf("the speaker hears %q over %d registrations, want %q over one whose link is marked up once", got, len(far.speaker.registered()), path)
				}
				if got := recorded(far.events, "ike.session.established"); len(got) != 1 || got[0].Peer != path {
					t.Errorf("the events have the session as %v, want it at %q", got, path)
				}
				// the exchange holds its place until it closed, whatever it led to
				if held := far.underWay(); held != 1 {
					t.Errorf("beside the session the answering end holds %d attempts, want the one whose exchange is open", held)
				}
				closeSession(exchange)
				synctest.Wait()
				if held, contacts := far.underWay(), far.contacts(); held != 0 || contacts != 0 || far.directWith(near.id) != live {
					t.Errorf("after the exchange the answering end holds %d attempts and %d handshakes, want none and the session", held, contacts)
				}
				closeSession(sess)
				synctest.Wait()
				if got := far.speaker.neighbors(); far.directWith(near.id) != nil || len(got) != 0 {
					t.Errorf("after its Delete the session is still held or heard at %q", got)
				}
			}))
		}
	}
}

func TestAnswerSaysWhyItNamesNoPair(t *testing.T) {
	for name, test := range map[string]struct {
		// before runs ahead of the exchange and after between its proof and the question
		// a new trust document ends the exchange, and the question can come before that end
		before, after func(t *testing.T, m *directMesh, far *directNode)
		listed        func(near *directNode) []netip.AddrPort
		want          ike.LinkResult
		// fails is whether the answering end counts a failure
		fails bool
	}{
		"no address on its link": {listed: func(near *directNode) []netip.AddrPort {
			return []netip.AddrPort{netip.AddrPortFrom(netip.MustParseAddr("203.0.113.1"), near.port)}
		}, want: ike.LinkNoneShared, fails: true},
		"a port the record does not sign": {listed: func(near *directNode) []netip.AddrPort {
			return []netip.AddrPort{netip.AddrPortFrom(near.linked()[0].Addr(), near.port+1)}
		}, want: ike.LinkRefused},
		"a configured session": {before: func(t *testing.T, m *directMesh, far *directNode) {
			far.sessions.mu.Lock()
			defer far.sessions.mu.Unlock()
			far.sessions.live["example/node-001:1@1"] = &liveSession{session: &ike.Session{}, peer: m.nodes[0].id.At("1"), local: far.id.At("1"), key: m.nodes[0].keys[0].Public(), pmtu: testDriver(t, "example/node-001:1@1")}
		}, want: ike.LinkConfiguredSession},
		"its overlay address moved": {after: func(t *testing.T, m *directMesh, far *directNode) {
			records := m.records()
			moved := signedRecord(t, directThird, signersOf(3), nil)
			moved.Addresses, records[0].Addresses = records[0].Addresses, nil
			setServingIndex(far.Client, signedIndex(t, append(records, moved)...))
		}, want: ike.LinkRefused},
		"its key became another's too": {after: func(t *testing.T, m *directMesh, far *directNode) {
			setServingIndex(far.Client, signedIndex(t, append(m.records(), signedRecord(t, directThird, m.nodes[0].keys, nil))...))
		}, want: ike.LinkRefused},
		"this end's key became another's too": {after: func(t *testing.T, m *directMesh, far *directNode) {
			setServingIndex(far.Client, signedIndex(t, append(m.records(), signedRecord(t, directThird, far.keys, nil))...))
		}, want: ike.LinkRefused},
		"this host's address went a moment ago": {before: func(t *testing.T, m *directMesh, far *directNode) { m.link.Hold(far.hub) }, want: ike.LinkRefused, fails: true},
		"its interface went a moment ago": {after: func(t *testing.T, m *directMesh, far *directNode) {
			reads, interfaceOf := 0, far.direct.interfaceOf
			far.direct.interfaceOf = func(name string) (*net.Interface, error) {
				// the third is that of the pair, behind one for the addresses of each family
				if name == "lan" {
					if reads++; reads > 2 {
						return nil, net.UnknownNetworkError(name)
					}
				}
				return interfaceOf(name)
			}
		}, want: ike.LinkRefused},
	} {
		t.Run(name, bubble.Run(func(t *testing.T) {
			m := newDirectMesh(t, nodeSpecs(2)...)
			near, far := m.nodes[0], m.nodes[1]
			if test.before != nil {
				test.before(t, m, far)
			}
			m.runs(t)
			exchange := m.opened(t, near, far)
			if test.after != nil {
				test.after(t, m, far)
			}
			listed := near.linked()
			if test.listed != nil {
				listed = test.listed(near)
			}
			if answer, _ := question(t, exchange, listed...); answer != (ike.LinkAnswer{Result: test.want}) {
				t.Errorf("the question drew %v, want %d", answer, test.want)
			}
			closeSession(exchange)
			synctest.Wait()
			far.left(t)
			if failed := far.failed(t, near); failed != test.fails {
				t.Errorf("the end that answered counts a failure: %t, want %t", failed, test.fails)
			}
		}))
	}
}

// an end that reads its interface once more after it chose its address there, and finds it gone, counts no failure
func TestInterfaceThatGoesAfterTheChoiceIsNoFailure(t *testing.T) {
	for which, after := range []directStep{directSteps[stepQuestion+1], directSteps[stepQuestion]} {
		t.Run([]string{"the end that asks", "the end that answers"}[which], bubble.Run(func(t *testing.T) {
			m := newDirectMesh(t, nodeSpecs(2)...)
			// so the end that answers has read its interfaces for its observers ahead of the question
			m.flight = messageFlight
			near, far, moves := m.nodes[0], m.nodes[1], m.nodes[which]
			var arrived atomic.Bool
			reads, interfaceOf := 0, moves.direct.interfaceOf
			moves.direct.interfaceOf = func(name string) (*net.Interface, error) {
				// one for the addresses of each family, and then that of the pair
				if arrived.Load() && name == "lan" {
					if reads++; reads > 2 {
						return nil, net.UnknownNetworkError(name)
					}
				}
				return interfaceOf(name)
			}
			m.within(func() {
				m.passed = func(message exchangeMessage) {
					if after.is(message, near) {
						arrived.Store(true)
					}
				}
			})
			m.runs(t)
			near.wants(far.in6())
			time.Sleep(time.Second)
			synctest.Wait()
			if reads != 3 || near.directWith(far.id) != nil {
				t.Fatalf("the interface was read %d times, and a session is held: %t", reads, near.directWith(far.id) != nil)
			}
			if moves.failed(t, m.nodes[1-which]) {
				t.Error("the end without its interface counts a failure")
			}
		}))
	}
}

// a question after the end of its attempt draws what ended it first, so one after a configured session came draws that it is held, which is no failure at the end that asks
func TestQuestionAfterTheEndDrawsItsReason(t *testing.T) {
	for first, want := range map[stopReason]ike.LinkResult{byConfigured: ike.LinkConfiguredSession, byForbidden: ike.LinkRefused} {
		t.Run(fmt.Sprint(want), bubble.Run(func(t *testing.T) {
			m := newDirectMesh(t, nodeSpecs(2)...)
			near, far := m.nodes[0], m.nodes[1]
			m.runs(t)
			m.opened(t, near, far)
			a := far.only(t)
			for _, why := range []stopReason{first, byConfigured, byForbidden} {
				if why == byConfigured {
					far.configures(t, near)
					continue
				}
				far.sessions.mu.Lock()
				far.direct.stop(a, why)
				far.sessions.mu.Unlock()
			}
			answer := far.direct.answer(t.Context(), t.Context(), a, ike.LinkQuestion{From: netip.AddrPortFrom(near.in6(), transport.OverlayPort), Listed: near.linked()})
			if answer != (ike.LinkAnswer{Result: want}) {
				t.Errorf("the question drew %v, want %v", answer, want)
			}
		}))
	}
}

// a copy of a request draws the kept answer again between the two addresses of the first request, and nothing between any others, however many come
func TestRepeatBetweenOtherAddressesDrawsNothing(t *testing.T) {
	specs, ways := strayWays()
	for name, way := range ways {
		for which, kind := range map[string]ike.ExchangeType{"the proof": ike.IKE_AUTH, "the question": ike.INFORMATIONAL} {
			t.Run(which+" "+name, bubble.Run(func(t *testing.T) {
				m := newDirectMesh(t, specs...)
				near, far := m.nodes[0], m.nodes[1]
				var again func()
				m.within(func() {
					m.queue = func(message exchangeMessage, arrives func()) {
						if message.by == near && message.kind == kind && !message.answer && again == nil {
							again = arrives
						}
						arrives()
					}
				})
				m.runs(t)
				exchange := m.opened(t, near, far)
				if kind == ike.INFORMATIONAL {
					question(t, exchange, near.linked()...)
				}
				synctest.Wait()
				m.stray(way, kind)
				before := len(m.sent())
				for range 8 {
					again()
					synctest.Wait()
				}
				if drew := len(m.sent()) - before; drew != 0 {
					t.Errorf("eight copies drew %d messages", drew)
				}
				m.stray(strayWay{}, kind)
				again()
				synctest.Wait()
				if drew := len(m.sent()) - before; drew != 1 {
					t.Errorf("a copy between the two addresses drew %d messages, want the answer again", drew)
				}
			}))
		}
	}
}

// a question whose attempt ends once the pair is chosen draws the reason and no pair, since nobody would answer the dial
func TestEndAfterTheChoiceDrawsNoPair(t *testing.T) {
	for why, want := range map[stopReason]ike.LinkResult{byConfigured: ike.LinkConfiguredSession, byForbidden: ike.LinkRefused} {
		t.Run(fmt.Sprint(want), bubble.Run(func(t *testing.T) {
			m := newDirectMesh(t, nodeSpecs(2)...)
			near, far := m.nodes[0], m.nodes[1]
			m.runs(t)
			exchange := m.opened(t, near, far)
			a := far.only(t)
			reads, interfaceOf := 0, far.direct.interfaceOf
			far.direct.interfaceOf = func(name string) (*net.Interface, error) {
				// one for the addresses of each family, and then that of the pair, which comes under the set's mu
				if name == "lan" {
					if reads++; reads == 3 {
						far.direct.stop(a, why)
					}
				}
				return interfaceOf(name)
			}
			if answer, _ := question(t, exchange, near.linked()...); answer != (ike.LinkAnswer{Result: want}) {
				t.Errorf("the question drew %v, want %v", answer, want)
			}
			time.Sleep(3 * time.Second)
			synctest.Wait()
			far.left(t)
		}))
	}
}

// an AUTH leaves for no exchange that lost the node of one of its overlay addresses since its first request, though its ends have their keys
func TestAnsweringEndSignsForNoAddressThatMoved(t *testing.T) {
	for i, step := range directSteps[:stepProved] {
		for of := range 2 {
			for _, back := range []bool{false, true} {
				// by the document in force as it arrives the first request draws its answer
				if i == 0 && back {
					continue
				}
				t.Run(fmt.Sprintf("%d, %s, the address of node %d, back at once %t", i, step.name, of+1, back), bubble.Run(func(t *testing.T) {
					m := newDirectMesh(t, nodeSpecs(2)...)
					near, far := m.nodes[0], m.nodes[1]
					var reached atomic.Bool
					signed, contact := 0, far.sessions.contact
					far.sessions.contact = func(sess *ike.Session, peer identity.Identity) bool { signed++; return contact(sess, peer) }
					m.within(func() {
						m.passed = func(message exchangeMessage) {
							if step.is(message, near) && reached.CompareAndSwap(false, true) {
								records := m.records()
								records[of].Addresses, records[2].Addresses = nil, records[of].Addresses
								far.serves(signedIndex(t, records...))
								if back {
									far.serves(signedIndex(t, m.records()...))
								}
							}
						}
					})
					m.runs(t)
					near.wants(far.in6())
					time.Sleep(15 * time.Second)
					synctest.Wait()
					if !reached.Load() || signed != 0 {
						t.Errorf("the step was reached: %t, and the end that answers signed %d times", reached.Load(), signed)
					}
					far.left(t)
				}))
			}
		}
	}
}

// only an address one other node holds alone draws an answer, where that node and this one can prove themselves
func TestSourceThatNamesNoNodeDrawsNothing(t *testing.T) {
	for name, test := range map[string]struct {
		from string
		// third is the keys of a third record, which holds 2001:db8::3 beside a range and an address it shares
		third []int
		want  bool
	}{
		"another node's":          {"2001:db8::1", []int{3}, true},
		"nobody's":                {"2001:db8::9", []int{3}, false},
		"in a range":              {"2001:db8:3::1", []int{3}, false},
		"shared":                  {"2001:db8::33", []int{3}, false},
		"this node's own":         {"2001:db8::2", []int{3}, false},
		"of a node without a key": {"2001:db8::1", []int{1}, false},
		"at a node without a key": {"2001:db8::1", []int{2}, false},
	} {
		t.Run(name, bubble.Run(func(t *testing.T) {
			m := newDirectMesh(t, nodeSpecs(2)...)
			near, far := m.nodes[0], m.nodes[1]
			records := m.records()
			records[1].Addresses = append(records[1].Addresses, signedRecord(t, far.id, nil, []string{"2001:db8::33*"}).Addresses...)
			third := signedRecord(t, directThird, nodeSpec(test.third[0]).keys, []string{"2001:db8::3", "2001:db8:3::/48", "2001:db8::33*"}, bothFamilies()...)
			m.sign(append(records, third)...)
			m.runs(t)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			// the asking end signs under its key whatever the document says of it
			sess, err := ike.InitiateContext(ctx, ike.PeerConfig{Hub: near.direct.ipv6.Hub, Pair: transport.Pair{Local: netip.MustParseAddr(test.from), Remote: netip.AddrPortFrom(far.in6(), transport.OverlayPort)},
				Local: near.id.At("0"), LocalPrivateKeys: near.keys, Remote: far.id.At("0"), RemotePublicKeys: ownKeys(near.index(), near.id), LinkExchange: true})
			if test.want {
				// the peer's key is not the one the dial wants, so its AUTH fails there, past the answers this end gave
				if err == nil {
					_ = sess.Mux().Close()
				}
			} else if err == nil {
				t.Error("the exchange was proved")
			}
			m.within(func() {
				if answered := slices.ContainsFunc(m.messages, func(message exchangeMessage) bool { return message.answer }); answered != test.want {
					t.Errorf("the source drew an answer: %t, want %t", answered, test.want)
				}
			})
			if held := far.underWay(); held != 0 && !test.want {
				t.Errorf("the answering end holds %d attempts", held)
			}
		}))
	}
}

// a request that comes while nothing answers draws no answer once something does again, since its sender has given up by then
func TestRequestBetweenTwoRunsDrawsNothing(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		m := newDirectMesh(t, nodeSpecs(2)...)
		near, far := m.nodes[0], m.nodes[1]
		m.runs(t)
		near.stops()
		far.stops()
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		if _, err := near.asks(ctx, near.in6(), far.in6(), far.id); err == nil {
			t.Error("a node that answers nobody took an exchange")
		}
		m.starts(t)
		synctest.Wait()
		m.within(func() {
			if slices.ContainsFunc(m.messages, func(message exchangeMessage) bool { return message.by == far }) {
				t.Error("the node answers a request that came before")
			}
		})
		if _, err := near.asks(t.Context(), near.in6(), far.in6(), far.id); err != nil {
			t.Errorf("the node answers no later request: %v", err)
		}
	})(t)
}

// strayWay is a way of a message after the first request, from moved to reached, each of which is where that request came from or went where it is invalid
type strayWay struct{ moved, reached netip.Addr }

func (m *directMesh) stray(way strayWay, kind ike.ExchangeType) {
	m.within(func() { m.moved, m.reached, m.moves = way.moved, way.reached, kind })
}

// strayWays has the first two of three nodes hold a second address each, and gives the ways an exchange of the first with the second may not go
func strayWays() ([]directSpec, map[string]strayWay) {
	specs := nodeSpecs(3)
	specs[0].overlay, specs[1].overlay = append(specs[0].overlay, "2001:db8::11"), append(specs[1].overlay, "2001:db8::12")
	return specs, map[string]strayWay{
		"from another address of the node": {moved: netip.MustParseAddr("2001:db8::11")},
		"from an address of another node":  {moved: netip.MustParseAddr(specs[2].overlay[0])},
		"to another address of this end":   {reached: netip.MustParseAddr("2001:db8::12")},
	}
}

// an exchange stays with the address of its first request, and a question of the peer from any other one draws none of this end's
func TestQuestionFromAnotherAddressIsRefused(t *testing.T) {
	specs, ways := strayWays()
	for name, way := range ways {
		if !way.moved.IsValid() {
			continue
		}
		t.Run(name, bubble.Run(func(t *testing.T) {
			m := newDirectMesh(t, specs...)
			near, far := m.nodes[0], m.nodes[1]
			m.runs(t)
			exchange := m.opened(t, near, far)
			m.stray(way, ike.INFORMATIONAL)
			if answer, _ := question(t, exchange, near.linked()...); answer != (ike.LinkAnswer{Result: ike.LinkRefused}) {
				t.Errorf("the question drew %v", answer)
			}
		}))
	}
}

// a proof between other addresses than those of the first request draws no AUTH, and ends nothing, so one that comes between those after it is taken
func TestProofBetweenOtherAddressesDrawsNothing(t *testing.T) {
	specs, ways := strayWays()
	for name, way := range ways {
		for _, returns := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, back for the second %t", name, returns), bubble.Run(func(t *testing.T) {
				m := newDirectMesh(t, specs...)
				near, far, proofs := m.nodes[0], m.nodes[1], 0
				m.stray(way, ike.IKE_AUTH)
				m.within(func() {
					m.lose = func(message exchangeMessage) bool {
						if message.kind == ike.IKE_AUTH && !message.answer {
							proofs++
						}
						if returns && proofs == 2 {
							m.moved, m.reached = netip.Addr{}, netip.Addr{}
						}
						return false
					}
				})
				m.runs(t)
				ctx, cancel := context.WithTimeout(t.Context(), 9*time.Second)
				defer cancel()
				_, err := near.asks(ctx, near.in6(), far.in6(), far.id)
				synctest.Wait()
				m.within(func() {
					signed := slices.ContainsFunc(m.messages, func(message exchangeMessage) bool { return message.kind == ike.IKE_AUTH && message.answer })
					if (err == nil) != returns || signed != returns || proofs < 2 {
						t.Errorf("after %d proofs the exchange ended with %v, and the other end signed: %t", proofs, err, signed)
					}
				})
			}))
		}
	}
}

// arrive opens an exchange with to from each node at once, and has nil for one that came to nothing in a time no repeat of a message fits in
func (m *directMesh) arrive(t *testing.T, to *directNode, from ...*directNode) []*ike.Session {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	exchanges := make([]*ike.Session, len(from))
	var opening sync.WaitGroup
	for i, n := range from {
		opening.Go(func() { exchanges[i], _ = n.asks(ctx, n.in6(), to.in6(), to.id) })
	}
	opening.Wait()
	synctest.Wait()
	return exchanges
}

// reserved is how many of the exchanges the node still keeps an ESP SPI of
func (n *directNode) reserved(t *testing.T, exchanges ...*ike.Session) (held int) {
	t.Helper()
	probe, err := n.direct.ipv6.NewMuxFrom(transport.Pair{Local: n.in6(), Remote: netip.AddrPortFrom(n.in6(), transport.OverlayPort)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = probe.Close(); probe.ReleaseESP() }()
	for _, exchange := range exchanges {
		if probe.RegisterESP(exchange.Child().RemoteSPI) != nil {
			held++
		}
	}
	return held
}

func TestKeyExchangesAreBoundedForEachNodeAndInAll(t *testing.T) {
	opened := func(exchanges []*ike.Session) (count int) {
		for _, exchange := range exchanges {
			if exchange != nil {
				count++
			}
		}
		return count
	}
	t.Run("one node", bubble.Run(func(t *testing.T) {
		m := newDirectMesh(t, nodeSpecs(3)...)
		far, near, other := m.nodes[0], m.nodes[1], m.nodes[2]
		m.runs(t)
		if got := opened(m.arrive(t, far, near, near, near, near)); got != 3 {
			t.Errorf("%d exchanges of one node were answered at once, want 3", got)
		}
		if got := opened(m.arrive(t, far, near, other)); got != 1 {
			t.Errorf("%d of two nodes were answered then, want the one of the other", got)
		}
		time.Sleep(10 * time.Second)
		if got := opened(m.arrive(t, far, near)); got != 1 {
			t.Error("after 10 seconds an exchange of the first node was not answered")
		}
	}))
	t.Run("all nodes", bubble.Run(func(t *testing.T) {
		m := newDirectMesh(t, nodeSpecs(35)...)
		m.runs(t)
		if got := opened(m.arrive(t, m.nodes[0], m.nodes[1:34]...)); got != 32 {
			t.Errorf("%d exchanges were answered in one second, want 32", got)
		}
		if got := opened(m.arrive(t, m.nodes[0], m.nodes[34])); got != 1 {
			t.Error("a second later one more was not answered")
		}
	}))
}

// the responders of both families go by one budget, so the exchanges one of them leaves half open bring a cookie to those of the other
func TestExchangesOfBothFamiliesSpendOneBudget(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		m := newDirectMesh(t, nodeSpecs(65)...)
		far := m.nodes[0]
		m.within(func() { m.lose = func(message exchangeMessage) bool { return message.kind == ike.IKE_AUTH } })
		m.runs(t)
		ctx, cancel := context.WithTimeout(t.Context(), 1900*time.Millisecond)
		defer cancel()
		for family := range 2 {
			var opening sync.WaitGroup
			for _, n := range m.nodes[1+32*family:][:32] {
				opening.Go(func() {
					_, _ = n.asks(ctx, netip.MustParseAddr(n.overlay[family]), netip.MustParseAddr(far.overlay[family]), far.id)
				})
			}
			defer opening.Wait()
			time.Sleep(1050 * time.Millisecond)
		}
		requests := make(map[netip.Addr]int)
		m.within(func() {
			for _, message := range m.messages {
				if message.kind == ike.IKE_SA_INIT && !message.answer {
					requests[message.from]++
				}
			}
		})
		for i, n := range m.nodes[1:] {
			family := i / 32
			if got := requests[netip.MustParseAddr(n.overlay[family])]; got != 1+family {
				t.Errorf("%s began over %s with %d requests, want %d", n.id, n.overlay[family], got, 1+family)
			}
		}
	})(t)
}

// each place is taken, an exchange proves itself two seconds late, and ten groups of 32 come after it before the first can be over
// of all these no more than 32 wait for their refusal, the first ones, and each other is closed at once and without a Delete
func TestAtMost32ExchangesWaitForARefusal(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		const places, groups = 32, 10
		m := newDirectMesh(t, nodeSpecs(2+places+places*groups)...)
		far, holders, late := m.nodes[0], m.nodes[1:1+places], m.nodes[1+places]
		start := time.Now()
		m.within(func() {
			m.lose = func(message exchangeMessage) bool {
				return message.from == late.in6() && message.kind == ike.IKE_AUTH && !message.answer && len(m.of(late, ike.IKE_AUTH)) == 1
			}
		})
		m.runs(t)
		held := m.arrive(t, far, holders...)
		time.Sleep(time.Until(start.Add(1050 * time.Millisecond)))
		proved := make(chan *ike.Session, 1)
		go func() {
			sess, _ := late.asks(t.Context(), late.in6(), far.in6(), far.id)
			proved <- sess
		}()
		var waiting []*ike.Session
		for group := range groups {
			time.Sleep(1050 * time.Millisecond)
			from := m.nodes[2+places+group*places:][:places]
			exchanges := m.arrive(t, far, from...)
			if slices.Contains(exchanges, nil) {
				t.Fatalf("an exchange of group %d was not proved", group)
			}
			if group == 0 {
				waiting = exchanges
			} else if kept := far.reserved(t, exchanges...); kept != 0 {
				t.Errorf("%d exchanges of group %d were not closed at once", kept, group)
			}
			if old, taken, all := far.reserved(t, waiting...), far.reserved(t, held...), far.underWay(); old != places || taken != places || all != 2*places {
				t.Fatalf("with group %d the node holds %d exchanges, %d of the first group and %d of those with a place, want 32 of each and no other", group, all, old, taken)
			}
		}
		if sess := <-proved; sess == nil || far.reserved(t, sess) != 0 {
			t.Error("the exchange that proved itself late was not closed at once")
		}
		m.within(func() {
			for _, message := range m.of(far, ike.INFORMATIONAL) {
				if n := m.holders[message.to]; !slices.Contains(m.nodes[1:1+places], n) {
					t.Errorf("%s got a Delete", n.id)
				}
			}
		})
		if answer, _ := question(t, waiting[0], m.nodes[2+places].linked()...); answer != (ike.LinkAnswer{Result: ike.LinkBusy}) {
			t.Errorf("one that waits drew %v, want busy", answer)
		}
		// ten seconds for the question and two for a Delete nobody answers
		after(start, 14500*time.Millisecond)
		if all := far.underWay(); all != places {
			t.Errorf("%d exchanges are held once those that waited are over, want the ones with a place", all)
		}
		after(start, 34*time.Second)
		far.left(t)
		if kept := far.reserved(t, slices.Concat(held, waiting)...); kept != 0 {
			t.Errorf("the node keeps the SPIs of %d exchanges that are over", kept)
		}
	})(t)
}

// of is the messages of kind that n sent over the relay and that answer none
// the mesh's mu is held
func (m *directMesh) of(n *directNode, kind ike.ExchangeType) (sent []exchangeMessage) {
	for _, message := range m.messages {
		if message.by == n && !message.link && message.kind == kind && !message.answer {
			sent = append(sent, message)
		}
	}
	return sent
}

// a place lasts until the close of its exchange, which an unanswered Delete holds up for two seconds, and ten seconds at least
func TestPlaceIsFreeOnceItsExchangeIsClosed(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		m := newDirectMesh(t, nodeSpecs(39)...)
		far, start := m.nodes[0], time.Now()
		m.runs(t)
		held := m.arrive(t, far, m.nodes[1:33]...)
		until := func(at time.Duration) { time.Sleep(time.Until(start.Add(at))); synctest.Wait() }
		drew := func(n *directNode) ike.LinkResult {
			answer, _ := question(t, m.opened(t, n, far), n.linked()...)
			return answer.Result
		}
		closeSession(held[0])
		until(9900 * time.Millisecond)
		if result := drew(m.nodes[33]); result != ike.LinkBusy {
			t.Errorf("before ten seconds the place of an exchange that is over went to another node, which drew %d", result)
		}
		until(10100 * time.Millisecond)
		if result := drew(m.nodes[34]); result != ike.LinkPair {
			t.Errorf("after ten seconds the place is not free, and another node drew %d", result)
		}
		until(12 * time.Second)
		_ = held[1].Mux().Close()
		far.givesUp(t, m.nodes[2])
		until(13900 * time.Millisecond)
		if result := drew(m.nodes[35]); result != ike.LinkBusy {
			t.Errorf("the place of a stopped attempt whose exchange is still open went to another node, which drew %d", result)
		}
		until(14100 * time.Millisecond)
		if result := drew(m.nodes[36]); result != ike.LinkPair {
			t.Errorf("no place is free after the stopped attempt's exchange is closed, and another node drew %d", result)
		}
		// late enough for the liveness checks before it
		until(19900 * time.Millisecond)
		for _, exchange := range held {
			_ = exchange.Mux().Close()
		}
		until(21 * time.Second)
		if result := drew(m.nodes[37]); result != ike.LinkBusy {
			t.Errorf("the place of an exchange that is still open went to another node, which drew %d", result)
		}
		until(22100 * time.Millisecond)
		if result := drew(m.nodes[38]); result != ike.LinkPair {
			t.Errorf("no place is free after the exchanges are closed, and another node drew %d", result)
		}
	})(t)
}

// of two attempts that cross the one of the lower name goes on, whatever number of places is taken
func TestCrossingAttemptsLeaveTheOneOfTheLowerName(t *testing.T) {
	for _, others := range []int{0, 31} {
		for lower, name := range map[bool]string{true: "the lower name asks", false: "the higher name asks"} {
			t.Run(fmt.Sprintf("%s, %d others", name, others), bubble.Run(func(t *testing.T) {
				m := newDirectMesh(t, nodeSpecs(2)...)
				near, far := m.nodes[0], m.nodes[1]
				if !lower {
					near, far = far, near
				}
				m.runs(t)
				own, end := context.WithCancel(t.Context())
				defer end()
				d := far.direct
				far.sessions.mu.Lock()
				for i := range others {
					d.table.Admit(nodeSpec(100+i).id, false, d.now())
				}
				d.table.Demand(near.id, near.in6(), d.now())
				attempt := d.table.Ask(d.now(), func(identity.Identity) bool { return true })
				d.attempts[attempt] = &directAttempt{Attempt: attempt, end: end}
				far.sessions.mu.Unlock()
				answer, _ := question(t, m.opened(t, near, far), near.linked()...)
				want := ike.LinkBusy
				if lower {
					want = ike.LinkPair
				}
				if answer.Result != want || (own.Err() != nil) != lower {
					t.Errorf("the attempt that arrived drew %d, want %d, and this end's own is over: %t, want %t", answer.Result, want, own.Err() != nil, lower)
				}
			}))
		}
	}
}

// the attempt is for the node of the exchange alone, and another member that has its secret and its address gets no session
func TestDialOfAnotherNodeMakesNoSession(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		m := newDirectMesh(t, nodeSpecs(3)...)
		near, far, third := m.nodes[0], m.nodes[1], m.nodes[2]
		m.runs(t)
		answer, key := question(t, m.opened(t, near, far), near.linked()...)
		keys := far.direct.authority(far.only(t))
		for _, n := range []*directNode{near, third} {
			if err := keys(n.id.At("0"), func([]trustdoc.DeviceSigner, []trustdoc.DeviceVerifier) error { return nil }); (err == nil) != (n == near) {
				t.Errorf("asked for keys toward %s the attempt with %s says %v", n.id, near.id, err)
			}
		}
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		_, err := ike.InitiateContext(ctx, ike.PeerConfig{Hub: near.hub, Pair: transport.Pair{Local: answer.Asker.Addr(), Remote: answer.Answerer}, Tag: &key,
			Local: third.id.At("0"), LocalPrivateKeys: third.keys, Remote: far.id.At("0"), RemotePublicKeys: ownKeys(near.index(), far.id)})
		synctest.Wait()
		if err == nil || far.directWith(third.id) != nil || far.directWith(near.id) != nil {
			t.Errorf("the dial ended with %v, and a session is held with the other member: %t", err, far.directWith(third.id) != nil)
		}
	})(t)
}

// configures has the node take a configured session with peer, and returns what the end of that session does
func (n *directNode) configures(t testing.TB, peer *directNode) (release func()) {
	t.Helper()
	path := identity.Path(peer.id.At("1"), n.id.At("1"))
	release, taken := n.sessions.take(path, &liveSession{session: &ike.Session{}, peer: peer.id.At("1"), local: n.id.At("1"), key: peer.keys[0].Public(), pmtu: testDriver(t, path)}, time.Time{}, nil)
	if !taken {
		t.Fatal("the configured session was refused")
	}
	return release
}

// takingTrust runs f under the set's mu as the set asks whether the trust document has the peer of a session
type takingTrust struct {
	ike.Trust
	f func()
}

func (t takingTrust) Keys(id identity.Identity) ([]trustdoc.DeviceVerifier, ike.Family, error) {
	t.f()
	return t.Trust.Keys(id)
}

// the end of an attempt can come after its session's last answer left and before the set takes that session
func TestSessionOfAnAttemptThatIsOverIsRefused(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		m := newDirectMesh(t, nodeSpecs(2)...)
		near, far := m.nodes[0], m.nodes[1]
		m.runs(t)
		answer, key := question(t, m.opened(t, near, far), near.linked()...)
		far.sessions.trust = takingTrust{far.sessions.trust, func() {
			for _, a := range far.direct.attempts {
				far.direct.stop(a, byLostAddress)
			}
		}}
		sess, err := near.dials(t.Context(), far, answer, key)
		if err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if far.directWith(near.id) != nil || len(far.speaker.registered()) != 0 || !sess.Mux().IsClosed() || far.failed(t, near) {
			t.Error("the session was taken, stays open at the other end or counts as a failure")
		}
	})(t)
}

// atProof runs f at the answering end of the handshake on the link, where that end signed and has no session yet
func (n *directNode) atProof(f func()) {
	contact := n.sessions.contact
	n.sessions.contact = func(sess *ike.Session, peer identity.Identity) bool {
		if sess.Mux().Endpoint().AddrPort().Port() != transport.OverlayPort {
			defer f()
		}
		return contact(sess, peer)
	}
}

func TestConfiguredSessionEndsWhatIsDirect(t *testing.T) {
	for name, at := range map[string]string{"an exchange": "opened", "an attempt": "answered", "a session on the link": "proved", "a direct session": "held"} {
		t.Run(name, bubble.Run(func(t *testing.T) {
			m := newDirectMesh(t, nodeSpecs(3)...)
			near, far, third := m.nodes[0], m.nodes[1], m.nodes[2]
			m.runs(t)
			reach := func(now string) {
				if at == now {
					far.configures(t, near)
				}
			}
			far.atProof(func() { reach("proved") })
			other := m.opened(t, third, far)
			exchange := m.opened(t, near, far)
			reach("opened")
			if at != "opened" {
				answer, key := question(t, exchange, near.linked()...)
				reach("answered")
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				// an attempt that ended signs nothing more
				if sess, err := near.dials(ctx, far, answer, key); (err == nil) != (at == "held") {
					t.Fatalf("the dial on the link ended with %v", err)
				} else if at == "held" {
					synctest.Wait()
					if far.directWith(near.id) == nil {
						t.Fatal("no direct session came")
					}
					defer func() { _ = sess.Mux().Close() }()
				}
				reach("held")
			}
			synctest.Wait()
			if live := far.directWith(near.id); live != nil || len(far.speaker.neighbors()) != 0 {
				t.Error("the direct session stays beside the configured one")
			}
			// the exchange of an attempt that led to its session stays until the end that asked closes it
			if over := exchange.Mux().IsClosed(); over != (at != "held") || other.Mux().IsClosed() {
				t.Errorf("the exchange is closed: %t, and that of another node: %t", over, other.Mux().IsClosed())
			}
			if far.failed(t, near) {
				t.Error("the end counts as a failure")
			}
		}))
	}
}

// a configured session that ends the direct one waits for no answer to its Delete, which a dead link never brings, and takes its routes away at once
// a reload that forbids the direct one and a stop still return only behind that close
func TestConfiguredSessionWaitsForNoDeleteOfTheDirectOne(t *testing.T) {
	for name, test := range map[string]struct {
		then func(n *directNode)
		took time.Duration
	}{
		"a reload that forbids it": {func(n *directNode) { n.excludes("lan") }, 0},
		"a stop":                   {func(n *directNode) { n.sessions.closeAll() }, deleteGrace},
	} {
		t.Run(name, bubble.Run(func(t *testing.T) {
			m := newDirectMesh(t, nodeSpecs(2)...)
			m.wire(t)
			near, far := m.nodes[0], m.nodes[1]
			m.runs(t)
			near.wants(far.in6())
			at, _ := paired(t, near, far)
			// past the end of the exchange, so that nothing but the session is left
			time.Sleep(30 * time.Second)
			m.within(func() { m.lose = func(message exchangeMessage) bool { return message.link } })
			start := time.Now()
			near.configures(t, far)
			if took, ended := time.Since(start), at.session.Mux().IsClosed(); took != 0 || ended {
				t.Fatalf("the configured session was taken after %s, want at once, and the direct one had ended by then: %t", took, ended)
			}
			if held := near.speaker.neighbors(); len(held) != 0 {
				t.Errorf("the speaker still has the neighbors %v", held)
			}
			test.then(near)
			if took, ended := time.Since(start), at.session.Mux().IsClosed(); took != test.took || !ended {
				t.Errorf("it returned after %s, want %s, and the direct session had ended by then: %t", took, test.took, ended)
			}
			synctest.Wait()
			near.left(t)
		}))
	}
}

// a direct session that begins while the Delete of the one before it waits for its answer is another one, and the end of that close takes nothing from it
func TestDirectSessionBeginsBesideTheCloseOfTheLastOne(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		m := newDirectMesh(t, nodeSpecs(2)...)
		m.wire(t)
		near, far := m.nodes[0], m.nodes[1]
		m.runs(t)
		near.wants(far.in6())
		last, _ := paired(t, near, far)
		// past the wait after an exchange at both ends
		time.Sleep(30 * time.Second)
		spi := last.session.InitiatorSPI()
		m.within(func() { m.lose = func(message exchangeMessage) bool { return message.link && message.spi == spi } })
		near.configures(t, far)()
		near.wants(far.in6())
		next, answered := paired(t, near, far)
		if next == last || last.session.Mux().IsClosed() {
			t.Fatalf("a new direct session came: %t, and the close of the last one is over: %t, want it to wait", next != last, last.session.Mux().IsClosed())
		}
		time.Sleep(deleteGrace + time.Second)
		synctest.Wait()
		if !last.session.Mux().IsClosed() {
			t.Error("the last session has not ended")
		}
		if near.directWith(far.id) != next || far.directWith(near.id) != answered || next.session.Mux().IsClosed() {
			t.Error("the new session went with the last one")
		}
		if held := near.speaker.neighbors(); !slices.Equal(held, []string{directPath(far.id, near.id)}) {
			t.Errorf("the speaker has the neighbors %v, want the new session", held)
		}
		near.sessions.mu.Lock()
		if closing := len(near.sessions.closing); closing != 0 {
			t.Errorf("%d sessions are still closing", closing)
		}
		near.sessions.mu.Unlock()
		for _, n := range m.nodes {
			n.left(t)
		}
	})(t)
}

// what the trust document says as the set takes a session decides, though both ends signed under the one before
func TestDocumentOfTheAdoptionDecides(t *testing.T) {
	for name, test := range map[string]struct {
		change func(m *directMesh, records []trustdoc.Node) []trustdoc.Node
		taken  bool
	}{
		"the peer's key is another's too": {func(m *directMesh, records []trustdoc.Node) []trustdoc.Node {
			return append(records, signedRecord(m.t, directThird, m.nodes[0].keys, nil))
		}, false},
		"this end's key is another's too": {func(m *directMesh, records []trustdoc.Node) []trustdoc.Node {
			return append(records, signedRecord(m.t, directThird, m.nodes[1].keys, nil))
		}, false},
		"the peer's address moved": {func(m *directMesh, records []trustdoc.Node) []trustdoc.Node {
			records[0].Addresses, records[2].Addresses = nil, records[0].Addresses
			return records
		}, false},
		"this end's address moved": {func(m *directMesh, records []trustdoc.Node) []trustdoc.Node {
			records[1].Addresses, records[2].Addresses = nil, records[1].Addresses
			return records
		}, false},
		"another node came": {func(m *directMesh, records []trustdoc.Node) []trustdoc.Node {
			return append(records, signedRecord(m.t, directThird, signersOf(3), nil))
		}, true},
	} {
		t.Run(name, bubble.Run(func(t *testing.T) {
			m := newDirectMesh(t, nodeSpecs(2)...)
			near, far := m.nodes[0], m.nodes[1]
			m.runs(t)
			answer, key := question(t, m.opened(t, near, far), near.linked()...)
			// between the last answer, which left already, and the set's look at the document
			change := sync.OnceFunc(func() { setServingIndex(far.Client, signedIndex(t, test.change(m, m.records())...)) })
			far.sessions.trust = takingTrust{far.sessions.trust, change}
			if _, err := near.dials(t.Context(), far, answer, key); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
			if taken := far.directWith(near.id) != nil; taken != test.taken || len(far.speaker.registered()) != map[bool]int{true: 1}[test.taken] {
				t.Errorf("the session was taken: %t, over %d registrations, want it taken: %t", taken, len(far.speaker.registered()), test.taken)
			}
			if far.failed(t, near) {
				t.Error("the end counts as a failure")
			}
		}))
	}
}

// whatever the other end stops sending, nothing of an exchange is left 22 seconds after its proof, and a direct session stays
func TestAnsweringEndIsDoneInTime(t *testing.T) {
	for name, test := range map[string]struct {
		asks, dials, fails bool
	}{"no question": {}, "no dial": {asks: true, fails: true}, "no Delete": {asks: true, dials: true}} {
		t.Run(name, bubble.Run(func(t *testing.T) {
			m := newDirectMesh(t, nodeSpecs(2)...)
			near, far, start := m.nodes[0], m.nodes[1], time.Now()
			m.runs(t)
			exchange := m.opened(t, near, far)
			if test.asks {
				answer, key := question(t, exchange, near.linked()...)
				if test.dials {
					if _, err := near.dials(t.Context(), far, answer, key); err != nil {
						t.Fatal(err)
					}
				}
			}
			_ = exchange.Mux().Close()
			time.Sleep(time.Until(start.Add(19900 * time.Millisecond)))
			synctest.Wait()
			if held := far.underWay(); held != 1 {
				t.Errorf("before the 20 seconds of the exchange %d attempts are held, want 1", held)
			}
			time.Sleep(time.Until(start.Add(22 * time.Second)))
			synctest.Wait()
			far.left(t)
			if kept := far.reserved(t, exchange); kept != 0 {
				t.Error("the SPI of the exchange is still reserved")
			}
			if held := far.directWith(near.id) != nil; held != test.dials {
				t.Errorf("the direct session is held: %t, want %t", held, test.dials)
			}
			if failed := far.failed(t, near); failed != test.fails {
				t.Errorf("the end that answered counts a failure: %t, want %t", failed, test.fails)
			}
		}))
	}
}

// a place lasts until the mux of its exchange closed, also where the attempt ends in the very instant the exchange's lifetime does, in which the Delete can get lost
func TestPlaceOutlastsAnExchangeStoppedAtItsLifetime(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		m, lost := newDirectMesh(t, nodeSpecs(2)...), 0
		near, far := m.nodes[0], m.nodes[1]
		m.runs(t)
		const times = 60
		for range times {
			start := time.Now()
			exchange := m.opened(t, near, far)
			a := far.only(t)
			answering := a.exchange
			_ = exchange.Mux().Close()
			time.AfterFunc(time.Until(start.Add(20*time.Second)), a.end)
			after(start, 20*time.Second)
			if held := far.underWay(); held != 1 && !answering.Mux().IsClosed() {
				t.Fatalf("the place is free while the exchange is open, with %d attempts held", held)
			}
			sent := false
			m.within(func() {
				sent = slices.ContainsFunc(m.of(far, ike.INFORMATIONAL), func(message exchangeMessage) bool { return message.at.Equal(start.Add(20 * time.Second)) })
			})
			if !sent {
				lost++
			}
			after(start, 22*time.Second)
			far.left(t)
		}
		t.Logf("the Delete was lost %d times of %d", lost, times)
		if lost == 0 {
			t.Error("no Delete was lost, so the test says nothing of that case")
		}
	})(t)
}

// a mux that closed before the hook runs has its OnClose run at once, which then finds the set's mu free and the entry there
func TestHandshakeOfAClosedMuxLeavesNoEntry(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		m := newDirectMesh(t, nodeSpecs(2)...)
		m.runs(t)
		exchange := m.opened(t, m.nodes[0], m.nodes[1])
		_ = exchange.Mux().Close()
		near := m.nodes[0]
		near.direct.contact(exchange, m.nodes[1].id)
		if contacts := near.contacts(); contacts != 0 {
			t.Errorf("%d handshakes are left", contacts)
		}
	})(t)
}
