// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"crypto"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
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
	"ranet3.com/pkgs/ranet3/internal/packet"
	"ranet3.com/pkgs/ranet3/transport"
	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

// wants has traffic of the node go to each destination at once
func (n *directNode) wants(destinations ...netip.Addr) {
	for _, destination := range destinations {
		n.demands <- destination
	}
	synctest.Wait()
}

// keepsWanting has traffic of the node go to destination each second for as long as the test runs
func (n *directNode) keepsWanting(t *testing.T, destination netip.Addr) {
	go func() {
		for {
			n.demands <- destination
			select {
			case <-t.Context().Done():
				return
			case <-time.After(time.Second):
			}
		}
	}()
	synctest.Wait()
}

// paired fails the test unless the two nodes hold one direct session with each other, and returns it as each of them has it
func paired(t *testing.T, a, b *directNode) (*liveSession, *liveSession) {
	t.Helper()
	at, far := a.directWith(b.id), b.directWith(a.id)
	if at == nil || far == nil {
		t.Fatalf("a direct session is held at %s: %t, and at %s: %t", a.id, at != nil, b.id, far != nil)
	}
	if at.session.Child().LocalSPI != far.session.Child().RemoteSPI || at.dialed == far.dialed {
		t.Fatal("the two hold ends of different sessions")
	}
	return at, far
}

func TestDemandLeadsToADirectSession(t *testing.T) {
	for overlay, demanded := range nodeSpec(2).overlay {
		for _, link := range [][]int{{0}, {1}, {0, 1}} {
			t.Run(fmt.Sprintf("%s, link families %v", demanded, link), bubble.Run(func(t *testing.T) {
				specs := nodeSpecs(2)
				for i, spec := range specs {
					specs[i].link = nil
					for _, family := range link {
						specs[i].link = append(specs[i].link, spec.link[family])
					}
				}
				m := newDirectMesh(t, specs...)
				near, far := m.nodes[0], m.nodes[1]
				m.runs(t)
				near.wants(netip.MustParseAddr(demanded))
				at, answered := paired(t, near, far)
				if at.session.InitialContact() || answered.session.InitialContact() {
					t.Error("INITIAL_CONTACT went out while the exchange was open")
				}
				if mux := at.session.Mux().Endpoint(); mux.AddrPort() != far.linked()[0] || mux.Local() != near.linked()[0].Addr() {
					t.Errorf("the session goes from %s to %s, want %s to %s", mux.Local(), mux.AddrPort(), near.linked()[0].Addr(), far.linked()[0])
				}
				if at.peer != far.id.At("0") || at.local != near.id.At("0") {
					t.Errorf("the session is of %s with %s, want the first endpoint of each", at.local, at.peer)
				}
				for _, n := range m.nodes {
					n.left(t)
					if len(n.speaker.registered()) != 1 || len(n.speaker.neighbors()) != 1 {
						t.Errorf("%s registered %d neighbors and has %v", n.id, len(n.speaker.registered()), n.speaker.neighbors())
					}
				}
				m.within(func() {
					for _, message := range m.messages {
						if message.to != netip.MustParseAddr(specs[0].overlay[overlay]) && message.to != netip.MustParseAddr(demanded) {
							t.Errorf("a message of the exchange went to %s", message.to)
						}
					}
				})
				// traffic that goes on begins nothing beside the session
				sent := len(m.sent())
				near.keepsWanting(t, netip.MustParseAddr(demanded))
				far.keepsWanting(t, netip.MustParseAddr(specs[0].overlay[overlay]))
				time.Sleep(5 * time.Minute)
				synctest.Wait()
				if at != near.directWith(far.id) || len(m.sent()) != sent {
					t.Errorf("beside the session %d messages of an exchange were sent", len(m.sent())-sent)
				}
			}))
		}
	}
}

// two nodes whose one key is of an ML-DSA set get a session under lists of that set, one hybrid and one cipher alone, with pq.sig and pq.kex required
// the exchange and the handshake on the link go by the same lists, so neither can run anything else
func TestMLDSAKeysAloneLeadToADirectSession(t *testing.T) {
	const kex = "x25519+mlkem768"
	for _, test := range []struct {
		set    trustdoc.DeviceAlgorithm
		cipher string
	}{{trustdoc.MLDSA44, "aes256gcm"}, {trustdoc.MLDSA65, "chacha20poly1305"}, {trustdoc.MLDSA87, "aes256gcm"}} {
		info, err := test.set.Info()
		if err != nil {
			t.Fatal(err)
		}
		t.Run(info.Name, bubble.Run(func(t *testing.T) {
			specs := nodeSpecs(2)
			for i := range specs {
				key, _ := localMLDSAAuthority(t, test.set, byte(i+1))
				specs[i].keys = []trustdoc.DeviceSigner{{Algorithm: test.set, Key: key}}
				specs[i].crypto = &ike.Crypto{
					IKE: ike.IKESuites{Cipher: []string{test.cipher}, Kex: []string{kex}, Sig: []string{info.Name}, PQ: ike.PQPolicy{Kex: "required", Sig: "required"}},
					ESP: ike.ESPSuites{Cipher: []string{test.cipher}},
				}
			}
			m := newDirectMesh(t, specs...)
			near, far := m.nodes[0], m.nodes[1]
			m.runs(t)
			near.wants(far.in6())
			at, answered := paired(t, near, far)
			for _, live := range []*liveSession{at, answered} {
				if local, remote := live.session.Auth(); local != test.set || remote != test.set {
					t.Errorf("%s proved itself under %v and its peer under %v, want %s", live.local, local, remote, info.Name)
				}
				if suite := live.session.Suite(); suite.IKECipher != test.cipher || suite.IKEKex != kex || suite.ESPCipher != test.cipher {
					t.Errorf("%s runs %s and %s, want %s with %s", live.local, suite.IKE(), suite.ESP(), test.cipher, kex)
				}
			}
			for _, n := range m.nodes {
				n.left(t)
			}
		}))
	}
}

// the messages of an exchange go through the session of the ordinary route, whose lookup takes the set's mu, so nothing may send one with that held
func TestAttemptGoesThroughTheSessionOfTheOrdinaryRoute(t *testing.T) {
	m := newDirectMesh(t, nodeSpecs(2)...)
	near, far := m.nodes[0], m.nodes[1]
	m.starts(t)
	near.demands <- far.in6()
	waitFor(t, convergeBudget, "the direct session", func() bool { return near.directWith(far.id) != nil && far.directWith(near.id) != nil })
	paired(t, near, far)
	waitFor(t, convergeBudget, "the end of the exchange", func() bool { return near.underWay() == 0 && far.underWay() == 0 })
	// one that waits for its question gets its Delete as a document forbids it
	exchange, err := near.asks(t.Context(), netip.MustParseAddr(near.overlay[1]), netip.MustParseAddr(far.overlay[1]), far.id)
	if err != nil {
		t.Fatal(err)
	}
	near.direct.networkChanged()
	x := signedIndex(t, append(m.records(), signedRecord(t, directThird, near.keys, nil))...)
	far.serves(x)
	waitFor(t, convergeBudget, "the end of the session and the exchange", func() bool {
		return near.directWith(far.id) == nil && far.directWith(near.id) == nil && far.underWay() == 0 && exchange.Mux().IsClosed()
	})
	for _, n := range m.nodes {
		n.sessions.closeAll()
	}
}

// no message leaves unless traffic of this host goes to an address another node holds alone, and both can prove themselves
func TestNothingIsAskedWithoutReason(t *testing.T) {
	peer := nodeSpec(2).overlay[0]
	for name, test := range map[string]struct {
		change func(t *testing.T, m *directMesh)
		wants  string
		asks   bool
		// dropped is whether the demand makes no attempt due, since traffic would bring such an attempt again each second and never a failure
		dropped bool
	}{
		"another node's address": {wants: peer, asks: true},
		"no traffic":             {},
		"this node's address":    {wants: nodeSpec(1).overlay[0], dropped: true},
		"nobody's address":       {wants: "2001:db8::99", dropped: true},
		"an address in a range":  {wants: "2001:db8:3::1", dropped: true},
		"a shared address":       {wants: "2001:db8::33", dropped: true},
		"no address on a link": {wants: peer, change: func(t *testing.T, m *directMesh) {
			m.setLink(m.nodes[0])
		}},
		"no port of its own on the link": {wants: peer, change: func(t *testing.T, m *directMesh) {
			records := m.records()
			for i := range records[0].Endpoints {
				records[0].Endpoints[i].Port++
			}
			m.sign(records...)
		}},
		"no key of its own": {wants: peer, dropped: true, change: func(t *testing.T, m *directMesh) {
			m.sign(append(m.records(), signedRecord(t, directThird, m.nodes[0].keys, nil))...)
		}},
		"no key of its own at the other node": {wants: peer, dropped: true, change: func(t *testing.T, m *directMesh) {
			m.sign(append(m.records(), signedRecord(t, directThird, m.nodes[1].keys, nil))...)
		}},
		"a configured session": {wants: peer, change: func(t *testing.T, m *directMesh) {
			m.nodes[0].configures(t, m.nodes[1])
		}},
		"no route but over a direct session": {wants: peer, change: func(t *testing.T, m *directMesh) {
			for _, address := range m.nodes[1].overlay {
				m.nodes[0].speaker.lost = append(m.nodes[0].speaker.lost, netip.MustParseAddr(address))
			}
		}},
	} {
		t.Run(name, bubble.Run(func(t *testing.T) {
			m := newDirectMesh(t, nodeSpecs(2)...)
			near := m.nodes[0]
			if test.change != nil {
				test.change(t, m)
			} else {
				records := m.records()
				records[1].Addresses = append(records[1].Addresses, signedRecord(t, near.id, nil, []string{"2001:db8:3::/48", "2001:db8::33*"}).Addresses...)
				m.sign(append(records, signedRecord(t, directThird, signersOf(3), []string{"2001:db8::33*"}))...)
			}
			if test.wants != "" {
				near.direct.demand(netip.MustParseAddr(test.wants))
				if _, waits := near.direct.table.Next(near.direct.now()); waits == test.dropped {
					t.Errorf("an attempt is due: %t, want %t", waits, !test.dropped)
				}
			}
			m.runs(t)
			if test.wants != "" {
				near.wants(netip.MustParseAddr(test.wants))
			}
			time.Sleep(10 * time.Minute)
			synctest.Wait()
			if asked := len(m.sent()) != 0; asked != test.asks {
				t.Errorf("an exchange was begun: %t, want %t", asked, test.asks)
			}
			near.left(t)
		}))
	}
}

// countsReads counts from now on how often the node reads an interface
func (n *directNode) countsReads() *atomic.Int64 {
	reads, interfaceOf := new(atomic.Int64), n.direct.interfaceOf
	n.direct.interfaceOf = func(name string) (*net.Interface, error) {
		reads.Add(1)
		return interfaceOf(name)
	}
	return reads
}

// a read of an interface asks the kernel, and traffic that goes on is a demand each second
func TestTrafficBesideASessionReadsNoInterface(t *testing.T) {
	for name, configured := range map[string]bool{"a configured session": true, "a direct session": false} {
		t.Run(name, bubble.Run(func(t *testing.T) {
			m := newDirectMesh(t, nodeSpecs(2)...)
			near, far := m.nodes[0], m.nodes[1]
			reads := near.countsReads()
			if configured {
				near.configures(t, far)
			}
			m.runs(t)
			if !configured {
				near.wants(far.in6())
				paired(t, near, far)
				if reads.Load() == 0 {
					t.Fatal("the attempt read no interface")
				}
			}
			before := reads.Load()
			near.keepsWanting(t, far.in6())
			time.Sleep(time.Minute)
			synctest.Wait()
			if read := reads.Load() - before; read != 0 {
				t.Errorf("a minute of traffic read an interface %d times", read)
			}
		}))
	}
}

// a change of the network makes many nodes due at once
func TestNodesDueTogetherReadTheLinksOnce(t *testing.T) {
	m := newDirectMesh(t, nodeSpecs(4)...)
	near := m.nodes[0]
	m.setLinks(near, map[string]fakeLink{"lan": {index: 1, flags: net.FlagUp | net.FlagPointToPoint, addresses: []netip.Prefix{netip.MustParsePrefix(near.link[0])}}})
	reads := near.countsReads()
	near.direct.host()
	once := reads.Swap(0)
	for _, other := range m.nodes[1:] {
		near.direct.demand(other.in6())
	}
	near.direct.begin(t.Context())
	if read := reads.Load(); once == 0 || read != once {
		t.Errorf("%d nodes due together read an interface %d times, want %d", len(m.nodes)-1, read, once)
	}
	if _, waits := near.direct.table.Next(near.direct.now()); waits {
		t.Error("a node is still due where no link is usable")
	}
}

// readSigner runs f as a node reads which of its keys count
type readSigner struct {
	crypto.Signer
	f func()
}

func (s readSigner) Public() crypto.PublicKey {
	s.f()
	return s.Signer.Public()
}

// a node that a document drops while traffic to it is looked at has no entry after that document
func TestDemandForANodeThatGoesLeavesNoEntry(t *testing.T) {
	m := newDirectMesh(t, nodeSpecs(2)...)
	near, far := m.nodes[0], m.nodes[1]
	x, read := signedIndex(t, slices.Delete(m.records(), 1, 2)...), false
	near.privateKeys = []trustdoc.DeviceSigner{{Algorithm: near.keys[0].Algorithm, Key: readSigner{near.keys[0].Key, func() {
		if !read {
			read = true
			near.serves(x)
		}
	}}}}
	near.direct.demand(far.in6())
	entries := 0
	near.direct.table.Retain(func(identity.Identity) bool { entries++; return true })
	if !read || entries != 0 {
		t.Errorf("the document came: %t, and the table has %d entries", read, entries)
	}
}

// begun is when the node began each exchange it asked for, from start
func (m *directMesh) begun(n *directNode, start time.Time) (at []time.Duration) {
	seen := make(map[uint64]bool)
	m.within(func() {
		for _, message := range m.of(n, ike.IKE_SA_INIT) {
			if !seen[message.spi] {
				at = append(at, message.at.Sub(start))
			}
			seen[message.spi] = true
		}
	})
	return at
}

// an answer that tells of a session or an attempt has this end wait once, and each failure doubles the wait at the end that counts it
func TestEachAnswerHasItsWait(t *testing.T) {
	for name, test := range map[string]struct {
		change func(t *testing.T, m *directMesh, far *directNode)
		begun  []time.Duration
	}{
		"a configured session": {change: func(t *testing.T, m *directMesh, far *directNode) { far.configures(t, m.nodes[0]) },
			begun: []time.Duration{0, 62 * time.Second, 124 * time.Second, 186 * time.Second}},
		"an attempt": {change: func(t *testing.T, m *directMesh, far *directNode) {
			far.sessions.mu.Lock()
			defer far.sessions.mu.Unlock()
			for i := range 32 {
				far.direct.table.Admit(nodeSpec(100+i).id, false, far.direct.now())
			}
		}, begun: []time.Duration{0, 62 * time.Second, 124 * time.Second, 186 * time.Second}},
		"no shared link": {change: func(t *testing.T, m *directMesh, far *directNode) { m.setLink(far, "203.0.113.2/24", "3fff:2::2/64") },
			begun: []time.Duration{0, 62 * time.Second, 186 * time.Second}},
	} {
		t.Run(name, bubble.Run(func(t *testing.T) {
			m := newDirectMesh(t, nodeSpecs(2)...)
			near, far, start := m.nodes[0], m.nodes[1], time.Now()
			test.change(t, m, far)
			m.runs(t)
			near.keepsWanting(t, far.in6())
			time.Sleep(200 * time.Second)
			synctest.Wait()
			begun := m.begun(near, start)
			for i, at := range begun {
				// a wait ends with the traffic after it
				begun[i] = at.Truncate(2 * time.Second)
			}
			if !slices.Equal(begun, test.begun) {
				t.Errorf("exchanges began at %v, want %v", begun, test.begun)
			}
			near.left(t)
		}))
	}
}

// two nodes that ask each other at once end up with one session, that of the attempt the lower name began, whichever proves itself first
func TestTwoThatAskAtOnceShareOneSession(t *testing.T) {
	for _, others := range []int{0, 31} {
		for late := range 2 {
			t.Run(fmt.Sprintf("%d others, node %d proves itself late", others, late+1), bubble.Run(func(t *testing.T) {
				m := newDirectMesh(t, nodeSpecs(2)...)
				near, far := m.nodes[0], m.nodes[1]
				m.within(func() {
					m.lose = func(message exchangeMessage) bool {
						return message.kind == ike.IKE_AUTH && !message.answer && message.from == m.nodes[late].in6() && len(m.of(m.nodes[late], ike.IKE_AUTH)) == 1
					}
				})
				m.runs(t)
				for _, n := range m.nodes {
					n.sessions.mu.Lock()
					for i := range others {
						n.direct.table.Admit(nodeSpec(100+i).id, false, n.direct.now())
					}
					n.sessions.mu.Unlock()
				}
				// each has begun before the other can prove itself to it
				m.nodes[late].wants(m.nodes[1-late].in6())
				m.nodes[1-late].wants(m.nodes[late].in6())
				time.Sleep(3 * time.Second)
				synctest.Wait()
				if at, _ := paired(t, near, far); !at.dialed {
					t.Error("the attempt of the higher name went on")
				}
				time.Sleep(22 * time.Second)
				synctest.Wait()
				for i, n := range m.nodes {
					n.left(t)
					if n.failed(t, m.nodes[1-i]) {
						t.Errorf("%s counts a failure", n.id)
					}
					if len(n.speaker.registered()) != 1 {
						t.Errorf("%s registered %d neighbors", n.id, len(n.speaker.registered()))
					}
				}
			}))
		}
	}
}

// directStep is a message of an attempt, and the messages of one kind are each sent once unless they get lost
type directStep struct {
	name   string
	link   bool
	kind   ike.ExchangeType
	answer bool
	// nth is which message of that kind it is, of those with another Message ID
	nth int
}

// directSteps is every message of an attempt in its order
var directSteps = []directStep{
	{"the first request", false, ike.IKE_SA_INIT, false, 0},
	{"its answer", false, ike.IKE_SA_INIT, true, 0},
	{"the second key exchange", false, ike.IKE_INTERMEDIATE, false, 0},
	{"its answer", false, ike.IKE_INTERMEDIATE, true, 0},
	{"the proof", false, ike.IKE_AUTH, false, 0},
	{"its answer", false, ike.IKE_AUTH, true, 0},
	{"the question", false, ike.INFORMATIONAL, false, 0},
	{"its answer", false, ike.INFORMATIONAL, true, 0},
	{"the first request on the link", true, ike.IKE_SA_INIT, false, 0},
	{"its answer", true, ike.IKE_SA_INIT, true, 0},
	{"the second key exchange on the link", true, ike.IKE_INTERMEDIATE, false, 0},
	{"its answer", true, ike.IKE_INTERMEDIATE, true, 0},
	{"the proof on the link", true, ike.IKE_AUTH, false, 0},
	{"its answer", true, ike.IKE_AUTH, true, 0},
	{"the Delete of the exchange", false, ike.INFORMATIONAL, false, 1},
}

// bareSize is more octets than a protected message has without an address or an AUTH, and fewer than one with either
const bareSize = 80

const (
	stepProved     = 5
	stepQuestion   = 6
	stepLinkProved = 13
	stepDelete     = 14
)

// is reports whether message is step of the attempt that by began
func (s directStep) is(message exchangeMessage, by *directNode) bool {
	return message.link == s.link && message.kind == s.kind && message.answer == s.answer && message.id == s.first()+uint32(s.nth) && (message.by == by) != s.answer
}

// first is the Message ID of the first message of its kind
func (s directStep) first() uint32 {
	return map[ike.ExchangeType]uint32{ike.IKE_SA_INIT: 0, ike.IKE_INTERMEDIATE: 1, ike.IKE_AUTH: 2, ike.INFORMATIONAL: 3}[s.kind]
}

// a datagram lost once costs time alone, and where every copy of it gets lost each end is done in its time and keeps its delay at most
func TestLostMessageCostsTimeAlone(t *testing.T) {
	for i, step := range directSteps {
		for _, every := range []bool{false, true} {
			t.Run(fmt.Sprintf("%d, %s, every copy %t", i, step.name, every), bubble.Run(func(t *testing.T) {
				m := newDirectMesh(t, nodeSpecs(2)...)
				m.wire(t)
				near, far, start := m.nodes[0], m.nodes[1], time.Now()
				lost := 0
				m.within(func() {
					m.lose = func(message exchangeMessage) bool {
						if !step.is(message, near) || !every && !message.at.Equal(start) {
							return false
						}
						lost++
						return true
					}
				})
				m.runs(t)
				near.wants(far.in6())
				time.Sleep(13 * time.Second)
				synctest.Wait()
				if lost == 0 {
					t.Fatal("the message was never sent")
				}
				near.left(t)
				time.Sleep(time.Until(start.Add(22 * time.Second)))
				synctest.Wait()
				far.left(t)
				begun := !every || i == stepDelete
				if begun {
					paired(t, near, far)
				} else if near.directWith(far.id) != nil || far.directWith(near.id) != nil {
					t.Error("a session is held")
				}
				if failed := near.failed(t, far); failed == begun {
					t.Errorf("the end that asked counts a failure: %t", failed)
				}
				if failed := far.failed(t, near); failed != (!begun && i > stepQuestion) {
					t.Errorf("the end that answered counts a failure: %t", failed)
				}
			}))
		}
	}
}

// two ends whose kex lists begin with different groups correct the first one over the mesh and again on the link, and a datagram lost once costs time alone
// a refused request counts under the 3 a node may send in 10 seconds as any other does, so with the refusal over the mesh lost the corrected request is the last one let through
// the last case loses none and counts them, a request, its refusal, 2 for the corrected request and 2 for the proof in each handshake, 2 for the question and 2 for the Delete
func TestUnlikeKexListsOutliveEachLostDatagram(t *testing.T) {
	const datagrams = 16
	for lost := range datagrams + 1 {
		t.Run(fmt.Sprintf("datagram %d", lost), bubble.Run(func(t *testing.T) {
			specs := nodeSpecs(2)
			specs[0].crypto = &ike.Crypto{IKE: ike.IKESuites{Kex: []string{"x25519", "p256"}}}
			specs[1].crypto = &ike.Crypto{IKE: ike.IKESuites{Kex: []string{"p256", "x25519"}}}
			m := newDirectMesh(t, specs...)
			m.wire(t)
			near, far, start := m.nodes[0], m.nodes[1], time.Now()
			seen := 0
			m.within(func() {
				m.lose = func(message exchangeMessage) bool {
					// the session may ask something on the link by now
					if message.link && message.kind == ike.INFORMATIONAL {
						return false
					}
					seen++
					return seen-1 == lost
				}
			})
			m.runs(t)
			near.wants(far.in6())
			after(start, 13*time.Second)
			near.left(t)
			after(start, 22*time.Second)
			far.left(t)
			at, _ := paired(t, near, far)
			if kex := at.session.Suite().IKEKex; kex != "p256" {
				t.Errorf("the session runs %s, want the first of the end that answers", kex)
			}
			var sent int
			m.within(func() { sent = seen })
			if lost == datagrams && sent != datagrams {
				t.Errorf("an attempt that loses nothing has %d datagrams, want %d", sent, datagrams)
			}
			if lost < datagrams && sent <= lost {
				t.Errorf("the attempt has %d datagrams, so datagram %d was never lost", sent, lost)
			}
			if near.failed(t, far) || far.failed(t, near) {
				t.Error("an end counts a failure")
			}
		}))
	}
}

// what no longer lets the two ends prove themselves stops an attempt at each step, before a further proof, an address or a dial at the end that knows of it, and counts as no failure there
func TestAttemptStopsWhereItsReasonGoes(t *testing.T) {
	shared := func(of int) func(t *testing.T, m *directMesh) {
		return func(t *testing.T, m *directMesh) {
			m.sign(append(m.records(), signedRecord(t, directThird, m.nodes[of].keys, nil))...)
		}
	}
	changed := func(change func(m *directMesh, records []trustdoc.Node) []trustdoc.Node) func(*testing.T, *directMesh) {
		return func(_ *testing.T, m *directMesh) { m.sign(change(m, m.records())...) }
	}
	moved := func(of int) func(t *testing.T, m *directMesh) {
		return changed(func(_ *directMesh, records []trustdoc.Node) []trustdoc.Node {
			records[of].Addresses, records[2].Addresses = nil, records[of].Addresses
			return records
		})
	}
	for name, test := range map[string]struct {
		change func(t *testing.T, m *directMesh)
		// alone is whether only the end that asks knows of it, and told whether that end learns of it by the answer to its question
		alone, told bool
		// from is the first step it matters at
		from int
	}{
		"the key of the end that asks is another's too":    {change: shared(0)},
		"the key of the end that answers is another's too": {change: shared(1)},
		"the address of the end that asks moved":           {change: moved(0)},
		"the address of the end that answers moved":        {change: moved(1)},
		"the record of the end that answers went": {change: changed(func(_ *directMesh, records []trustdoc.Node) []trustdoc.Node {
			return slices.Delete(records, 1, 2)
		})},
		// ahead of its proof that is an end that cannot prove itself
		"the end that answers has another key": {change: changed(func(m *directMesh, records []trustdoc.Node) []trustdoc.Node {
			records[1] = signedRecord(m.t, m.nodes[1].id, signersOf(3), m.nodes[1].overlay, records[1].Endpoints...)
			return records
		}), from: stepProved},
		"the end that asks has a configured session": {change: func(t *testing.T, m *directMesh) { m.nodes[0].configures(t, m.nodes[1]) }, alone: true},
		"the end that asks lost its address": {change: func(_ *testing.T, m *directMesh) {
			m.setLinks(m.nodes[0], nil)
			m.nodes[0].direct.networkChanged()
		}, alone: true, from: stepQuestion + 2},
		// an address that stays with it takes every send
		"the link of the end that asks is down": {change: func(_ *testing.T, m *directMesh) {
			m.setLinks(m.nodes[0], map[string]fakeLink{"lan": link(1, net.FlagBroadcast, m.nodes[0].link...)})
			m.nodes[0].direct.networkChanged()
		}, alone: true, from: stepQuestion + 2},
		"the end that asks goes": {change: func(_ *testing.T, m *directMesh) {
			set := m.nodes[0].sessions
			go set.closeAll()
			// its closes wait for the message this is called for
			for shut := false; !shut; runtime.Gosched() {
				set.mu.Lock()
				shut = set.shut
				set.mu.Unlock()
			}
		}, alone: true},
		"the end that answers has a configured session": {change: func(t *testing.T, m *directMesh) { m.nodes[1].configures(t, m.nodes[0]) }, told: true},
	} {
		for i, step := range directSteps[:stepDelete] {
			if i < test.from {
				continue
			}
			t.Run(fmt.Sprintf("%s, %d, %s", name, i, step.name), bubble.Run(func(t *testing.T) {
				m := newDirectMesh(t, nodeSpecs(2)...)
				m.wire(t)
				if !test.alone && !test.told {
					m.flight = messageFlight
				}
				near, far := m.nodes[0], m.nodes[1]
				var reached atomic.Bool
				before := 0
				m.within(func() {
					m.passed = func(message exchangeMessage) {
						if step.is(message, near) && reached.CompareAndSwap(false, true) {
							before = len(m.sent())
							test.change(t, m)
						}
					}
				})
				m.runs(t)
				near.wants(far.in6())
				time.Sleep(22 * time.Second)
				synctest.Wait()
				if !reached.Load() {
					t.Fatal("the step was never reached")
				}
				for _, message := range m.sent()[before:] {
					again := slices.ContainsFunc(m.sent()[:before], func(old exchangeMessage) bool {
						return old.by == message.by && old.link == message.link && old.kind == message.kind && old.answer == message.answer
					})
					// a question or its answer with a pair, and an AUTH, that of a refusal aside
					tells := message.kind == ike.INFORMATIONAL && message.size > bareSize && !message.link || message.kind == ike.IKE_AUTH && message.size > bareSize
					knows := !test.told || message.link && i <= stepQuestion
					if message.answer {
						// a configured session refuses the attempt and not the exchange that says so
						knows = !test.alone && (!test.told || message.link || message.kind != ike.IKE_AUTH)
					}
					if !again && knows && (tells || message.kind == ike.IKE_SA_INIT && message.link && !message.answer) {
						t.Errorf("after it %s sent message %d of exchange type %d with %d octets, an answer: %t, on the link: %t", message.by.id, message.id, message.kind, message.size, message.answer, message.link)
					}
				}
				for _, n := range m.nodes {
					n.left(t)
					if len(n.speaker.neighbors()) != 0 {
						t.Errorf("%s holds a direct session", n.id)
					}
				}
				// an answer that names the configured session is none, an exchange that ends without its answer is one, and with the question on its way either comes first
				if failed := near.failed(t, far); failed != (test.told && i > stepQuestion) && !(test.told && i == stepQuestion) {
					t.Errorf("the end that asked counts a failure: %t", failed)
				}
				if !test.alone && far.failed(t, near) {
					t.Error("the end that answered counts a failure")
				}
			}))
		}
	}
}

// the end that asks holds a place for each attempt under way, and one that finds none free begins once one is
func TestAskingEndHoldsAtMostItsPlaces(t *testing.T) {
	for name, order := range map[string]struct {
		arrive, ask int
		first       bool
	}{"33 asked": {ask: 33}, "17 arrive after 16 are asked": {arrive: 17, ask: 16}, "17 are asked after 16 arrived": {arrive: 16, ask: 17, first: true}} {
		t.Run(name, bubble.Run(func(t *testing.T) {
			m := newDirectMesh(t, nodeSpecs(34)...)
			near, asked, arriving, start := m.nodes[0], m.nodes[1:1+order.ask], m.nodes[1+order.ask:][:order.arrive], time.Now()
			// what this end asks for stays without a proof, for twelve seconds
			m.within(func() {
				m.lose = func(message exchangeMessage) bool {
					return message.by == near && message.kind == ike.IKE_AUTH && !message.answer
				}
			})
			m.runs(t)
			pairs := 0
			arrive := func() {
				for i, exchange := range m.arrive(t, near, arriving...) {
					if answer, _ := question(t, exchange, arriving[i].linked()...); answer.Result == ike.LinkPair {
						pairs++
					} else if answer.Result != ike.LinkBusy {
						t.Errorf("%s drew %d", arriving[i].id, answer.Result)
					}
				}
			}
			ask := func() {
				for _, n := range asked {
					near.wants(n.in6())
				}
			}
			if order.first {
				arrive()
				ask()
			} else {
				ask()
				arrive()
			}
			begun := m.begun(near, start)
			if len(begun)+pairs != 32 {
				t.Errorf("%d attempts were begun and %d answered, want 32 in all", len(begun), pairs)
			}
			time.Sleep(13 * time.Second)
			synctest.Wait()
			if begun = m.begun(near, start); len(begun) != order.ask {
				t.Errorf("once places were free %d attempts were begun, want %d", len(begun), order.ask)
			}
		}))
	}
}

// the dial on the link goes to a port the record of the other end signs for that family alone
func TestDialNeedsASignedPort(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		m := newDirectMesh(t, nodeSpecs(2)...)
		m.wire(t)
		near, far := m.nodes[0], m.nodes[1]
		m.runs(t)
		records := m.records()
		for i := range records[1].Endpoints {
			records[1].Endpoints[i].Port++
		}
		near.serves(signedIndex(t, records...))
		near.wants(far.in6())
		time.Sleep(22 * time.Second)
		synctest.Wait()
		for _, message := range m.sent() {
			if message.link {
				t.Errorf("%s sent a message on the link", message.by.id)
			}
		}
		if !near.failed(t, far) {
			t.Error("the end that asked counts no failure")
		}
	})(t)
}

// an exchange that ends after a message of it left is a failure, though the route is gone by the time it ends
func TestFailureStaysOneWhereTheRouteGoesAfterIt(t *testing.T) {
	for name, test := range map[string]struct {
		// lost is whether a message gets lost, at the route goes, or as the refusal of the proof arrives where that is zero
		lost func(message exchangeMessage) bool
		at   time.Duration
	}{
		"nobody answers":            {func(exchangeMessage) bool { return true }, 8 * time.Second},
		"no answer to the proof":    {func(message exchangeMessage) bool { return message.kind == ike.IKE_AUTH && message.answer }, 8 * time.Second},
		"no answer to the question": {func(message exchangeMessage) bool { return message.kind == ike.INFORMATIONAL && message.answer }, 8 * time.Second},
		"a refused proof":           {func(exchangeMessage) bool { return false }, 0},
	} {
		t.Run(name, bubble.Run(func(t *testing.T) {
			m, start := newDirectMesh(t, nodeSpecs(2)...), time.Now()
			near, far := m.nodes[0], m.nodes[1]
			goes := func() {
				near.speaker.mu.Lock()
				defer near.speaker.mu.Unlock()
				near.speaker.lost = []netip.Addr{far.in6(), netip.MustParseAddr(far.overlay[1])}
			}
			if test.at == 0 {
				records := m.records()
				records[0] = signedRecord(t, near.id, signersOf(3), near.overlay, records[0].Endpoints...)
				far.serves(signedIndex(t, records...))
			}
			m.within(func() {
				m.lose = test.lost
				m.passed = func(message exchangeMessage) {
					if test.at == 0 && message.kind == ike.IKE_AUTH && message.answer {
						goes()
					}
				}
			})
			m.runs(t)
			near.wants(far.in6())
			if test.at != 0 {
				after(start, test.at)
				goes()
			} else {
				// the answer to the proof takes the route away, and a refusal in it ends the attempt with no question and no wait
				sent := m.sent()
				_, err := near.direct.carrier(far.in6())
				if last := sent[len(sent)-1]; last.kind != ike.IKE_AUTH || !last.answer || near.underWay() != 0 || !errors.Is(err, errNoRoute) {
					t.Errorf("the last message is %v, an answer: %t, the route gives %v, and %d attempts are under way", last.kind, last.answer, err, near.underWay())
				}
			}
			time.Sleep(22 * time.Second)
			synctest.Wait()
			near.left(t)
			if !near.failed(t, far) {
				t.Error("the attempt counts as no failure")
			}
		}))
	}
}

// a question fails the attempt once a send of it succeeded, though its repeats find no route, and where no session is wide enough for it
func TestQuestionThatLeftCounts(t *testing.T) {
	narrow := errors.New("too narrow a session")
	for name, test := range map[string]struct {
		// sends has the outcome of each send of the question, the last one that of every later send too, and a copy that leaves gets lost
		sends []error
		fails bool
	}{
		"the first leaves":      {[]error{nil, errNoRoute}, true},
		"the second leaves":     {[]error{errNoRoute, nil, errNoRoute}, true},
		"none leaves":           {[]error{errNoRoute}, false},
		"no session carries it": {[]error{errNoRoute, narrow}, true},
	} {
		t.Run(name, bubble.Run(func(t *testing.T) {
			m, sends := newDirectMesh(t, nodeSpecs(2)...), 0
			near, far := m.nodes[0], m.nodes[1]
			m.runs(t)
			carries := near.direct.transmit
			near.direct.transmit = func(to netip.Addr, raw []byte) error {
				from, _, _ := packet.Addrs(raw)
				if !directSteps[stepQuestion].is(m.read(near, false, from, to, overlayPayload(raw)), near) {
					return carries(to, raw)
				}
				sends++
				return test.sends[min(sends, len(test.sends))-1]
			}
			near.wants(far.in6())
			time.Sleep(22 * time.Second)
			synctest.Wait()
			near.left(t)
			if failed := near.failed(t, far); sends < len(test.sends) || failed != test.fails {
				t.Errorf("after %d sends the attempt counts as a failure: %t, want %t", sends, failed, test.fails)
			}
		}))
	}
}

// only a request of the exchange an attempt opened says whether its question left, which takes the exchange's two addresses, its SPI and the flags of the end that opened it
func TestNoOtherPacketSpeaksForTheQuestion(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		m := newDirectMesh(t, nodeSpecs(3)...)
		near, far, third := m.nodes[0], m.nodes[1], m.nodes[2]
		m.runs(t)
		own, other := near.in6(), far.in6()
		a, d := &directAttempt{exchange: m.opened(t, near, far)}, near.direct
		spi, attempt, carries := m.sent()[0].spi, new(handoff.Attempt), d.transmit
		d.attempts[attempt] = a
		defer func() {
			delete(d.attempts, attempt)
			d.transmit = carries
		}()
		for name, test := range map[string]struct {
			from, to netip.Addr
			spi      uint64
			flags    byte
			speaks   bool
		}{
			"the question":           {own, other, spi, ike.FlagInitiator, true},
			"of another exchange":    {own, other, spi + 1, ike.FlagInitiator, false},
			"an answer":              {own, other, spi, ike.FlagInitiator | ike.FlagResponse, false},
			"a request of the other": {own, other, spi, 0, false},
			"an answer to it":        {own, other, spi, ike.FlagResponse, false},
			"to another node":        {own, third.in6(), spi, ike.FlagInitiator, false},
			"from another address":   {netip.MustParseAddr("2001:db8::77"), other, spi, ike.FlagInitiator, false},
			"over IPv4":              {netip.MustParseAddr(near.overlay[1]), netip.MustParseAddr(far.overlay[1]), spi, ike.FlagInitiator, true},
		} {
			for _, sent := range []error{nil, errNoRoute} {
				*a = directAttempt{exchange: a.exchange, own: own, other: other}
				if test.to.Is4() {
					a.own, a.other = test.from, test.to
				}
				d.transmit = func(netip.Addr, []byte) error { return sent }
				message := make([]byte, ike.NonESPMarkerLen+28)
				binary.BigEndian.PutUint64(message[ike.NonESPMarkerLen:], test.spi)
				message[ike.NonESPMarkerLen+19] = test.flags
				err := d.pass(test.to, udpPacket(test.from, test.to, transport.OverlayPort, transport.OverlayPort, message))
				if err != sent || a.left != (test.speaks && sent == nil) || a.stranded != (test.speaks && sent != nil) {
					t.Errorf("%s: the send gave %v, and of the question it says that it left: %t, and that it found no route: %t", name, err, a.left, a.stranded)
				}
			}
		}
	})(t)
}

// a message of an exchange that finds its route gone never left, so the end that asks counts no failure of it, whichever message it is
func TestMessageWithoutARouteIsNoFailure(t *testing.T) {
	for i, step := range directSteps[:stepQuestion+1] {
		if step.answer {
			continue
		}
		for name, back := range map[string]bool{"the route goes": false, "its session goes": false, "the route goes for a moment": true, "its session goes for a moment": true} {
			t.Run(fmt.Sprintf("%s, %d, %s", name, i, step.name), bubble.Run(func(t *testing.T) {
				m := newDirectMesh(t, nodeSpecs(2)...)
				near, far, gone := m.nodes[0], m.nodes[1], false
				m.runs(t)
				routes := func(via string, lost ...netip.Addr) {
					near.speaker.mu.Lock()
					defer near.speaker.mu.Unlock()
					near.speaker.via, near.speaker.lost = via, lost
				}
				carries := near.direct.transmit
				near.direct.transmit = func(to netip.Addr, raw []byte) error {
					from, _, _ := packet.Addrs(raw)
					switch {
					case gone && !back:
						return near.direct.send(to, raw)
					case gone || !step.is(m.read(near, false, from, to, overlayPayload(raw)), near):
						return carries(to, raw)
					}
					gone = true
					if strings.HasPrefix(name, "its session") {
						routes("example/gone:0@0")
					} else {
						routes(relayPath, far.in6(), netip.MustParseAddr(far.overlay[1]))
					}
					if back {
						defer routes(relayPath)
					}
					return near.direct.send(to, raw)
				}
				near.wants(far.in6())
				time.Sleep(22 * time.Second)
				synctest.Wait()
				near.left(t)
				// the question goes again, as each message past the handshake does
				if held := near.directWith(far.id) != nil; !gone || held != (back && i == stepQuestion) {
					t.Errorf("the route was gone: %t, and a session is held: %t", gone, held)
				}
				if near.failed(t, far) {
					t.Error("the attempt counts as a failure")
				}
			}))
		}
	}
}

// an ask that finds no ordinary route to the other node, or one over a session the set holds no more, sends nothing, counts no failure and waits for the next traffic
func TestAskWithoutARouteIsNoFailure(t *testing.T) {
	for name, via := range map[string]string{"no route": relayPath, "a route over a session that ended": "example/gone:0@0"} {
		t.Run(name, bubble.Run(func(t *testing.T) {
			m := newDirectMesh(t, nodeSpecs(2)...)
			near, far := m.nodes[0], m.nodes[1]
			routes := func(via string, lost ...netip.Addr) {
				near.speaker.mu.Lock()
				defer near.speaker.mu.Unlock()
				near.speaker.via, near.speaker.lost = via, lost
			}
			if via == relayPath {
				routes(via, netip.MustParseAddr(far.overlay[0]), netip.MustParseAddr(far.overlay[1]))
			} else {
				routes(via)
			}
			m.runs(t)
			near.wants(far.in6())
			routes(relayPath)
			time.Sleep(5 * time.Second)
			synctest.Wait()
			if len(m.sent()) != 0 {
				t.Error("an exchange began without a route, or without traffic since it is there")
			}
			near.left(t)
			near.wants(far.in6())
			paired(t, near, far)
			if to := m.sent()[0].to; to != far.in6() {
				t.Errorf("the exchange went to %s, want the address the traffic went to", to)
			}
		}))
	}
}

// a change of the network has a node with recent traffic asked regardless of the delay after a failure, once for each change, at most once in 10 seconds, and at the earliest 22 seconds after its last exchange was proved
func TestChangesOfTheNetworkAskWithinBounds(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		m, start := newDirectMesh(t, nodeSpecs(2)...), time.Now()
		near, far := m.nodes[0], m.nodes[1]
		// each exchange fails at once, for want of a link the two share
		m.setLink(far, "203.0.113.2/24", "3fff:2::2/64")
		m.runs(t)
		near.wants(far.in6())
		changes := func(at time.Duration) { after(start, at); near.direct.networkChanged(); synctest.Wait() }
		// the exchange at 0 was proved, so the one for these comes at 22 seconds
		changes(5 * time.Second)
		changes(6 * time.Second)
		after(start, 40*time.Second)
		near.wants(far.in6())
		// from here on the other node takes this one's AUTH for none, and no exchange is proved
		records := m.records()
		records[0] = signedRecord(t, near.id, signersOf(3), near.overlay, records[0].Endpoints...)
		far.serves(signedIndex(t, records...))
		changes(45 * time.Second)
		changes(46 * time.Second)
		changes(47 * time.Second)
		after(start, 90*time.Second)
		if begun, want := m.begun(near, start), []time.Duration{0, 22 * time.Second, 45 * time.Second, 55 * time.Second}; !slices.Equal(begun, want) {
			t.Errorf("exchanges began at %v, want %v", begun, want)
		}
	})(t)
}

// the address with the traffic comes first, and each failure moves on to another one that this node has an address and an ordinary route for, whatever the traffic goes to by then
func TestFailedExchangeGoesToAnotherAddress(t *testing.T) {
	first, second, third := netip.MustParseAddr("2001:db8::2"), netip.MustParseAddr("198.51.100.2"), netip.MustParseAddr("2001:db8::22")
	specs := nodeSpecs(2)
	specs[1].overlay = append(specs[1].overlay, third.String())
	for name, test := range map[string]struct {
		change func(m *directMesh)
		wanted []netip.Addr
		tried  []netip.Addr
	}{
		"the first":      {nil, []netip.Addr{first}, []netip.Addr{first, second, third, first}},
		"the last":       {nil, []netip.Addr{third}, []netip.Addr{third, first, second, third}},
		"two in turn":    {nil, []netip.Addr{first, second}, []netip.Addr{first, second, third, first}},
		"one unrouted":   {func(m *directMesh) { m.nodes[0].speaker.lost = []netip.Addr{second} }, []netip.Addr{first}, []netip.Addr{first, third, first}},
		"it is unrouted": {func(m *directMesh) { m.nodes[0].speaker.lost = []netip.Addr{first} }, []netip.Addr{first}, []netip.Addr{second, third, second}},
		"no IPv4 here": {func(m *directMesh) {
			m.nodes[0].overlay = m.nodes[0].overlay[:1]
			m.sign(m.records()...)
		}, []netip.Addr{first}, []netip.Addr{first, third, first}},
	} {
		t.Run(name, bubble.Run(func(t *testing.T) {
			m := newDirectMesh(t, slices.Clone(specs)...)
			if test.change != nil {
				test.change(m)
			}
			near := m.nodes[0]
			m.runs(t)
			m.within(func() { m.lose = func(exchangeMessage) bool { return true } })
			for i, want := range test.tried {
				began := time.Now()
				near.wants(test.wanted[i%len(test.wanted)])
				var last exchangeMessage
				m.within(func() { last = m.messages[len(m.messages)-1] })
				if !last.at.Equal(began) || last.to != want || last.from.Is4() != want.Is4() || !near.direct.owns(last.from) {
					t.Errorf("attempt %d goes from %s to %s, want %s", i, last.from, last.to, want)
				}
				// past the end of the exchange and the delay after it, which doubles
				time.Sleep(12*time.Second + 62*time.Second<<i)
				synctest.Wait()
			}
		}))
	}
}
