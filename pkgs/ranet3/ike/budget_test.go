// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/internal/bubble"
	"ranet3.com/pkgs/ranet3/transport"
	"ranet3.com/pkgs/ranet3/trust"
)

// held is how many half-open SAs the sum of b counts
func (b *Budget) held() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.halfOpen
}

// spent is how many answers l has let go since it was last full, on a clock that stands still
func (l *answerLimit) spent() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return int(l.burst - l.tokens)
}

// serveMesh is a responder at the far node of m as testorg/server:1, with what configure sets
func serveMesh(t *testing.T, m *mesh, configure func(*ResponderConfig), events ...Recorder) *responderHarness {
	t.Helper()
	return newConfiguredResponderHarness(t, map[identity.Identity]Family{identity.MustParse("testorg/server:1"): IPv4}, nil, func(cfg *ResponderConfig) {
		cfg.Hub = m.far.Hub
		configure(cfg)
	}, events...)
}

// higherRequest is an INFORMATIONAL request of an initiator at major version 3, which RFC 7296 has drawn an INVALID_MAJOR_VERSION
func higherRequest(spiI, spiR uint64) []byte {
	raw := (&Message{Header: Header{SPIInitiator: spiI, SPIResponder: spiR, ExchangeType: INFORMATIONAL, Flags: FlagInitiator, MessageID: 9}}).Encode()
	raw[17] = 0x30
	return raw
}

// two responders of one Budget take 224 half-open places together with cookies, each source its own share, and leave 32 for the attempts of the Budget
func TestRespondersOfOneBudgetShareTheHalfOpenPlaces(t *testing.T) {
	budget := NewBudget()
	responders := []*Responder{{cfg: ResponderConfig{Budget: budget}}, {cfg: ResponderConfig{Budget: budget}}}
	source := func(i int) netip.Addr { return netip.MustParseAddr(fmt.Sprintf("198.51.100.%d", i/halfOpenPerSource)) }
	const strangers = 224
	for i := range strangers {
		if !responders[i/halfOpenPerSource%2].enterHalfOpen(source(i)) {
			t.Fatalf("place %d of the strangers' was refused", i)
		}
	}
	for i, r := range responders {
		if r.enterHalfOpen(netip.MustParseAddr("203.0.113.1")) {
			t.Errorf("responder %d took a place past the strangers' %d", i, strangers)
		}
	}
	for i := range 32 {
		if !budget.enter(halfOpenLimit) {
			t.Fatalf("attempt %d found no place while strangers held theirs", i)
		}
	}
	if budget.enter(halfOpenLimit) {
		t.Errorf("a place past %d was given out", halfOpenLimit)
	}
	for range 32 {
		budget.leave()
	}
	for i := range strangers {
		responders[i/halfOpenPerSource%2].leaveHalfOpen(source(i))
	}
	if got := budget.held(); got != 0 {
		t.Errorf("the sum counts %d places with every one given back", got)
	}
}

// the 33rd half-open SA of a Budget needs a cookie at whichever responder it comes, though neither alone holds 32
func TestRespondersOfOneBudgetAskForACookieAtOneThreshold(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		own, own6 := netip.MustParseAddr("192.0.2.254"), netip.MustParseAddr("2001:db8::ffff")
		// the ith requester, whose family is that of its responder
		requester := func(i int) (from, to netip.Addr) {
			if i%2 == 0 {
				return netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)}), own
			}
			return netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 15: byte(i + 1)}), own6
		}
		var requesters []netip.Addr
		for i := range cookieThreshold + 2 {
			from, _ := requester(i)
			requesters = append(requesters, from)
		}
		m, budget := newMesh(t, []netip.Addr{own, own6}, requesters), NewBudget()
		var responders [2]*Responder
		for i := range responders {
			responders[i] = &Responder{cfg: ResponderConfig{Hub: m.near.Hub, Budget: budget}, cookieRotated: time.Now()}
		}
		endpoint := func(i int) transport.Endpoint {
			from, to := requester(i)
			return m.mux(to, from).Endpoint()
		}
		for i := range cookieThreshold {
			if required, err := responders[i%2].admit(&Message{}, make([]byte, 32), 1, endpoint(i)); required || err != nil {
				t.Fatalf("request %d was refused, a cookie asked for %v: %v", i, required, err)
			}
		}
		for i := range responders {
			if required, err := responders[i].admit(&Message{}, make([]byte, 32), 1, endpoint(cookieThreshold+i)); !required || err != nil {
				t.Errorf("responder %d asked the request past the threshold for a cookie %v: %v", i, required, err)
			}
		}
	})(t)
}

// a flood of requests that need a cookie spends the Budget of the responder it reaches, and a responder outside that Budget still answers the dial that needs one at once
func TestFloodOfABudgetLeavesTheCookiesOfOthers(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		freshCookieReplies(t)
		near, far := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
		m := newMesh(t, []netip.Addr{near}, []netip.Addr{far})
		flooded := serveMesh(t, m, func(cfg *ResponderConfig) { cfg.Budget = NewBudget() })
		configured := newResponderHarness(t, nil)
		for _, h := range []*responderHarness{flooded, configured} {
			h.responder.mu.Lock()
			h.responder.halfOpen = cookieThreshold
			h.responder.mu.Unlock()
		}
		mux := m.mux(near, far)
		for i := range 2 * cookieReplyBurst {
			if err := mux.SendIKE(encodeTestSAInit(t, uint64(i+1), bytes.Repeat([]byte{7}, 32), ikeProposal(), nil)); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
		}
		if got := len(m.answered(IKE_SA_INIT)); got != cookieReplyBurst {
			t.Errorf("the flood drew %d cookies, want %d", got, cookieReplyBurst)
		}
		began := time.Now()
		session, err := configured.dial(t)
		if err != nil {
			t.Fatal(err)
		}
		defer session.Mux().Close()
		defer (<-configured.sessions).Mux().Close()
		if took := time.Since(began); took != 0 {
			t.Errorf("the dial outside the Budget took %s, want no repeat of its request", took)
		}
	})(t)
}

// messages that draw an error notify in the clear spend the Budget wherever they meet a responder or a session of it, and never the limit of the process
func TestErrorsInTheClearSpendTheBudgetTheyReach(t *testing.T) {
	near, far := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	for name, open := range map[string]func(t *testing.T, m *mesh, h *responderHarness) (*transport.Mux, []byte){
		"refused offer": func(t *testing.T, m *mesh, _ *responderHarness) (*transport.Mux, []byte) {
			return m.mux(near, far), encodeTestSAInit(t, 1, bytes.Repeat([]byte{7}, 32), Proposal{Number: 1, Protocol: ProtoIKE, Transforms: []Transform{encrAES256, dhX25519}}, nil)
		},
		"unclaimed": func(_ *testing.T, m *mesh, _ *responderHarness) (*transport.Mux, []byte) {
			return m.mux(near, far), higherRequest(1, 0)
		},
		"half-open": func(t *testing.T, m *mesh, h *responderHarness) (*transport.Mux, []byte) {
			s, _ := openScriptedOn(t, h, m.mux(near, far), ikeOffer(), nil, false)
			return s.mux, higherRequest(s.spiI, s.spiR)
		},
		"session": func(t *testing.T, m *mesh, h *responderHarness) (*transport.Mux, []byte) {
			s, _ := openScriptedOn(t, h, m.mux(near, far), ikeOffer(), nil, false)
			s.authenticate(1, 1)
			session := s.accepted(1, 0)
			session.dpdEvery = noDPD
			runSession(t, session)
			return s.mux, higherRequest(s.spiI, s.spiR)
		},
	} {
		t.Run(name, bubble.Run(func(t *testing.T) {
			m, budget := newMesh(t, []netip.Addr{near}, []netip.Addr{far}), NewBudget()
			h := serveMesh(t, m, func(cfg *ResponderConfig) { cfg.Budget = budget })
			mux, raw := open(t, m, h)
			m.answered(ExchangeType(raw[18]))
			for range statelessErrorBurst + 8 {
				if err := mux.SendIKE(raw); err != nil {
					t.Fatal(err)
				}
				synctest.Wait()
			}
			if got := len(m.answered(ExchangeType(raw[18]))); got != statelessErrorBurst {
				t.Errorf("the requests drew %d answers, want %d", got, statelessErrorBurst)
			}
			if of, process := budget.errors.spent(), statelessErrors.spent(); of != statelessErrorBurst || process != 0 {
				t.Errorf("the requests spent %d of the Budget and %d of the process, want %d and none", of, process, statelessErrorBurst)
			}
		}))
	}
}

// the same holds for a dial with a Budget, whose peer sends requests at a higher major version in place of its answer
func TestHigherVersionsSpendTheBudgetOfADial(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		peer, err := testNetwork(t).ListenUDP(net.IPv4(127, 0, 0, 1))
		if err != nil {
			t.Fatal(err)
		}
		defer peer.Close()
		hub, err := testNetwork(t).NewHub()
		if err != nil {
			t.Fatal(err)
		}
		defer hub.Close()
		ctx, cancel := context.WithCancel(t.Context())
		dialed, budget := make(chan error, 1), NewBudget()
		go func() {
			_, err := InitiateContext(ctx, PeerConfig{Hub: hub, RemoteAddr: net.IPv4(127, 0, 0, 1), RemotePort: peer.LocalAddr().(*net.UDPAddr).Port,
				LocalPrivateKeys: dialKeys, RemotePublicKeys: dialRecord, Budget: budget})
			dialed <- err
		}()
		var buf [2048]byte
		_, from, err := peer.ReadFromUDP(buf[:])
		if err != nil {
			t.Fatal(err)
		}
		if _, err := peer.WriteToUDP(withNonESPMarker(higherRequest(binary.BigEndian.Uint64(buf[NonESPMarkerLen:]), 0)), from); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if of, process := budget.errors.spent(), statelessErrors.spent(); of != 1 || process != 0 {
			t.Errorf("the request spent %d of the dial's Budget and %d of the process, want 1 and none", of, process)
		}
		cancel()
		if err := <-dialed; err == nil {
			t.Error("a dial nobody answered led to a session")
		}
	})(t)
}

// and for the session the dial made, which waits for the answer to its IKE_AUTH as such a request arrives
func TestHigherVersionsSpendTheBudgetOfADialedSession(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		h := newResponderHarness(t, nil)
		h.responder.createdHalfOpen = func(s *Session, _ *IKEKeys) {
			if err := s.mux.SendIKE(higherRequest(s.current.spiI, s.current.spiR)); err != nil {
				t.Error(err)
			}
		}
		cfg, budget := h.peerConfig(), NewBudget()
		cfg.Budget = budget
		session, err := InitiateContext(t.Context(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer session.Mux().Close()
		defer (<-h.sessions).Mux().Close()
		if of, process := budget.errors.spent(), statelessErrors.spent(); of != 1 || process != 0 {
			t.Errorf("the request spent %d of the dial's Budget and %d of the process, want 1 and none", of, process)
		}
	})(t)
}

// a responder told to answer a source nothing sends it nothing, whatever it sends, and holds, counts and reports nothing for it
func TestSourceToAnswerNothingDrawsNothing(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		near, stranger, far := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.3")
		m, events, exchanges := newMesh(t, []netip.Addr{near, stranger}, []netip.Addr{far}), &recorder{}, 0
		h := serveMesh(t, m, func(cfg *ResponderConfig) {
			cfg.Answers = func(source netip.Addr) bool { return source == near }
			cfg.KeyExchange = func(_, _ netip.Addr, _ context.CancelFunc) *HalfOpen { exchanges++; return &HalfOpen{} }
		}, events.record)
		request := encodeTestSAInit(t, 1, bytes.Repeat([]byte{7}, 32), ikeProposal(), nil)
		refused := encodeTestSAInit(t, 2, bytes.Repeat([]byte{7}, 32), Proposal{Number: 1, Protocol: ProtoIKE, Transforms: []Transform{encrAES256, dhX25519}}, nil)
		for _, raw := range [][]byte{request, refused, higherRequest(3, 0), request[:HeaderLen]} {
			if err := m.mux(stranger, far).SendIKE(raw); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
		}
		m.mu.Lock()
		sent := len(m.sent)
		m.mu.Unlock()
		h.responder.mu.Lock()
		halfOpen := h.responder.halfOpen
		h.responder.mu.Unlock()
		if sent != 0 || halfOpen != 0 || exchanges != 0 || len(events.recorded()) != 0 {
			t.Errorf("the stranger drew %d messages, %d half-open places, %d key exchanges and the events %q, want none", sent, halfOpen, exchanges, events.recorded())
		}
		if err := m.mux(near, far).SendIKE(request); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if got := len(m.answered(IKE_SA_INIT)); got != 1 {
			t.Errorf("the source it answers drew %d answers, want 1", got)
		}
	})(t)
}

// each IKE_SA_INIT that needs no cookie or brings one counts as a key exchange, one that draws INVALID_KE_PAYLOAD too, and one past the limit draws nothing and gives its place back
func TestEachRequestPastTheCookieCountsAsAKeyExchange(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		near, far := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
		freshCookieReplies(t)
		m := newMesh(t, []netip.Addr{near}, []netip.Addr{far})
		var asked []netip.Addr
		h := serveMesh(t, m, func(cfg *ResponderConfig) {
			cfg.KeyExchange = func(from, to netip.Addr, _ context.CancelFunc) *HalfOpen {
				if asked = append(asked, from); to != far || len(asked) > 2 {
					return nil
				}
				return &HalfOpen{}
			}
		})
		// the offer holds the responder's one group, and its KE payload is in another
		h.lists.Store(&Suites{kex: []kexEntry{{group: DH_ECP_256}}})
		offer := Proposal{Number: 1, Protocol: ProtoIKE, Transforms: []Transform{encrAES256, prfSHA384, dhX25519, dhP256}}
		pressure := func(held int) {
			h.responder.mu.Lock()
			defer h.responder.mu.Unlock()
			h.responder.halfOpen = held
		}
		mux, nonce := m.mux(near, far), bytes.Repeat([]byte{7}, 32)
		if err := mux.RegisterIKE(1); err != nil {
			t.Fatal(err)
		}
		drew := func(ahead ...RawPayload) Notify {
			t.Helper()
			return firstTestNotify(t, statelessAnswer(t, mux, encodeTestSAInit(t, 1, nonce, offer, ahead), "the request drew no answer"))
		}
		pressure(cookieThreshold)
		cookie := drew()
		if cookie.Type != N_COOKIE || len(asked) != 0 {
			t.Fatalf("a request that needs a cookie drew notify %d and counted %d key exchanges, want COOKIE and none", cookie.Type, len(asked))
		}
		if got := drew(RawPayload{Type: PayloadN, Body: EncodeNotify(Notify{Type: N_COOKIE, Data: cookie.Data})}); got.Type != N_INVALID_KE_PAYLOAD || len(asked) != 1 {
			t.Errorf("the request with its cookie drew notify %d and brought the count to %d, want INVALID_KE_PAYLOAD and 1", got.Type, len(asked))
		}
		synctest.Wait()
		pressure(0)
		if got := drew(); got.Type != N_INVALID_KE_PAYLOAD || len(asked) != 2 || asked[1] != near {
			t.Errorf("a request that needs no cookie drew notify %d and the count is of %v, want INVALID_KE_PAYLOAD and two of %s", got.Type, asked, near)
		}
		m.answered(IKE_SA_INIT)
		if err := mux.SendIKE(encodeTestSAInit(t, 1, nonce, offer, nil)); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		h.responder.mu.Lock()
		held := h.responder.halfOpen
		h.responder.mu.Unlock()
		if got := m.answered(IKE_SA_INIT); len(got) != 0 || held != 0 {
			t.Errorf("a request past the limit drew %v and left %d half-open places taken, want none", got, held)
		}
	})(t)
}

// a caller has its own say in a handshake from the request on: it can end it ahead of its session, hears once nothing of it is left, and gets the session in place of Serve's
// it can end it again and later than that, each time under the lock it hears of the end with
func TestCallerHoldsAHandshakeFromItsRequestOn(t *testing.T) {
	for name, test := range map[string]struct {
		ends, childless, refuses bool
	}{"ends it": {ends: true}, "ends the Delete of its refused Child SA": {ends: true, childless: true}, "has no key for it": {refuses: true}, "lets it lead to a session": {}} {
		t.Run(name, bubble.Run(func(t *testing.T) {
			near, far := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
			m, budget := newMesh(t, []netip.Addr{near}, []netip.Addr{far}), NewBudget()
			var mu sync.Mutex
			var spi uint64
			m.within(func() {
				m.tap = func(_ crossing, raw []byte) {
					mu.Lock()
					defer mu.Unlock()
					spi = binary.BigEndian.Uint64(raw)
				}
			})
			var end context.CancelFunc
			var taken []*Session
			failed := 0
			ends := func() {
				mu.Lock()
				defer mu.Unlock()
				end()
				end()
			}
			h := serveMesh(t, m, func(cfg *ResponderConfig) {
				cfg.Budget = budget
				cfg.KeyExchange = func(from, to netip.Addr, cancel context.CancelFunc) *HalfOpen {
					if from != near || to != far {
						t.Errorf("the handshake goes from %s to %s", from, to)
					}
					end = cancel
					held := &HalfOpen{Accepted: func(s *Session, _ Accepted) { taken = append(taken, s) }}
					if test.refuses {
						held.Authority = func(identity.Identity, func([]trust.DeviceSigner, []trust.DeviceVerifier) error) error {
							return errors.New("no key for it")
						}
					}
					held.Failed = func() {
						mu.Lock()
						defer mu.Unlock()
						failed++
						probe, err := m.far.NewMuxFrom(pairOf(far, near))
						if err != nil {
							t.Fatal(err)
						}
						defer probe.Close()
						if err := probe.RegisterIKE(spi); err != nil {
							t.Errorf("the handshake holds its SPI still: %v", err)
						}
					}
					return held
				}
			})
			dial := m.peerConfig(h, near, far)
			if test.ends {
				m.setRule(func(c crossing) error {
					if c.exchange == INFORMATIONAL || c.exchange != IKE_SA_INIT && !test.childless {
						return errLost
					}
					return nil
				})
			}
			if test.childless {
				h.lists.Store(&Suites{espCipher: []Transform{encrAES256}})
				dial.Suites = func() Suites { return Suites{espCipher: []Transform{encrAES128}} }
			}
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			dialed := make(chan error, 1)
			go func() {
				s, err := InitiateContext(ctx, dial)
				if err == nil {
					defer s.Mux().Close()
				}
				dialed <- err
			}()
			synctest.Wait()
			if test.ends {
				if failed != 0 || budget.held() != 1 {
					t.Fatalf("ahead of its end %d handshakes failed and %d are held", failed, budget.held())
				}
				ends()
				synctest.Wait()
			}
			made := !test.ends && !test.refuses
			ends()
			synctest.Wait()
			if failed != map[bool]int{false: 1}[made] || len(taken) != map[bool]int{true: 1}[made] || len(h.sessions) != 0 || budget.held() != 0 {
				t.Errorf("%d handshakes failed, the caller got %d sessions and Serve's %d, and %d are held", failed, len(taken), len(h.sessions), budget.held())
			}
			if err := <-dialed; (err == nil) != made {
				t.Errorf("the dial ended with %v", err)
			}
			for _, s := range taken {
				if s.Mux().IsClosed() {
					t.Error("the end of a handshake that was over ended its session")
				}
				_ = s.Mux().Close()
			}
		}))
	}
}

// a responder without a Budget gives the half-open place back as the handshake ends, however long the callback that takes the session lasts
func TestHalfOpenPlaceEndsWithTheHandshakeWithoutABudget(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		near, far := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
		m := newMesh(t, []netip.Addr{near}, []netip.Addr{far})
		h := serveMesh(t, m, func(*ResponderConfig) {})
		held := func() int {
			synctest.Wait()
			h.responder.mu.Lock()
			defer h.responder.mu.Unlock()
			return h.responder.halfOpen
		}
		// the harness's callback waits for room here
		h.sessions <- nil
		s, _ := openScriptedOn(t, h, m.mux(near, far), ikeOffer(), nil, false)
		if got := held(); got != 1 {
			t.Fatalf("a handshake under way holds %d places, want 1", got)
		}
		s.authenticate(1, 1)
		if got := held(); got != 0 {
			t.Errorf("%d places are held before the callback returned, want none", got)
		}
		<-h.sessions
		s.accepted(1, 0)
		if got := held(); got != 0 {
			t.Errorf("%d places are held once the callback returned, want none", got)
		}
	})(t)
}

// a session is half-open for the sum until the callback that takes it returned, so whatever that counts it under takes over without a gap
func TestHalfOpenPlaceLastsUntilTheSessionIsTaken(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		near, far := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
		m, budget := newMesh(t, []netip.Addr{near}, []netip.Addr{far}), NewBudget()
		h := serveMesh(t, m, func(cfg *ResponderConfig) { cfg.Budget = budget })
		// the harness's callback waits for room here
		h.sessions <- nil
		s, _ := openScriptedOn(t, h, m.mux(near, far), ikeOffer(), nil, false)
		s.authenticate(1, 1)
		synctest.Wait()
		if got := budget.held(); got != 1 {
			t.Errorf("the sum counts %d before the callback returned, want 1", got)
		}
		<-h.sessions
		s.accepted(1, 0)
		synctest.Wait()
		if got := budget.held(); got != 0 {
			t.Errorf("the sum counts %d once the callback returned, want none", got)
		}
	})(t)
}
