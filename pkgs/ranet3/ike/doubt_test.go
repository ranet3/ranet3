// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/internal/bubble"
	"ranet3.com/pkgs/ranet3/transport"
)

const (
	// heardCheck is how long a check that no answer comes to lasts while the peer is heard, its sends and the one send more
	heardCheck = requestBudget + requestTimeout
	// longestDoubt lets the last check start just short of requestBudget after the first
	longestDoubt = requestBudget + heardCheck
	// deadDelete is how long an unanswered Delete of a replaced IKE SA holds the window
	deadDelete    = requestTimeout * (1<<teardownRetransmits - 1)
	peerESPEvery  = time.Second
	peerRekeys    = 20 * time.Second
	stuckAfter    = 10 * time.Minute
	afterThisSend = time.Nanosecond
)

// movablePair is a session both ends run, whose answering end the test moves among places
// the dialing end dialed the first place and sees each datagram come from the place the answering end is at
type movablePair struct {
	initiator, responder *Session
	ended, peerEnded     <-chan error
	doubts, moves        *kindRecorder
	places               []*transport.MemoryConn
	near                 *transport.MemoryConn
	running              sync.WaitGroup

	mu sync.Mutex
	at int
	// firstLives has the first place reach the answering end wherever that end is
	firstLives bool
	// asked is when the first request came from a place other than the first
	asked time.Time
	// passes, where set, sees the header of each IKE datagram, with the place it is sent to or from and whether the dialing end sent it, and reports whether it goes on
	passes func(dialing bool, place int, header *Header) bool
}

func dialMovable(t *testing.T, h *responderHarness, places int, set ...func(*PeerConfig)) *movablePair {
	t.Helper()
	p := &movablePair{doubts: &kindRecorder{kind: "ike.endpoint.doubted"}, moves: &kindRecorder{kind: "ike.endpoint.moved"}}
	t.Cleanup(p.running.Wait)
	loopback := net.IPv4(127, 0, 0, 1)
	responder := &net.UDPAddr{IP: loopback, Port: h.remotePort}
	initiator := &net.UDPAddr{IP: loopback, Port: h.initiator.LocalAddr().(*net.UDPAddr).Port}
	p.near = listenPeer(t)
	for place := range places {
		conn := listenPeer(t)
		p.places = append(p.places, conn)
		p.running.Go(func() {
			carry(conn, func(header *Header, raw []byte) {
				if p.reaches(place, header) {
					_, _ = p.near.WriteToUDP(raw, responder)
				}
			})
		})
	}
	p.running.Go(func() {
		carry(p.near, func(header *Header, raw []byte) {
			if from := p.leaves(header); from != nil {
				_, _ = from.WriteToUDP(raw, initiator)
			}
		})
	})
	cfg := h.peerConfig()
	cfg.RemotePort = p.places[0].LocalAddr().(*net.UDPAddr).Port
	cfg.Events = func(local, remote identity.Identity, kind string, attrs ...slog.Attr) {
		p.doubts.record(local, remote, kind, attrs...)
		p.moves.record(local, remote, kind, attrs...)
	}
	for _, change := range set {
		change(&cfg)
	}
	p.initiator, p.responder = dialPaused(t, h, cfg)
	if p.initiator.follows() {
		t.Fatal("the dialing end follows, so this proves nothing")
	}
	t.Cleanup(p.close)
	p.ended = runSession(t, p.initiator)
	p.peerEnded = runSession(t, p.responder)
	synctest.Wait()
	return p
}

// carry hands each datagram conn receives to on, with its IKE header or nil, until conn closes
func carry(conn *transport.MemoryConn, on func(header *Header, raw []byte)) {
	buf := make([]byte, 65536)
	for {
		n, _, err := conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		var header *Header
		if n > 4 {
			header, _ = decodeHeader(buf[4:n])
		}
		on(header, buf[:n])
	}
}

func (p *movablePair) reaches(place int, header *Header) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.passes != nil && header != nil && !p.passes(true, place, header) {
		return false
	}
	return p.reachesLocked(place)
}

func (p *movablePair) reachesLocked(place int) bool {
	return place == p.at || place == 0 && p.firstLives
}

// leaves is the place a datagram of the answering end comes from, nil for one that is lost
func (p *movablePair) leaves(header *Header) *transport.MemoryConn {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.passes != nil && header != nil && !p.passes(false, p.at, header) {
		return nil
	}
	if p.at != 0 && p.asked.IsZero() && header != nil && !header.IsResponse() {
		p.asked = time.Now()
	}
	return p.places[p.at]
}

func (p *movablePair) move(to int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.at = to
}

func (p *movablePair) askedAt() time.Time {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.asked
}

// requests is how many requests the dialing end has started on its current IKE SA, by the Message IDs they took
func (p *movablePair) requests() uint32 {
	ctx := p.initiator.currentContext()
	ctx.localMIDMu.Lock()
	defer ctx.localMIDMu.Unlock()
	return ctx.nextLocalMID
}

// waitOutDoubt has the dialing end wait, its window free, until its doubt is spent but for readying, at most afterThisSend, which each look at the path then takes
// a rekey of its own that holds the checks back leaves the window free once the peer's rekey ended the check, so the wait of Run can outlast the doubt
func (p *movablePair) waitOutDoubt(t *testing.T, readying time.Duration) {
	t.Helper()
	p.chat()
	p.move(1)
	p.responder.Probe()
	synctest.Wait()
	p.initiator.quiet.Store(true)
	time.Sleep(peerRekeys)
	if err := p.responder.RekeyIKE(); err != nil {
		t.Fatal(err)
	}
	// the ask starts the wait anew, which then lasts past the doubt
	spent := p.askedAt().Add(requestBudget)
	time.Sleep(time.Until(spent) - afterThisSend)
	p.initiator.NextScheduledSend(spent)
	synctest.Wait()
	stillRunning(t, p.ended)
	p.initiator.quiet.Store(false)
	p.initiator.pathMTU = func() (int, error) {
		time.Sleep(readying)
		return noPathMTU()
	}
	time.Sleep(afterThisSend - readying)
}

func (p *movablePair) close() {
	p.initiator.Mux().Close()
	p.responder.Mux().Close()
	for _, conn := range slices.Concat(p.places, []*transport.MemoryConn{p.near}) {
		conn.Close()
	}
}

// chat has each end take the other's ESP every peerESPEvery while both sessions stand, the answering end only while the first place reaches it
func (p *movablePair) chat() {
	p.running.Go(func() {
		ticker := time.NewTicker(peerESPEvery)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
			case <-p.initiator.Mux().Done():
				return
			case <-p.responder.Mux().Done():
				return
			}
			p.initiator.NoteTraffic()
			p.mu.Lock()
			hears := p.reachesLocked(0)
			p.mu.Unlock()
			if hears {
				p.responder.NoteTraffic()
			}
		}
	})
}

// lost waits for the dialing end's session to end and returns how long after the first request from another place that was, and why
func (p *movablePair) lost(t *testing.T) (time.Duration, error) {
	t.Helper()
	select {
	case err := <-p.ended:
		return time.Since(p.askedAt()), err
	case <-time.After(stuckAfter):
		t.Fatalf("the session still stands %s after its peer moved, sending to an address that reaches nobody", stuckAfter)
		return 0, nil
	}
}

// RFC 7296 section 2.4: "An endpoint MUST conclude that the other endpoint has failed only when repeated attempts to contact it have gone unanswered for a timeout period"
// the peer's ESP and requests keep coming from its new address, and none of them stands for an answer to the check at the old one
func TestDialingEndLeavesTheAddressItsPeerMovedFrom(t *testing.T) {
	for _, nat := range []NAT{NATBehind, NATUnknown} {
		for _, watches := range []bool{true, false} {
			t.Run(fmt.Sprintf("NAT %s, peer that checks as it moves %v", nat, watches), bubble.Run(func(t *testing.T) {
				p := dialMovable(t, newResponderHarness(t, nil), 2)
				if nat == NATUnknown {
					p.initiator.hub.NetworkChanged()
				}
				if got := p.initiator.NAT(); got != nat {
					t.Fatalf("the dialing end's NAT is %s, want %s", got, nat)
				}
				p.chat()
				time.Sleep(stuckAfter)
				stillRunning(t, p.ended)
				stored := p.initiator.Mux().Endpoint().String()

				moved := time.Now()
				p.move(1)
				if watches {
					p.responder.Probe()
				}
				took, err := p.lost(t)
				if took != heardCheck {
					t.Errorf("the session ended %s after the peer's first request from its new address, want %s", took, heardCheck)
				}
				if waited := p.askedAt().Sub(moved); waited > activeDPDIntervals*defaultDPDInterval {
					t.Errorf("the peer first asked %s after it moved, want within %s", waited, activeDPDIntervals*defaultDPDInterval)
				}
				from := p.places[1].LocalAddr().String()
				if err == nil || !strings.Contains(err.Error(), "unresponsive at "+stored) || !strings.Contains(err.Error(), from) {
					t.Errorf("the session ended with %v, want it to name %s as unresponsive and %s as where the peer was heard", err, stored, from)
				}
				if got := p.initiator.Mux().Endpoint().String(); got != stored || len(p.moves.events()) != 0 {
					t.Errorf("the session ended sending to %s after %d moves, want %s and none", got, len(p.moves.events()), stored)
				}
				if got := p.doubts.events(); len(got) != 1 || got[0]["from"] != from {
					t.Errorf("the session recorded the doubts %v, want one from %s", got, from)
				}
				if got := p.initiator.OpenDoubt(); got != (Doubt{}) {
					t.Errorf("the ended session tells the doubt %+v, want none", got)
				}
			}))
		}
	}
}

// a peer of another implementation that sends ESP alone from its new address opens no doubt, so this end's Child SA rekey finds out
// that ESP proves the peer alive until the keys go at the lifetime, and the rekey's first deadline defaultDPDInterval or more later ends the session
func TestESPAloneHoldsASessionOnlyToItsChildSAsLifetime(t *testing.T) {
	const longestWait = requestTimeout << (maxRetransmits - 1)
	bubble.Run(func(t *testing.T) {
		p := dialMovable(t, newResponderHarness(t, nil), 2, func(cfg *PeerConfig) {
			cfg.ChildRekeyInterval, cfg.RekeyMargin, cfg.RekeyJitter = DefaultChildRekey, DefaultRekeyMargin, DefaultRekeyJitter
		})
		made := time.Now()
		withdrawn := make(chan struct{})
		p.initiator.SetChildRetireHandler(func(uint32) error { close(withdrawn); return nil })
		p.mu.Lock()
		p.passes = func(dialing bool, _ int, header *Header) bool { return dialing || header.IsResponse() }
		p.mu.Unlock()
		p.move(1)
		p.running.Go(func() {
			// off the full second, so none comes as the keys go
			for time.Sleep(peerESPEvery / 2); ; time.Sleep(peerESPEvery) {
				select {
				case <-withdrawn:
					return
				case <-p.initiator.Mux().Done():
					return
				default:
					p.initiator.NoteTraffic()
				}
			}
		})
		time.Sleep(DefaultChildRekey)
		synctest.Wait()
		stillRunning(t, p.ended)
		_, err := p.lost(t)
		if past := time.Since(made) - DefaultChildRekey; past < defaultDPDInterval || past >= defaultDPDInterval+longestWait {
			t.Errorf("the session ended %s past its Child SA's lifetime, want from %s to less than %s", past, defaultDPDInterval, defaultDPDInterval+longestWait)
		}
		if err == nil || !strings.Contains(err.Error(), "peer unresponsive after ") {
			t.Errorf("the session ended with %v, want its peer unresponsive", err)
		}
		wantDoubts(t, p.doubts, 0)
	})(t)
}

// the check at the old address stays the same one while the peer moves on, and the error names the place it was heard from last
func TestLostSessionNamesTheLastPlaceItsPeerAskedFrom(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		p := dialMovable(t, newResponderHarness(t, nil), 3)
		p.chat()
		for place := 1; place < len(p.places); place++ {
			p.move(place)
			p.responder.Probe()
			time.Sleep(peerRekeys)
		}
		took, err := p.lost(t)
		if took != heardCheck {
			t.Errorf("the session ended %s after the peer's first request from a new address, want %s", took, heardCheck)
		}
		last := p.places[len(p.places)-1].LocalAddr().String()
		if err == nil || !strings.HasSuffix(err.Error(), "last heard from "+last) {
			t.Errorf("the session ended with %v, want it to name %s as where the peer was last heard", err, last)
		}
		wantDoubts(t, p.doubts, 1)
	})(t)
}

// a rekey of the IKE SA ends the check on the SA it replaces, and a check on the next one would start the count over at each of them
func TestRekeysOfAPeerThatMovedKeepNoStaleAddress(t *testing.T) {
	for name, rekey := range map[string]func(*Session) error{"Child SA": (*Session).RekeyChild, "IKE SA": (*Session).RekeyIKE} {
		t.Run(name, bubble.Run(func(t *testing.T) {
			p := dialMovable(t, newResponderHarness(t, nil), 2)
			p.chat()
			p.move(1)
			p.running.Go(func() {
				for {
					err := rekey(p.responder)
					if p.initiator.Mux().IsClosed() || p.responder.Mux().IsClosed() {
						return
					}
					if err != nil {
						t.Errorf("the peer's rekey failed: %v", err)
						return
					}
					time.Sleep(peerRekeys)
				}
			})
			took, err := p.lost(t)
			if took > longestDoubt {
				t.Errorf("the session ended %s after the peer's first request from its new address, want within %s", took, longestDoubt)
			}
			if err == nil || !strings.Contains(err.Error(), "unresponsive at ") {
				t.Errorf("the session ended with %v, want it to name the address nobody answered at", err)
			}
		}))
	}
}

// the peer's first rekey ends the first check, and its second one comes with requestBudget over and the next check outstanding
// a request of this end's that waits behind that check would have a budget of its own if it took the window the check leaves as its IKE SA goes
// a rekey of the IKE SA that offers an additional key exchange holds the checks back
func TestRequestBehindAReplacedCheckBuysNoTime(t *testing.T) {
	for name, holds := range map[string]bool{"checks free": false, "checks held back": true} {
		t.Run(name, bubble.Run(func(t *testing.T) {
			p := dialMovable(t, newResponderHarness(t, nil), 2)
			p.chat()
			p.move(1)
			p.responder.Probe()
			synctest.Wait()
			rekeyed := p.initiator.currentContext()
			for _, at := range []time.Duration{peerRekeys, requestBudget + peerESPEvery} {
				time.Sleep(time.Until(p.askedAt().Add(at)))
				stillRunning(t, p.ended)
				if at > requestBudget {
					p.initiator.quiet.Store(holds)
					p.initiator.requests <- &localRequest{exchange: INFORMATIONAL, result: make(chan requestResult, 1)}
				}
				if err := p.responder.RekeyIKE(); err != nil {
					t.Fatal(err)
				}
				if rekeyed == p.initiator.currentContext() {
					t.Fatal("the peer's rekey left the IKE SA in place, so this proves nothing")
				}
				rekeyed = p.initiator.currentContext()
			}
			if took, _ := p.lost(t); took <= requestBudget || took > longestDoubt {
				t.Errorf("the session ended %s after the peer's first request from its new address, want later than %s and within %s", took, requestBudget, longestDoubt)
			}
			// the doubt was spent as the peer made this IKE SA
			if got := p.requests(); got != 0 {
				t.Errorf("the session started %d requests in a spent doubt, want none", got)
			}
		}))
	}
}

// each of these would have a budget of its own, whether it comes as the doubt is spent or just before, and is then readied until it is
func TestNoRequestStartsInASpentDoubt(t *testing.T) {
	for name, comes := range map[string]func(*testing.T, *movablePair){
		"report of an unknown SPI": func(t *testing.T, p *movablePair) { strayESP(t, p.initiator, p.places[0], strayedSPI) },
		"probe":                    func(_ *testing.T, p *movablePair) { p.initiator.Probe() },
		"check of the schedule":    func(_ *testing.T, p *movablePair) { p.initiator.NextScheduledSend(time.Now()) },
		// its refusal alone wakes Run, where a rekey that ends would do so too
		"request of the queue with the checks held back": func(_ *testing.T, p *movablePair) {
			p.initiator.quiet.Store(true)
			p.running.Go(func() { _, _ = p.initiator.request(INFORMATIONAL, nil) })
		},
		"question": func(t *testing.T, p *movablePair) {
			if asked := p.initiator.AskSeen(t.Context()); asked.Started() || asked.NotAsked != SeenEnded {
				t.Errorf("AskSeen started a question %v, not asked %q, want not asked %q", asked.Started(), asked.NotAsked, SeenEnded)
			}
		},
	} {
		for _, readying := range []time.Duration{0, afterThisSend} {
			// a question is readied without asking the path
			if name == "question" && readying != 0 {
				continue
			}
			t.Run(fmt.Sprintf("%s, readied in %s", name, readying), bubble.Run(func(t *testing.T) {
				p := dialMovable(t, newResponderHarness(t, nil), 2)
				p.waitOutDoubt(t, readying)
				started := p.requests()
				comes(t, p)
				if took, err := p.lost(t); took != requestBudget || err == nil || !strings.Contains(err.Error(), "unresponsive at ") {
					t.Errorf("the session ended %s after the peer's first request from its new address with %v, want %s and the address nobody answered at", took, err, requestBudget)
				}
				if got := p.requests() - started; got != 0 {
					t.Errorf("the session started %d requests in a spent doubt, want none", got)
				}
			}))
		}
	}
}

// a close that began in time still tells the peer, which may receive at the old address again
func TestCloseThatOutlastsADoubtSendsItsDelete(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		p := dialMovable(t, newResponderHarness(t, nil), 2)
		p.waitOutDoubt(t, afterThisSend)
		started := p.requests()
		p.mu.Lock()
		p.firstLives = true
		p.mu.Unlock()
		if err := p.initiator.DeleteIKE(); err != nil {
			t.Errorf("the closing session's Delete ended with %v, want the peer's answer", err)
		}
		if got := p.requests() - started; got != 1 {
			t.Errorf("the closing session started %d requests, want its Delete alone", got)
		}
		if err := endedWithin(t, p.peerEnded, "peer's"); !errors.Is(err, errPeerDeletedIKE) {
			t.Errorf("the peer's session ended with %v, want the closing one's Delete, %v", err, errPeerDeletedIKE)
		}
	})(t)
}

// the old address still reaches the peer, whose rekey of the IKE SA comes while the first sends of the check are lost
func TestRekeyInsideACheckLeavesRoomForAnother(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		p := dialMovable(t, newResponderHarness(t, nil), 2)
		p.chat()
		lost := true
		p.mu.Lock()
		p.firstLives = true
		p.passes = func(dialing bool, _ int, header *Header) bool { return !lost || !dialing || header.IsResponse() }
		p.mu.Unlock()
		p.move(1)
		p.responder.Probe()
		time.Sleep(peerRekeys)
		opened := p.initiator.OpenDoubt()
		if err := p.responder.RekeyIKE(); err != nil {
			t.Fatal(err)
		}
		// the rekey ends the check and not the doubt
		if got := p.initiator.OpenDoubt(); got != opened || got == (Doubt{}) {
			t.Errorf("after the peer's rekey the session tells the doubt %+v, want %+v as before", got, opened)
		}
		p.mu.Lock()
		lost = false
		p.mu.Unlock()
		time.Sleep(stuckAfter)
		stillRunning(t, p.ended)
		p.responder.Probe()
		synctest.Wait()
		wantDoubts(t, p.doubts, 2)
	})(t)
}

func TestDeleteHoldingTheWindowPutsTheCheckOff(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		p := dialMovable(t, newResponderHarness(t, nil), 2)
		p.chat()
		deleting := make(chan struct{})
		p.mu.Lock()
		p.passes = func(dialing bool, _ int, header *Header) bool {
			if dialing && p.at == 0 && header.ExchangeType == INFORMATIONAL && !header.IsResponse() {
				p.at = 1
				close(deleting)
			}
			return true
		}
		p.mu.Unlock()
		rekeyed := make(chan error, 1)
		p.running.Go(func() { rekeyed <- p.initiator.RekeyIKE() })
		select {
		case <-deleting:
		case err := <-rekeyed:
			t.Fatalf("the rekey ended with %v before its Delete went out", err)
		case <-time.After(stuckAfter):
			t.Fatalf("neither the Delete of the replaced IKE SA nor the end of the rekey came within %s of its start", stuckAfter)
		}
		p.responder.Probe()
		if took, _ := p.lost(t); took != deadDelete+heardCheck {
			t.Errorf("the session ended %s after the peer's first request from its new address, want %s", took, deadDelete+heardCheck)
		}
	})(t)
}

func TestRekeyOutstandingAsThePeerMovesHasASilentPeersSends(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		p := dialMovable(t, newResponderHarness(t, nil), 2)
		p.chat()
		p.move(1)
		started := time.Now()
		var sends []time.Duration
		p.mu.Lock()
		p.passes = func(dialing bool, _ int, header *Header) bool {
			if dialing && header.ExchangeType == CREATE_CHILD_SA {
				sends = append(sends, time.Since(started))
			}
			return true
		}
		p.mu.Unlock()
		p.running.Go(func() { _ = p.initiator.RekeyChild() })
		time.Sleep(peerESPEvery)
		p.responder.Probe()
		_, _ = p.lost(t)
		if took := time.Since(started); took != requestBudget {
			t.Errorf("the session ended %s after its rekey went out, want %s", took, requestBudget)
		}
		p.mu.Lock()
		defer p.mu.Unlock()
		if want := []time.Duration{0, 2 * time.Second, 6 * time.Second, 14 * time.Second, 30 * time.Second}; !slices.Equal(sends, want) {
			t.Errorf("the rekey went out after %v, want %v", sends, want)
		}
	})(t)
}

// stayingPeer is the scripted peer of a session that dialed and finds a NAT, so the session stays where its peer moves
func stayingPeer(t *testing.T) (*collisionPeer, *kindRecorder, <-chan error) {
	t.Helper()
	p, _ := chainPeer(t, time.Now())
	p.session = newSession(p.session.mux, nil, p.old, RekeyTiming{}, p.session.suites, true, nil)
	p.session.dialed, p.session.nat = true, NATBehind
	doubts := &kindRecorder{kind: "ike.endpoint.doubted"}
	p.session.events = doubts.record
	run := runSession(t, p.session)
	synctest.Wait()
	return p, doubts, run
}

// checkAtOnce reads the liveness check that has already gone to the address the session keeps
func checkAtOnce(p *collisionPeer) *Header {
	p.t.Helper()
	began := time.Now()
	check, inner := p.next("the check of the address the session keeps", INFORMATIONAL, false)
	if waited := time.Since(began); waited != 0 || len(inner) != 0 {
		p.t.Fatalf("a request of payload types %v went after %s, want an empty liveness check at once", payloadTypes(inner), waited)
	}
	return check
}

func (p *collisionPeer) answerCheck(check *Header) {
	p.t.Helper()
	p.reply(INFORMATIONAL, check.MessageID, nil)
	synctest.Wait()
}

// sealed is the peer's empty INFORMATIONAL request at mid, whose copies are the same bytes
func (p *collisionPeer) sealed(mid uint32) []byte {
	p.t.Helper()
	raw, err := EncryptMessage(p.old.suite, p.old.sker, Header{SPIInitiator: collisionOldSPIi, SPIResponder: collisionOldSPIr, ExchangeType: INFORMATIONAL, MessageID: mid}, nil, nil)
	if err != nil {
		p.t.Fatal(err)
	}
	return raw
}

func (p *collisionPeer) sendFrom(conn *transport.MemoryConn, raw []byte) {
	p.t.Helper()
	if _, err := conn.WriteToUDP(withNonESPMarker(raw), p.addr); err != nil {
		p.t.Fatal(err)
	}
	synctest.Wait()
}

func wantDoubts(t *testing.T, doubts *kindRecorder, want int) {
	t.Helper()
	if got := doubts.events(); len(got) != want {
		t.Fatalf("the session recorded the doubts %v, want %d", got, want)
	}
}

// a party on the path sends a copy of the peer's request from its own address, and the copy arrives first
func TestCopiedRequestNeitherEndsNorMovesASession(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		p, doubts, run := stayingPeer(t)
		stored := p.session.Mux().Endpoint().AddrPort()
		request := p.sealed(0)
		p.sendFrom(listenPeer(t), request)
		check := checkAtOnce(p)
		p.sendFrom(p.conn, request)
		p.next("the answer to the peer's own request", INFORMATIONAL, true)
		p.answerCheck(check)
		idleFor(stuckAfter, p.session)
		stillRunning(t, run)
		if !p.silent(afterThisSend) {
			t.Error("the session sent a request after its check was answered")
		}
		if got := p.session.Mux().Endpoint().AddrPort(); got != stored {
			t.Errorf("the session sends to %s, want %s as before", got, stored)
		}
		wantDoubts(t, doubts, 1)
	})(t)
}

func TestOldAndForgedRequestsOpenNoDoubt(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		p, doubts, _ := stayingPeer(t)
		elsewhere := listenPeer(t)
		first, second, forged := p.sealed(0), p.sealed(1), p.sealed(2)
		forged[len(forged)-1] ^= 1
		p.sendFrom(p.conn, first)
		p.next("the first answer", INFORMATIONAL, true)
		p.sendFrom(elsewhere, first)
		p.sendFrom(p.conn, second)
		p.next("the second answer", INFORMATIONAL, true)
		p.sendFrom(elsewhere, first)
		p.sendFrom(elsewhere, second)
		p.sendFrom(elsewhere, forged)
		wantDoubts(t, doubts, 0)
		if !p.silent(afterThisSend) {
			t.Error("the session checked the address it keeps")
		}
		p.sendFrom(elsewhere, p.sealed(2))
		wantDoubts(t, doubts, 1)
		checkAtOnce(p)
	})(t)
}

func TestAnswerToACheckSentBeforeTheMoveEndsNoDoubt(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		p, doubts, _ := stayingPeer(t)
		p.session.Probe()
		before := checkAtOnce(p)
		moved := listenPeer(t)
		movedRequest(p, moved, 0)
		p.answerCheck(before)
		after := checkAtOnce(p)
		movedRequest(p, moved, 1)
		wantDoubts(t, doubts, 1)
		p.answerCheck(after)
		idleFor(stuckAfter, p.session)
		if !p.silent(afterThisSend) {
			t.Error("the session sent a request after its check was answered")
		}
		movedRequest(p, moved, 2)
		wantDoubts(t, doubts, 2)
		checkAtOnce(p)
	})(t)
}

// a view reads the address in doubt, where the peer's last request from elsewhere came from and when the first one did, and nothing once an answer ended the doubt
func TestOpenDoubtIsToldUntilAnAnswerEndsIt(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		p, _, _ := stayingPeer(t)
		told := func(when string, want Doubt) {
			t.Helper()
			if got := p.session.OpenDoubt(); got != want {
				t.Errorf("%s the session tells the doubt %+v, want %+v", when, got, want)
			}
		}
		var atEvent Doubt
		p.session.events = func(_, _ identity.Identity, kind string, _ ...slog.Attr) {
			if kind == "ike.endpoint.doubted" {
				atEvent = p.session.OpenDoubt()
			}
		}
		told("before a move", Doubt{})
		first, second := listenPeer(t), listenPeer(t)
		opened := Doubt{At: p.session.Mux().Endpoint().AddrPort(), From: addrOf(first.LocalAddr().(*net.UDPAddr)), Since: time.Now()}
		movedRequest(p, first, 0)
		if atEvent != opened {
			t.Errorf("as the doubt's event goes out the session tells the doubt %+v, want %+v", atEvent, opened)
		}
		told("after a move", opened)
		check := checkAtOnce(p)
		time.Sleep(requestTimeout / 2)
		movedRequest(p, second, 1)
		told("after another move", Doubt{At: opened.At, From: addrOf(second.LocalAddr().(*net.UDPAddr)), Since: opened.Since})
		p.answerCheck(check)
		told("after the answer", Doubt{})
	})(t)
}

// a session that takes part in many moves asks as slowly as one with an idle peer does
func TestManyMovesMakeOneCheckAtATime(t *testing.T) {
	const moves, checks = 12, 12
	bubble.Run(func(t *testing.T) {
		p, doubts, run := stayingPeer(t)
		mid := uint32(0)
		move := func() {
			for range moves {
				movedRequest(p, listenPeer(t), mid)
				mid++
			}
		}
		move()
		check := checkAtOnce(p)
		for i := range checks {
			if !p.silent(afterThisSend) {
				t.Fatalf("a second request went beside check %d", i)
			}
			wantDoubts(t, doubts, i+1)
			p.answerCheck(check)
			answered := time.Now()
			move()
			idleFor(time.Until(answered.Add(defaultDPDInterval))-2*afterThisSend, p.session)
			if !p.silent(afterThisSend) {
				t.Fatalf("a check went %s after the answer to check %d, want %s", time.Since(answered), i, defaultDPDInterval)
			}
			time.Sleep(afterThisSend)
			synctest.Wait()
			check = checkAtOnce(p)
		}
		stillRunning(t, run)
	})(t)
}

// the peer may still ask on an IKE SA that a rekey replaced, before the Delete that ends it and, where that Delete went unanswered, after it
func TestRequestOnAReplacedIKESAOpensNoDoubt(t *testing.T) {
	for name, kept := range map[string]bool{"before its Delete": false, "kept past an unanswered Delete": true} {
		t.Run(name, bubble.Run(func(t *testing.T) {
			p, _ := chainPeer(t, time.Now())
			current := &ikeContext{suite: p.old.suite, spiI: collisionOldSPIi + 1, spiR: collisionOldSPIr + 1, established: time.Now(), skei: p.old.skei, sker: p.old.sker}
			if err := p.session.mux.RegisterIKE(current.spiI); err != nil {
				t.Fatal(err)
			}
			s := newSession(p.session.mux, nil, current, RekeyTiming{}, p.session.suites, true, nil)
			p.session = s
			p.old.kept, p.old.replacedAt = kept, time.Now()
			s.old, s.oldBy = p.old, time.Now().Add(stuckAfter)
			s.dialed, s.nat = true, NATBehind
			doubts := &kindRecorder{kind: "ike.endpoint.doubted"}
			s.events = doubts.record
			runSession(t, s)
			movedRequest(p, listenPeer(t), 0)
			synctest.Wait()
			wantDoubts(t, doubts, 0)
			if !p.silent(afterThisSend) {
				t.Error("the session checked the address it keeps")
			}
		}))
	}
}

// followerInDoubt is the scripted peer of a session that follows with a doubt open, whose check has gone to the address it keeps
// the question went out before the peer's request from moved opened the doubt, so its answer ended no doubt, but it found no NAT
func followerInDoubt(t *testing.T) (p *collisionPeer, doubts *kindRecorder, moved *transport.MemoryConn, check *Header) {
	t.Helper()
	p = newHubFollowPeer(t, true, true)
	p.session.nat = NATBehind
	doubts = &kindRecorder{kind: "ike.endpoint.doubted"}
	p.session.events = doubts.record
	runSession(t, p.session)
	if !ask(t, p.session) {
		t.Fatal("AskSeen started no question")
	}
	question, _ := p.next("the question", INFORMATIONAL, false)
	moved = listenPeer(t)
	movedRequest(p, moved, 0)
	wantDoubts(t, doubts, 1)
	p.reply(INFORMATIONAL, question.MessageID, []RawPayload{seenNotify(encodeSeen(addrOf(p.addr)))})
	synctest.Wait()
	if got := p.session.NAT(); got != NATNone {
		t.Fatalf("after the answer the NAT is %s, want %s", got, NATNone)
	}
	return p, doubts, moved, checkAtOnce(p)
}

func wantEndpoint(t *testing.T, s *Session, at *transport.MemoryConn) {
	t.Helper()
	if got, want := s.Mux().Endpoint().AddrPort(), addrOf(at.LocalAddr().(*net.UDPAddr)); got != want {
		t.Fatalf("the session sends to %s, want %s", got, want)
	}
}

// followerInASecondDoubt is followerInDoubt one doubt on, with a check of moved out that the peer has not answered
// the second doubt opens within defaultDPDInterval of the first one's end, so no request of it is outstanding as the session follows again and has the new address checked
func followerInASecondDoubt(t *testing.T) (p *collisionPeer, doubts *kindRecorder, moved *transport.MemoryConn) {
	t.Helper()
	p, doubts, moved, check := followerInDoubt(t)
	p.answerCheck(check)
	p.session.hub.NetworkChanged()
	movedRequest(p, moved, 1)
	wantDoubts(t, doubts, 2)
	p.session.seenMu.Lock()
	p.session.nat, p.session.natGen = NATNone, p.session.hub.Network()
	p.session.seenMu.Unlock()
	movedRequest(p, moved, 2)
	return p, doubts, moved
}

// the peer's answer to a check of another address says nothing of the one in doubt, so a refusal of that check leaves the doubt open, and no other opens once the session stays again
func TestRefusedCheckOfANewAddressEndsNoDoubt(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		p, doubts, moved := followerInASecondDoubt(t)
		stored := p.conn
		p.conn = moved
		check, _ := p.next("the check of the new address", INFORMATIONAL, false)
		p.reply(INFORMATIONAL, check.MessageID, []RawPayload{notifyOf(N_NO_ADDITIONAL_SAS, nil)})
		synctest.Wait()
		p.conn = stored
		wantEndpoint(t, p.session, stored)

		p.session.hub.NetworkChanged()
		movedRequest(p, moved, 3)
		wantDoubts(t, doubts, 2)
	})(t)
}

// a doubt left open would swallow the one that opens once the network has changed and the session stays again
func TestMoveOfAnEndInDoubtEndsTheDoubt(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		p, doubts, moved := followerInASecondDoubt(t)
		answerCheck(p, moved)
		wantEndpoint(t, p.session, moved)
		if got := p.session.OpenDoubt(); got != (Doubt{}) {
			t.Errorf("after the move the session tells the doubt %+v, want none", got)
		}

		p.session.hub.NetworkChanged()
		movedRequest(p, listenPeer(t), 3)
		wantDoubts(t, doubts, 3)
		if got, want := doubts.events()[2], moved.LocalAddr().String(); got["endpoint"] != want {
			t.Errorf("the third doubt is %v, want it at %s", got, want)
		}
	})(t)
}

// an answer that ends the doubt of an end that follows by now moves nothing, and the next doubt's check waits as long after it as after any answer that ended one
func TestAnswerThatEndsADoubtPutsTheNextCheckOff(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		p, doubts, moved, check := followerInDoubt(t)
		stored := p.conn
		p.conn = moved
		p.answerCheck(check)
		p.conn = stored
		answered := time.Now()
		wantEndpoint(t, p.session, stored)

		p.session.hub.NetworkChanged()
		movedRequest(p, listenPeer(t), 1)
		wantDoubts(t, doubts, 2)
		idleFor(time.Until(answered.Add(defaultDPDInterval))-2*afterThisSend, p.session)
		if !p.silent(afterThisSend) {
			t.Fatalf("a check went within %s of the answer that ended the last doubt, want it %s after", time.Since(answered), defaultDPDInterval)
		}
		time.Sleep(afterThisSend)
		synctest.Wait()
		checkAtOnce(p)
	})(t)
}

// a peer that is heard has longer to answer a rekey than a silent one, and it keeps that time where it moves meanwhile and the session follows it
// a doubt opened at the peer's request from its new address would end the session as the time of a silent peer is over
func TestBusyPeerThatMovesKeepsItsTimeToAnswer(t *testing.T) {
	for name, dialed := range map[string]bool{"end that dialed, behind no NAT": true, "end that answered": false} {
		t.Run(name, bubble.Run(func(t *testing.T) {
			r := roam(t, func(s *Session) { s.dialed = dialed })
			if !r.s.follows() {
				t.Fatal("the session does not follow its peer, so this proves nothing")
			}
			rekeyed := make(chan error, 1)
			go func() { rekeyed <- r.s.RekeyChild() }()
			r.pass(40 * time.Second)
			r.request("away")
			r.sent("0s home CREATE_CHILD_SA 2", "2s home CREATE_CHILD_SA 2", "6s home CREATE_CHILD_SA 2", "14s home CREATE_CHILD_SA 2", "30s home CREATE_CHILD_SA 2",
				"40s away CREATE_CHILD_SA 2")
			r.pass(requestBudget - 40*time.Second)
			if len(r.ended) != 0 {
				t.Fatalf("the session ended with %v while its peer, which it follows, was heard", <-r.ended)
			}
			request := r.sent("1m2s away CREATE_CHILD_SA 2", "1m2s home CREATE_CHILD_SA 2")[0]
			r.reply("away", request, acceptChild(t, request.inner)...)
			r.reply("away", r.sent("1m2s away INFORMATIONAL 3", "1m2s home INFORMATIONAL 3")[0])
			if err := <-rekeyed; err != nil {
				t.Errorf("the rekey ended with %v", err)
			}
			r.checks("1m2s away INFORMATIONAL 4", "away")
			r.recorded("check away sent", "moved away check")
		}))
	}
}

func TestEndThatFollowsHasNoDoubt(t *testing.T) {
	for _, test := range []struct {
		name   string
		dialed bool
		nat    NAT
	}{
		{"end that dialed, behind no NAT", true, NATNone},
		{"end that answered, behind a NAT", false, NATBehind},
		{"end that answered, with no NAT known", false, NATUnknown},
	} {
		t.Run(test.name, bubble.Run(func(t *testing.T) {
			p := followPeer(t, test.dialed, test.nat)
			doubts := &kindRecorder{kind: "ike.endpoint.doubted"}
			p.session.events = doubts.record
			moved := listenPeer(t)
			movedRequest(p, moved, 0)
			answerCheck(p, moved)
			wantDoubts(t, doubts, 0)
			for _, conn := range []*transport.MemoryConn{p.conn, moved} {
				p.conn = conn
				if !p.silent(afterThisSend) {
					t.Errorf("the session sent a request to %s", conn.LocalAddr())
				}
			}
		}))
	}
}
