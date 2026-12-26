// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"encoding/binary"
	"errors"
	"runtime"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"ranet3.com/pkgs/ranet3/internal/bubble"
	"ranet3.com/pkgs/ranet3/transport"
)

// orderedRemoteSPI is the peer's inbound SPI of the creation these tests have it send
const orderedRemoteSPI = 0x50607080

// answeredCreation is the inbound SPI the session picked in the answer that took the peer's creation
func answeredCreation(t *testing.T, answer []RawPayload, while string) uint32 {
	t.Helper()
	if err := refusal("the peer's creation", answer); err != nil {
		t.Fatalf("the peer's creation was answered with %v while %s", err, while)
	}
	return offeredSPI(t, answer)
}

// holdsCreation checks the one Child SA of the session is that of the peer's creation
func holdsCreation(t *testing.T, s *Session, local uint32) {
	t.Helper()
	if child := s.Child(); child.LocalSPI != local || child.RemoteSPI != orderedRemoteSPI {
		t.Errorf("the session holds Child SA %08x/%08x, want %08x/%08x of the peer's creation", child.LocalSPI, child.RemoteSPI, local, uint32(orderedRemoteSPI))
	}
}

// RFC 7296 section 2.3: "An IKE endpoint MUST wait for a response to each of its messages before sending a subsequent message"
// so a creation that waits for the answer to a liveness check has nothing on its way, and the original initiator answers the peer's, whose Child SA ends the one that waits
func TestCreationThatWaitsForALivenessCheckLeavesThePeers(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		s, peer, _, _ := spiSession(t)
		s.childRekeyEnded = make(chan struct{}, 1)
		runSession(t, s)
		s.Probe()
		_, check, _ := readOwnRequest(t, s, peer)
		if check.ExchangeType != INFORMATIONAL {
			t.Fatalf("the session sent exchange %d first, want its liveness check", check.ExchangeType)
		}
		created := started(s.RekeyChild)
		p := &closingPeer{conn: peer, held: s.current, to: muxLoopback(s.mux)}
		p.send(t, Header{ExchangeType: CREATE_CHILD_SA}, childCreation(orderedRemoteSPI))
		made := answeredCreation(t, p.answer(t).inner, "the session's own waited for the answer to its liveness check")
		answerOwnRequest(t, s, peer, check, nil)
		if err := <-created; !errors.Is(err, errChildReplaced) {
			t.Errorf("the creation that waited ended with %v, want %v", err, errChildReplaced)
		}
		holdsCreation(t, s, made)
		if err := peer.SetReadDeadline(time.Now().Add(quietPeriod)); err != nil {
			t.Fatal(err)
		}
		if n, _, err := peer.ReadFromUDP(make([]byte, 2048)); err == nil {
			t.Errorf("the session sent %d octets once its liveness check was answered, want nothing", n)
		}
	})(t)
}

// a creation whose Child SA the dataplane refused has failed, so the original initiator answers the peer's while the answer to its Delete is still on its way
func TestFailedCreationLeavesThePeersWhileItsDeleteIsOut(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		refused := errors.New("the dataplane refuses the Child SA")
		s, peer, _, _ := spiSession(t)
		s.childRekeyEnded = make(chan struct{}, 1)
		s.SetChildHandler(func(ChildSA) error {
			s.SetChildHandler(nil)
			return refused
		})
		runSession(t, s)
		created := started(s.RekeyChild)
		_, request, _ := readOwnRequest(t, s, peer)
		answerOwnRequest(t, s, peer, request, childCreation(answeredRemoteSPI))
		_, deletion, inner := readOwnRequest(t, s, peer)
		if deletion.ExchangeType != INFORMATIONAL || findType(inner, PayloadD) == nil {
			t.Fatalf("the session sent exchange %d with %v after the refusal, want its Delete", deletion.ExchangeType, payloadTypes(inner))
		}
		p := &closingPeer{conn: peer, held: s.current, to: muxLoopback(s.mux)}
		p.send(t, Header{ExchangeType: CREATE_CHILD_SA}, childCreation(orderedRemoteSPI))
		made := answeredCreation(t, p.answer(t).inner, "the session deleted the Child SA of its own failed one")
		answerOwnRequest(t, s, peer, deletion, nil)
		if err := <-created; !errors.Is(err, refused) {
			t.Errorf("the failed creation ended with %v, want %v", err, refused)
		}
		holdsCreation(t, s, made)
	})(t)
}

// reloading is a running session of the original responder, whose lists change while the peer makes Child SAs and deletes them
type reloading struct {
	s    *Session
	conn *transport.MemoryConn
	peer *closingPeer
	held atomic.Pointer[Suites]
	// asks counts the peer's requests
	asks uint32
}

// startReloading starts a session with no Child SA under timing, and delay gives each jitter it draws up to the rekey jitter, the delay of a rekey a reload forces among them
// each of before changes the session ahead of its start
func startReloading(t *testing.T, timing RekeyTiming, delay func(s *Session) time.Duration, before ...func(s *Session)) *reloading {
	t.Helper()
	s, conn, _, _ := spiSession(t)
	// the original responder answers the peer's creation while its own runs
	s.current.responder, s.current.answeredAuth, s.current.suite.DHGroup = true, true, DH_CURVE25519
	if err := s.mux.RegisterIKE(s.current.spiR); err != nil {
		t.Fatal(err)
	}
	r := &reloading{s: s, conn: conn, peer: &closingPeer{conn: conn, held: s.current, to: muxLoopback(s.mux)}}
	r.held.Store(&Suites{})
	s.suites = func() Suites { return *r.held.Load() }
	s.childRekeyEnded, s.rechecks = make(chan struct{}, 1), make(chan struct{}, 1)
	s.timing = timing
	s.rekeyJitterSource = func(most time.Duration) (time.Duration, error) {
		if most == timing.RekeyJitter {
			return delay(s), nil
		}
		return 0, nil
	}
	for _, change := range before {
		change(s)
	}
	runSession(t, s)
	return r
}

// onNextLists changes a session to run next once, as it reads its lists
func onNextLists(next *atomic.Pointer[func()]) func(s *Session) {
	return func(s *Session) {
		held := s.suites
		s.suites = func() Suites {
			if do := next.Swap(nil); do != nil {
				(*do)()
			}
			return held()
		}
	}
}

func (r *reloading) reload(lists Suites) {
	r.held.Store(&lists)
	r.s.SuitesChanged()
	synctest.Wait()
}

// ask is the session's answer to the peer's next request
func (r *reloading) ask(t *testing.T, exchange ExchangeType, inner []RawPayload) []RawPayload {
	t.Helper()
	r.peer.send(t, Header{ExchangeType: exchange, Flags: FlagInitiator, MessageID: r.asks}, inner)
	r.asks++
	return r.peer.answer(t).inner
}

// childDelete is the peer's Delete of the Child SA whose outbound SPI at the session is remote
func childDelete(remote uint32) []RawPayload {
	return []RawPayload{{Type: PayloadD, Body: EncodeDelete(Delete{Protocol: ProtoESP, SPIs: [][]byte{binary.BigEndian.AppendUint32(nil, remote)}})}}
}

// deletes has the peer delete the session's Child SA, whose outbound SPI is remote
func (r *reloading) deletes(t *testing.T, remote uint32) {
	t.Helper()
	r.ask(t, INFORMATIONAL, childDelete(remote))
	r.holdsNone(t)
}

func (r *reloading) holdsNone(t *testing.T) {
	t.Helper()
	if child := r.s.Child(); child.LocalSPI != 0 {
		t.Fatalf("the session holds Child SA %08x after the peer's Delete", child.LocalSPI)
	}
}

// makesOneLeftOut has the peer make a Child SA, a reload leave out its cipher, and the peer delete it
func (r *reloading) makesOneLeftOut(t *testing.T, while string) {
	t.Helper()
	r.reload(Suites{})
	holdsCreation(t, r.s, answeredCreation(t, r.ask(t, CREATE_CHILD_SA, childCreation(orderedRemoteSPI)), while))
	r.reload(Suites{espCipher: []Transform{encrAES256}})
	r.deletes(t, orderedRemoteSPI)
}

// creates reads the session's next request, which must be a creation of a Child SA
func (r *reloading) creates(t *testing.T) Header {
	t.Helper()
	_, request, inner := readOwnRequest(t, r.s, r.conn)
	if request.ExchangeType != CREATE_CHILD_SA || findType(inner, PayloadN) != nil {
		t.Fatalf("the session sent exchange %d with %v, want a creation of a Child SA", request.ExchangeType, payloadTypes(inner))
	}
	return request
}

// refuses has the peer refuse the creation request
func (r *reloading) refuses(t *testing.T, request Header) {
	t.Helper()
	answerOwnRequest(t, r.s, r.conn, request, []RawPayload{{Type: PayloadN, Body: EncodeNotify(Notify{Type: N_TEMPORARY_FAILURE})}})
}

// a reload leaves out the cipher of a Child SA the peer made while this end's own creation still runs, and the peer deletes that SA before it runs out
// the rekey the reload forced stays due, whenever its delay ends, so the session makes another Child SA with no packet to ask for one
func TestForcedRekeyOutlastsTheCreationThatHeldTheSlot(t *testing.T) {
	for _, tc := range []struct {
		name string
		// delay is the forced rekey's, and refused how long after the Delete the peer's refusal of this end's creation arrives
		delay, refused time.Duration
	}{
		{"due before the Delete", 0, 0},
		{"due between the Delete and the refusal", time.Second, 2 * time.Second},
		{"due after the refusal", 10 * time.Second, 0},
	} {
		t.Run(tc.name, bubble.Run(func(t *testing.T) {
			r := startReloading(t, RekeyTiming{RekeyJitter: time.Minute}, func(*Session) time.Duration { return tc.delay })
			created := started(r.s.RekeyChild)
			request := r.creates(t)
			reloaded := time.Now()
			r.makesOneLeftOut(t, "the original responder's own was on its way")
			time.Sleep(tc.refused)
			r.refuses(t, request)
			if err := <-created; !temporaryRefusal(err) {
				t.Fatalf("the refused creation ended with %v", err)
			}
			r.creates(t)
			if waited := time.Since(reloaded); waited < tc.delay {
				t.Errorf("the session sent its creation %s after the reload, want it no sooner than the delay of %s", waited, tc.delay)
			}
		}))
	}
}

// the peer makes 2 Child SAs in turn while the same creation of this end still runs, a reload leaves out each, and the peer deletes it
// the rekey is owed for the SA the lists left out last, whichever creation holds the slot and whether the one owed before it is due
func TestForcedRekeyOfALaterChildSAOutlastsTheCreationThatHeldTheSlot(t *testing.T) {
	const delay = time.Second
	for _, tc := range []struct {
		name string
		// forced says that a reload forced the creation, and retried that the peer refused it once before
		forced, retried bool
		// between is how long after the first of the 2 the peer makes the second
		between time.Duration
	}{
		{"a packet asked for the creation", false, false, 0},
		{"a reload forced the creation", true, false, 0},
		{"the creation is the retry of a refused one", true, true, 2 * delay},
	} {
		t.Run(tc.name, bubble.Run(func(t *testing.T) {
			r := startReloading(t, RekeyTiming{RekeyJitter: time.Minute}, func(*Session) time.Duration { return delay })
			if tc.forced {
				r.makesOneLeftOut(t, "the session had no creation of its own")
			} else {
				started(r.s.RekeyChild)
			}
			request := r.creates(t)
			if tc.retried {
				r.refuses(t, request)
				request = r.creates(t)
			}
			r.makesOneLeftOut(t, "the original responder's own was on its way")
			time.Sleep(tc.between)
			r.makesOneLeftOut(t, "the original responder's own was still on its way")
			r.refuses(t, request)
			r.creates(t)
		}))
	}
}

// the schedule's own creation holds the slot as a reload leaves out the Child SA the peer made meanwhile, so the schedule holds no deadline, and the delay drawn ends past that SA's lifetime
// the rekey the reload forced starts no later than the margin before that lifetime all the same, since the session ends with an SA no rekey replaced by then
func TestForcedRekeyOfALaterChildSAKeepsTheMarginBeforeItsLifetime(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		const lifetime, margin, jitter = 30 * time.Second, 10 * time.Second, 19 * time.Second
		r := startReloading(t, RekeyTiming{ChildRekeyInterval: lifetime, RekeyMargin: margin, RekeyJitter: jitter}, func(*Session) time.Duration { return jitter })
		request := r.creates(t)
		made := time.Now()
		holdsCreation(t, r.s, answeredCreation(t, r.ask(t, CREATE_CHILD_SA, childCreation(orderedRemoteSPI)), "the schedule's own was on its way"))
		time.Sleep(lifetime - jitter + time.Second)
		r.reload(Suites{espCipher: []Transform{encrAES256}})
		time.Sleep(time.Second)
		r.refuses(t, request)
		_, rekey, inner := readOwnRequest(t, r.s, r.conn)
		waited := time.Since(made)
		if rekey.ExchangeType != CREATE_CHILD_SA || findType(inner, PayloadN) == nil {
			t.Fatalf("the session sent exchange %d with %v %s after the peer made the Child SA, want the rekey of that SA", rekey.ExchangeType, payloadTypes(inner), waited)
		}
		if waited > lifetime-margin {
			t.Errorf("the session sent its rekey %s after the peer made the Child SA, want at most %s, its lifetime less the margin", waited, lifetime-margin)
		}
	})(t)
}

// a rekey of this end installs its replacement just as a reload is checked, after the check found the replaced SA left out and before the rekey it forces is recorded
// the lists hold the replacement, so none is owed for it, and the session makes no other once the peer deletes it
func TestForcedRekeyIsNotOwedForAListedReplacement(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		const local, remote = 0x10203040, 0x10203041
		// the delay is drawn between the check and the record
		r := startReloading(t, RekeyTiming{RekeyJitter: time.Minute}, func(s *Session) time.Duration {
			replaced := s.Child()
			if err := s.replaceChild(ChildSA{EncrID: encrAES256.ID, EncrKeyBits: encrAES256.KeyLengthBits, LocalSPI: local, RemoteSPI: remote}, s.current.suite.entry()); err != nil {
				t.Error(err)
			}
			if err := s.retireChild(replaced.RemoteSPI); err != nil {
				t.Error(err)
			}
			return time.Second
		})
		answeredCreation(t, r.ask(t, CREATE_CHILD_SA, childCreation(orderedRemoteSPI)), "the session had no creation of its own")
		r.reload(Suites{espCipher: []Transform{encrAES256}})
		if child := r.s.Child(); child.LocalSPI != local {
			t.Fatalf("the session holds Child SA %08x once the reload was checked, want the replacement %08x", child.LocalSPI, uint32(local))
		}
		r.deletes(t, remote)
		if err := r.conn.SetReadDeadline(time.Now().Add(creationsSettled)); err != nil {
			t.Fatal(err)
		}
		if n, _, err := r.conn.ReadFromUDP(make([]byte, 2048)); err == nil {
			t.Errorf("the session sent %d octets after the peer deleted a Child SA the lists hold, want nothing", n)
		}
	})(t)
}

// a rekey of this end holds the slot and installs its Child SA while a reload is checked, after the lists are read and before the Child SA is judged, the lists leave that SA out, and the peer deletes it before the slot opens
// the rekey is owed for the SA the check judged, so the session makes another
func TestForcedRekeyIsOwedForTheChildSATheCheckJudged(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		const local, remote = 0x10203040, 0x10203041
		var install atomic.Pointer[func()]
		r := startReloading(t, RekeyTiming{RekeyJitter: time.Minute}, func(*Session) time.Duration { return time.Second }, onNextLists(&install))
		// the check at the session's start reads the lists too and must not be the one that meets the install
		synctest.Wait()
		r.s.childRekeying.Store(true)
		entry := r.s.current.suite.entry()
		meanwhile := func() {
			// the check reads the IKE SA ahead of the Child SA, so it waits here until the install is through
			r.s.stateMu.Lock()
			go func() {
				defer r.s.stateMu.Unlock()
				// the yields let the check reach that wait, and one that comes later reads the new Child SA with its generation all the same
				for range 1000 {
					runtime.Gosched()
				}
				if err := r.s.replaceChild(ChildSA{EncrID: encrAES128.ID, EncrKeyBits: encrAES128.KeyLengthBits, LocalSPI: local, RemoteSPI: remote}, entry); err != nil {
					t.Error(err)
				}
			}()
		}
		install.Store(&meanwhile)
		r.reload(Suites{espCipher: []Transform{encrAES256}})
		if child := r.s.Child(); child.LocalSPI != local {
			t.Fatalf("the session holds Child SA %08x once the reload was checked, want %08x", child.LocalSPI, uint32(local))
		}
		r.deletes(t, remote)
		r.s.childRekeying.Store(false)
		r.s.childRekeyEnded <- struct{}{}
		r.creates(t)
	})(t)
}

// the schedule's creation opened the slot, and its result has not reached the session's loop yet, as a reload leaves out the Child SA it made and the peer deletes that SA
// the creation set out from another SA, so the rekey is owed for this one, and the session makes another
func TestForcedRekeyIsOwedWhileTheResultOfAnotherIsOut(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		taken := make(chan struct{})
		r := startReloading(t, RekeyTiming{RekeyJitter: time.Minute}, func(*Session) time.Duration { return time.Second }, func(s *Session) {
			// the event comes once the outcome is there and just ahead of the slot's release, so the creation opens the slot here and goes no further
			s.events = onEvent("ike.rekey.completed", func() {
				s.childRekeying.Store(false)
				s.childRekeyEnded <- struct{}{}
				<-taken
			})
		})
		r.makesOneLeftOut(t, "the session had no creation of its own")
		r.reload(Suites{})
		answerOwnRequest(t, r.s, r.conn, r.creates(t), childCreation(answeredRemoteSPI))
		synctest.Wait()
		r.reload(Suites{espCipher: []Transform{encrAES256}})
		r.deletes(t, answeredRemoteSPI)
		close(taken)
		r.creates(t)
	})(t)
}

// a worker starts for the Child SA the peer made while another rekey holds the slot, as a reload leaves that SA out, and the schedule still counts the SA before it
// the reload's check and the peer's Delete come ahead of the worker's result, and the worker sends nothing, so the check has to leave the rekey owed, and the session makes another
func TestForcedRekeyIsOwedWhileItsWorkerSendsNothing(t *testing.T) {
	// on 1 processor the session's loop runs on ahead of the worker it started, but the race detector shuffles the goroutines, so that takes some attempts
	// in any other order the session makes the creation too
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	for _, tc := range []struct {
		name string
		// opens says that the other rekey fails and opens the slot ahead of the check, so the schedule counts the worker's SA by then
		opens bool
	}{
		{"the slot is held", false},
		{"the slot opens and the retry delay runs", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for attempt := 0; attempt < 64 && !t.Failed(); attempt++ {
				bubble.Run(func(t *testing.T) { testForcedRekeyWhileItsWorkerSendsNothing(t, tc.opens) })(t)
			}
		})
	}
}

func testForcedRekeyWhileItsWorkerSendsNothing(t *testing.T, opens bool) {
	const delay = time.Second
	var next atomic.Pointer[func()]
	r := startReloading(t, RekeyTiming{RekeyJitter: time.Minute}, func(*Session) time.Duration { return delay }, onNextLists(&next))
	r.makesOneLeftOut(t, "the session had no creation of its own")
	r.s.childRekeying.Store(true)
	before := r.s.currentChildGeneration()
	r.reload(Suites{})
	holdsCreation(t, r.s, answeredCreation(t, r.ask(t, CREATE_CHILD_SA, childCreation(orderedRemoteSPI)), "another rekey held the slot"))
	header := Header{SPIInitiator: r.peer.held.spiI, SPIResponder: r.peer.held.spiR, ExchangeType: INFORMATIONAL, Flags: FlagInitiator, MessageID: r.asks}
	gone, err := EncryptMessage(r.peer.held.suite, r.peer.held.sker, header, nil, childDelete(orderedRemoteSPI))
	if err != nil {
		t.Fatal(err)
	}
	checked := func() {
		if _, err := r.conn.WriteToUDP(withNonESPMarker(gone), r.peer.to); err != nil {
			t.Error(err)
		}
	}
	selected := func() {
		r.held.Store(&Suites{espCipher: []Transform{encrAES256}})
		r.s.SuitesChanged()
		if opens {
			r.s.childRetry.end(childOutcome{before, errors.New("the peer refuses the rekey")})
			r.s.childRekeying.Store(false)
			r.s.childRekeyEnded <- struct{}{}
		}
		next.Store(&checked)
	}
	next.Store(&selected)
	time.Sleep(delay)
	synctest.Wait()
	r.asks++
	r.peer.answer(t)
	r.holdsNone(t)
	if !opens {
		r.s.childRekeying.Store(false)
		r.s.childRekeyEnded <- struct{}{}
	}
	r.creates(t)
}
