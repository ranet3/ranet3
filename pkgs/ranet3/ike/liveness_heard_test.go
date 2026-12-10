// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"ranet3.com/pkgs/ranet3/internal/bubble"
)

// a liveness check whose five sends a path cut both ways drops keeps the session where the path comes back in its last wait and the peer is heard there, by ESP or by authenticated IKE
// a peer not heard there still ends the session at the check's deadline
func TestLivenessCheckKeepsSessionWhosePeerItHearsInItsLastWait(t *testing.T) {
	// the check goes out an interval after Run starts, and its fifth send four waits later
	const fifthSend = defaultDPDInterval + requestTimeout*(1<<(maxRetransmits-1)-1)
	const lastWait = requestTimeout << (maxRetransmits - 1)
	const deadline = fifthSend + lastWait
	// Run takes ESP in at its next wake, which comes an interval after the last and at the deadline
	const afterFifthSend, beforeLastWake, afterLastWake = fifthSend + 12*time.Second, deadline - 3*time.Second, deadline - time.Second
	for _, test := range []struct {
		name  string
		heard time.Duration
		// by is how the peer is heard, none for a peer that stays silent
		by string
	}{
		{"silent", afterFifthSend, ""},
		{"esp-after-fifth-send", afterFifthSend, "esp"},
		{"esp-before-last-wake", beforeLastWake, "esp"},
		{"esp-after-last-wake", afterLastWake, "esp"},
		{"ike-after-fifth-send", afterFifthSend, "ike"},
		{"ike-before-last-wake", beforeLastWake, "ike"},
	} {
		t.Run(test.name, bubble.Run(func(t *testing.T) {
			s, peer, run := silentPeerSession(t, nil)
			started := time.Now()
			for sent := range maxRetransmits {
				if _, err := recvIKEUntil(peer.Mux(), started.Add(fifthSend+quietPeriod)); err != nil {
					t.Fatalf("the path dropped %d sends of the check: %v", sent, err)
				}
			}
			time.Sleep(time.Until(started.Add(test.heard)))
			// the peer answers what reaches it once the path is back, and starts no check of its own
			peer.dpdEvery = time.Hour
			peerRun := runSession(t, peer)
			switch test.by {
			case "esp":
				s.NoteTraffic()
			case "ike":
				peer.Probe()
				synctest.Wait()
				if !s.Active() {
					t.Fatal("the session took the peer's request as no proof of the peer")
				}
			default:
				select {
				case <-run:
					if elapsed := time.Since(started); elapsed != deadline {
						t.Errorf("the session with a silent peer ended %s after Run started, want %s", elapsed, deadline)
					}
				case <-time.After(time.Until(started.Add(deadline + lastWait))):
					t.Error("the session held past its check's deadline with the peer never heard")
				}
				return
			}
			select {
			case err := <-run:
				t.Errorf("the session ended %s after Run started, %s after the peer was heard: %v", time.Since(started), time.Since(started.Add(test.heard)), err)
			case err := <-peerRun:
				t.Errorf("the peer's session ended: %v", err)
			case <-time.After(time.Until(started.Add(deadline + lastWait + quietPeriod))):
			}
		}))
	}
}

// a liveness check that heard its peer after its last send sends once more, waits a first send's wait and then ends the session, whatever the peer keeps sending
// an IKE SA that is closing takes no such send
func TestLivenessCheckThatHearsItsPeerSendsOnceMore(t *testing.T) {
	const fifthSend = defaultDPDInterval + requestTimeout*(1<<(maxRetransmits-1)-1)
	const lastWait = requestTimeout << (maxRetransmits - 1)
	const deadline = fifthSend + lastWait
	const heard, espEvery = fifthSend + 12*time.Second, 2 * time.Second
	// the send once more waits as the first send does
	const grace = requestTimeout
	for _, test := range []struct {
		name    string
		closing bool
		sends   int
		ended   time.Duration
	}{
		{"open", false, maxRetransmits + 1, deadline + grace},
		{"closing", true, maxRetransmits, deadline},
	} {
		t.Run(test.name, bubble.Run(func(t *testing.T) {
			s, peer, run := silentPeerSession(t, nil)
			started := time.Now()
			ticks := time.NewTicker(time.Hour)
			ticks.Stop()
			defer ticks.Stop()
			heardAt := time.After(heard)
			var deleted chan error
			sends := 0
			for {
				select {
				case <-peer.Mux().IKE():
					sends++
					continue
				case <-heardAt:
					s.NoteTraffic()
					ticks.Reset(espEvery)
					if test.closing {
						deleted = make(chan error, 1)
						go func() { deleted <- s.DeleteIKE() }()
					}
					continue
				case <-ticks.C:
					s.NoteTraffic()
					continue
				case err := <-run:
					if elapsed := time.Since(started); elapsed != test.ended {
						t.Errorf("the session ended %s after Run started, want %s: %v", elapsed, test.ended, err)
					}
					if want := fmt.Sprintf("unresponsive after %d attempts", test.sends); err == nil || !strings.Contains(err.Error(), want) {
						t.Errorf("the session ended with %v, want %s", err, want)
					}
				case <-time.After(time.Until(started.Add(deadline + 2*lastWait))):
					t.Fatal("the session held with a peer that never answers")
				}
				break
			}
			if sends != test.sends {
				t.Errorf("the check went out %d times, want %d", sends, test.sends)
			}
			if deleted != nil {
				<-deleted
			}
		}))
	}
}

// a liveness check sends once more only while its sends are within the bound on every request, it has not done so already, it runs on the current IKE SA, and the peer was heard after its last send
func TestSpentLivenessCheckSendsAgainOnlyForPeerHeardAfterItsLastSend(t *testing.T) {
	current, replaced := testContext(), testContext()
	sent := time.Now()
	spent := func() *pendingRequest {
		return &pendingRequest{localRequest: localRequest{dpd: true}, context: current, attempts: maxRetransmits, sent: maxRetransmits, lastSent: sent}
	}
	if !spent().reasks(current, sent.Add(time.Nanosecond)) {
		t.Fatal("a spent liveness check sent nothing more to a peer heard after its last send")
	}
	for _, test := range []struct {
		name   string
		change func(*pendingRequest)
		heard  time.Time
	}{
		{"ordinary request", func(p *pendingRequest) { p.dpd = false }, sent.Add(time.Nanosecond)},
		{"sent once more already", func(p *pendingRequest) { p.reasked = true }, sent.Add(time.Nanosecond)},
		{"every send spent", func(p *pendingRequest) { p.sent = maxRetransmitsWhileBusy }, sent.Add(time.Nanosecond)},
		{"replaced IKE SA", func(p *pendingRequest) { p.context = replaced }, sent.Add(time.Nanosecond)},
		{"heard at the last send", nil, sent},
		{"heard before the last send", nil, sent.Add(-time.Nanosecond)},
	} {
		p := spent()
		if test.change != nil {
			test.change(p)
		}
		if p.reasks(current, test.heard) {
			t.Errorf("%s: the check sent once more", test.name)
		}
	}
}

// a liveness check left on an IKE SA the peer rekeyed keeps its five sends however the peer is heard, so the request behind it waits no longer
func TestLivenessCheckOnAnIKESAThePeerReplacedKeepsItsSends(t *testing.T) {
	bubble.Run(testLivenessCheckOnAnIKESAThePeerReplacedKeepsItsSends)(t)
}

func testLivenessCheckOnAnIKESAThePeerReplacedKeepsItsSends(t *testing.T) {
	const lastWait = unansweredRetransmit << (maxRetransmits - 1)
	h := newResponderHarness(t, nil)
	var replaced atomic.Uint64
	var sends atomic.Int32
	checking, fifth := make(chan struct{}), make(chan struct{})
	cfg := h.peerConfig()
	cfg.RemotePort = relay(t, h.remotePort, func(fromInitiator bool, header *Header, _ []byte) bool {
		if header == nil || header.ExchangeType != INFORMATIONAL || header.SPIInitiator != replaced.Load() {
			return true
		}
		if fromInitiator && !header.IsResponse() {
			switch sends.Add(1) {
			case 1:
				close(checking)
			case maxRetransmits:
				close(fifth)
			}
		}
		return false
	})
	initiator, responder := dialPaused(t, h, cfg)
	old := initiator.currentContext()
	replaced.Store(old.spiI)
	initiator.retransmitAfter, responder.retransmitAfter = unansweredRetransmit, unansweredRetransmit
	initiator.dpdEvery, responder.dpdEvery = noDPD, noDPD
	runSession(t, responder)
	run := runSession(t, initiator)

	initiator.Probe()
	select {
	case <-checking:
	case <-time.After(answerBudget):
		t.Fatal("the probe started no liveness check")
	}
	if err := responder.RekeyIKE(); err != nil {
		t.Fatalf("the peer's rekey failed: %v", err)
	}
	if current := initiator.currentContext(); current == old {
		t.Fatal("the peer's rekey did not replace the IKE SA")
	}
	behind := make(chan error, 1)
	go func() {
		_, err := initiator.request(INFORMATIONAL, nil)
		behind <- err
	}()
	select {
	case <-fifth:
	case <-time.After(answerBudget):
		t.Fatalf("the check went out %d times on the replaced IKE SA", sends.Load())
	}
	time.Sleep(lastWait / 2)
	initiator.NoteTraffic()
	if err := answeredWithin(t, behind, "the request behind the liveness check"); err != nil {
		t.Fatalf("the request behind the liveness check failed: %v", err)
	}
	stillRunning(t, run)
	if got := sends.Load(); got != maxRetransmits {
		t.Errorf("the check went out %d times on the replaced IKE SA, want %d", got, maxRetransmits)
	}
	if !initiator.contextRetired(old) {
		t.Error("the session still holds the IKE SA whose liveness check went unanswered")
	}
}

// a peer that took a liveness check's fifth send, whose answer the path dropped, answers the send once more from the answer it kept
// so the check ends answered where the path comes back in its last wait and the peer is heard there, and the request behind it goes out
func TestLivenessCheckTakesTheAnswerItsPeerKeptForItsFifthSend(t *testing.T) {
	bubble.Run(testLivenessCheckTakesTheAnswerItsPeerKeptForItsFifthSend)(t)
}

func testLivenessCheckTakesTheAnswerItsPeerKeptForItsFifthSend(t *testing.T) {
	const lastWait = unansweredRetransmit << (maxRetransmits - 1)
	h := newResponderHarness(t, nil)
	// check is the Message ID of the check's sends, the first INFORMATIONAL request the session sends
	var check atomic.Int64
	check.Store(-1)
	var sends, answers atomic.Int32
	fifth := make(chan struct{})
	cfg := h.peerConfig()
	cfg.RemotePort = relay(t, h.remotePort, func(fromInitiator bool, header *Header, _ []byte) bool {
		if header == nil || header.ExchangeType != INFORMATIONAL || fromInitiator == header.IsResponse() {
			return true
		}
		if fromInitiator {
			check.CompareAndSwap(-1, int64(header.MessageID))
		}
		if int64(header.MessageID) != check.Load() {
			return true
		}
		if !fromInitiator {
			// the answer to the fifth send is lost, and the path is back for any send after it
			if sends.Load() <= maxRetransmits {
				return false
			}
			answers.Add(1)
			return true
		}
		// the path drops the first four sends, and the fifth reaches the peer
		switch sent := sends.Add(1); {
		case sent < maxRetransmits:
			return false
		case sent == maxRetransmits:
			close(fifth)
		}
		return true
	})
	initiator, responder := dialPaused(t, h, cfg)
	initiator.retransmitAfter, responder.retransmitAfter = unansweredRetransmit, unansweredRetransmit
	initiator.dpdEvery, responder.dpdEvery = noDPD, noDPD
	runSession(t, responder)
	run := runSession(t, initiator)

	initiator.Probe()
	select {
	case <-fifth:
	case <-time.After(answerBudget):
		t.Fatalf("the check went out %d times", sends.Load())
	}
	time.Sleep(lastWait / 2)
	initiator.NoteTraffic()
	behind := make(chan error, 1)
	go func() {
		_, err := initiator.request(INFORMATIONAL, nil)
		behind <- err
	}()
	if err := answeredWithin(t, behind, "the request behind the liveness check"); err != nil {
		t.Fatalf("the request behind the liveness check failed: %v", err)
	}
	stillRunning(t, run)
	if got := sends.Load(); got != maxRetransmits+1 {
		t.Errorf("the check went out %d times, want %d", got, maxRetransmits+1)
	}
	if got := answers.Load(); got != 1 {
		t.Errorf("the peer's kept answer came through %d times, want 1", got)
	}
}

// ESP the session noted before a liveness check's fifth send is no proof of the peer after that send, though Run takes it in only after it
// so the check sends nothing more and ends the session at its deadline
func TestLivenessCheckDatesESPByWhenTheSessionNotedIt(t *testing.T) {
	bubble.Run(testLivenessCheckDatesESPByWhenTheSessionNotedIt)(t)
}

func testLivenessCheckDatesESPByWhenTheSessionNotedIt(t *testing.T) {
	const fifthSend = defaultDPDInterval + requestTimeout*(1<<(maxRetransmits-1)-1)
	const deadline = fifthSend + requestTimeout<<(maxRetransmits-1)
	s, peer, run := silentPeerSession(t, nil)
	started := time.Now()
	for sent := range maxRetransmits {
		if _, err := recvIKEUntil(peer.Mux(), started.Add(fifthSend+quietPeriod)); err != nil {
			t.Fatalf("the path dropped %d sends of the check: %v", sent, err)
		}
	}
	// Run waits again with the fifth send gone, and ESP the session noted just before that send waits for its next pass
	synctest.Wait()
	s.trafficSeen.Store(&trafficProof{time.Since(s.started) - time.Nanosecond, s.activeTime()})
	select {
	case err := <-run:
		if elapsed := time.Since(started); elapsed != deadline {
			t.Errorf("the session ended %s after Run started, want %s: %v", elapsed, deadline, err)
		}
		if want := fmt.Sprintf("unresponsive after %d attempts", maxRetransmits); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("the session ended with %v, want %s", err, want)
		}
	case <-time.After(time.Until(started.Add(2 * deadline))):
		t.Fatal("the session held past its check's deadline with no proof after its fifth send")
	}
}

// a fresh request on a replaced IKE SA the session still holds proves nothing of the IKE SA a liveness check runs on
// so a check on the current IKE SA whose peer is heard only there after its fifth send sends nothing more and ends the session at its deadline
func TestLivenessCheckReadsProofOnItsOwnIKESAAlone(t *testing.T) {
	bubble.Run(testLivenessCheckReadsProofOnItsOwnIKESAAlone)(t)
}

func testLivenessCheckReadsProofOnItsOwnIKESAAlone(t *testing.T) {
	const lastWait = unansweredRetransmit << (maxRetransmits - 1)
	h := newResponderHarness(t, nil)
	var replaced, checked atomic.Uint64
	var sends, answered atomic.Int32
	var reopened atomic.Bool
	fifth := make(chan struct{})
	cfg := h.peerConfig()
	cfg.RemotePort = relay(t, h.remotePort, func(fromInitiator bool, header *Header, _ []byte) bool {
		if header == nil || header.ExchangeType != INFORMATIONAL {
			return true
		}
		switch header.SPIInitiator {
		case replaced.Load():
			// the peer's Delete of the IKE SA its rekey replaced is lost, so the session holds that SA, and the path is back for the request the test makes there
			if fromInitiator && header.IsResponse() {
				answered.Add(1)
			}
			return reopened.Load()
		case checked.Load():
			// the path drops every send of the check
			if fromInitiator && !header.IsResponse() {
				if sends.Add(1) == maxRetransmits {
					close(fifth)
				}
				return false
			}
		}
		return true
	})
	initiator, responder := dialPaused(t, h, cfg)
	old := initiator.currentContext()
	replaced.Store(old.spiI)
	initiator.retransmitAfter, responder.retransmitAfter = unansweredRetransmit, unansweredRetransmit
	initiator.dpdEvery, responder.dpdEvery = noDPD, noDPD
	runSession(t, responder)
	run := runSession(t, initiator)

	if err := responder.RekeyIKE(); err != nil {
		t.Fatalf("the peer's rekey failed: %v", err)
	}
	current := initiator.currentContext()
	if current == old {
		t.Fatal("the peer's rekey did not replace the IKE SA")
	}
	checked.Store(current.spiI)
	initiator.Probe()
	select {
	case <-fifth:
	case <-time.After(answerBudget):
		t.Fatalf("the check went out %d times", sends.Load())
	}
	time.Sleep(lastWait / 2)
	header := Header{SPIInitiator: old.spiI, SPIResponder: old.spiR, ExchangeType: INFORMATIONAL}
	initiator.stateMu.RLock()
	header.MessageID = old.nextPeerMID
	initiator.stateMu.RUnlock()
	if old.responder {
		header.Flags = FlagInitiator
	}
	request, err := EncryptMessage(old.suite, old.peerEncryptionKey(), header, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	reopened.Store(true)
	if err := responder.Mux().SendIKE(request); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-run:
		if want := fmt.Sprintf("unresponsive after %d attempts", maxRetransmits); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("the session ended with %v, want %s", err, want)
		}
	case <-time.After(answerBudget):
		t.Fatal("the session held with its check unanswered")
	}
	if got := sends.Load(); got != maxRetransmits {
		t.Errorf("the check went out %d times, want %d", got, maxRetransmits)
	}
	if answered.Load() == 0 {
		t.Error("the session did not answer the request on the replaced IKE SA")
	}
}
