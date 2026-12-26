// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"ranet3.com/pkgs/ranet3/internal/bubble"
)

const (
	// creationsSettled outlasts the delay after a refused creation and the time after which an end deletes a replaced Child SA itself
	creationsSettled = 2*DefaultRetryFirst + 2*retirementDeadline
	// creationRetriedEarly comes before the delay after a refused creation ends
	creationRetriedEarly = DefaultRetryFirst / 5
)

// childCreation holds a peer's payloads of a creation, in its request and in its answer alike, with spi as the peer's inbound SPI
func childCreation(spi uint32) []RawPayload {
	return []RawPayload{
		{Type: PayloadSA, Body: EncodeSA([]Proposal{{Number: 1, Protocol: ProtoESP, SPI: binary.BigEndian.AppendUint32(nil, spi),
			Transforms: []Transform{{Type: TransEncr, ID: ENCR_AES_GCM_16, KeyLengthBits: 128}, {Type: TransESN, ID: ESN_NO}}}})},
		{Type: PayloadNonce, Body: EncodeNonce(make([]byte, 32))},
		{Type: PayloadTSi, Body: fullRangeSelectors()},
		{Type: PayloadTSr, Body: fullRangeSelectors()},
	}
}

// creationCrossing is two running sessions, the one that dialed first
type creationCrossing struct {
	path *crossingPath
	ends [2]*Session
	// onLists runs once, as the session that dialed next reads its lists
	onLists atomic.Pointer[func()]
}

// startCreationCrossing starts both sessions with no Child SA
// rekeyedBy names the ends that rekey the IKE SA in turn while both still hold one
func startCreationCrossing(t *testing.T, rekeyedBy ...int) *creationCrossing {
	t.Helper()
	c := startWithChild(t, rekeyedBy...)
	c.forget(t)
	return c
}

func startWithChild(t *testing.T, rekeyedBy ...int) *creationCrossing {
	t.Helper()
	h, c := newResponderHarness(t, nil), &creationCrossing{path: &crossingPath{}}
	cfg := h.peerConfig()
	cfg.RemotePort = c.path.listen(t, h.remotePort)
	cfg.Suites = func() Suites {
		if run := c.onLists.Swap(nil); run != nil {
			(*run)()
		}
		return classicalLists
	}
	c.ends[0], c.ends[1] = dialPaused(t, h, cfg)
	for _, s := range c.ends {
		runSession(t, s)
	}
	synctest.Wait()
	for _, by := range rekeyedBy {
		if err := c.ends[by].RekeyIKE(); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
	}
	return c
}

func (c *creationCrossing) forget(t *testing.T) {
	t.Helper()
	for _, s := range c.ends {
		if err := s.forgetChild(s.Child()); err != nil {
			t.Fatal(err)
		}
	}
}

func started(run func() error) <-chan error {
	result := make(chan error, 1)
	go func() { result <- run() }()
	synctest.Wait()
	return result
}

// creating starts a creation of s and returns once it holds its SPI, with only Run's start of its request left
func creating(s *Session) <-chan error {
	created := make(chan error, 1)
	go func() { created <- s.RekeyChild() }()
	for pending := false; !pending && len(created) == 0; runtime.Gosched() {
		s.childMu.RLock()
		pending = s.pendingChildSPI != 0
		s.childMu.RUnlock()
	}
	return created
}

// cross lets the creations of both ends, which the path holds, reach the other end while each still runs, and then the answers, that of the end answersFirst first
// the creation of the original initiator completes and the other one is refused
func (c *creationCrossing) cross(t *testing.T, created [2]<-chan error, original, answersFirst int) {
	t.Helper()
	c.path.mu.Lock()
	held := len(c.path.held)
	c.path.mu.Unlock()
	if held != 2 {
		t.Fatalf("the path holds %d requests, want the creation of each end", held)
	}
	for n, s := range c.ends {
		if ctx := s.currentContext(); ctx.responder != (n != original) {
			t.Fatalf("end %d is the original responder of its IKE SA: %t", n, ctx.responder)
		}
	}
	c.path.holdAnswers()
	c.path.holdRekeys(false)
	c.answered(t, created, original, answersFirst)
}

// answered lets the answers the path holds reach the ends, that of the end answersFirst first
func (c *creationCrossing) answered(t *testing.T, created [2]<-chan error, original, answersFirst int) {
	t.Helper()
	synctest.Wait()
	c.path.releaseAnswer(answersFirst == 0)
	synctest.Wait()
	c.path.releaseAnswers()
	if err := <-created[original]; err != nil {
		t.Errorf("the creation of the original initiator ended with %v", err)
	}
	if err := <-created[1-original]; !temporaryRefusal(err) {
		t.Errorf("the creation of the original responder ended with %v, want TEMPORARY_FAILURE", err)
	}
	c.stands(t, 1-original)
}

// stands checks that both ends keep the one Child SA they hold after the creations, and that the end by can rekey it
func (c *creationCrossing) stands(t *testing.T, by int) {
	t.Helper()
	made := c.child(t)
	time.Sleep(creationsSettled)
	if after := c.child(t); after.LocalSPI != made.LocalSPI {
		t.Errorf("the ends hold Child SA %08x in the end, want %08x, which both held after the creations", after.LocalSPI, made.LocalSPI)
	}
	if err := c.ends[by].RekeyChild(); err != nil {
		t.Errorf("the rekey of the Child SA by end %d ended with %v", by, err)
	}
	c.child(t)
}

// child is the one Child SA both ends hold, by the first end's inbound SPI
func (c *creationCrossing) child(t *testing.T) ChildSA {
	t.Helper()
	synctest.Wait()
	a, b := c.ends[0].Child(), c.ends[1].Child()
	if a.LocalSPI == 0 || a.LocalSPI != b.RemoteSPI || a.RemoteSPI != b.LocalSPI {
		t.Fatalf("the ends hold Child SAs %08x/%08x and %08x/%08x, want one that both hold", a.LocalSPI, a.RemoteSPI, b.LocalSPI, b.RemoteSPI)
	}
	for n, s := range c.ends {
		if retiring := s.retiringChild(); retiring.LocalSPI != 0 {
			t.Errorf("end %d retires Child SA %08x beside the one it holds", n, retiring.LocalSPI)
		}
	}
	return a
}

// RFC 7296 section 1.3.2: "the initiator in this rekey exchange is the new "original initiator" of the new IKE SA."
// so whichever end rekeyed the IKE SA last, both ends agree on the one whose creation completes
func TestCreationsThatCrossLeaveTheOriginalInitiators(t *testing.T) {
	for _, tc := range []struct {
		name      string
		rekeyedBy []int
		original  int
	}{
		{"on the IKE SA the handshake made", nil, 0},
		{"after the dialing end rekeyed the IKE SA", []int{0}, 0},
		{"after the answering end rekeyed the IKE SA", []int{1}, 1},
		{"after both rekeyed it in turn", []int{1, 0}, 0},
	} {
		for answersFirst := range 2 {
			t.Run(fmt.Sprintf("%s, end %d answers first", tc.name, answersFirst), bubble.Run(func(t *testing.T) {
				c := startCreationCrossing(t, tc.rekeyedBy...)
				c.path.holdRekeys(true)
				c.cross(t, [2]<-chan error{started(c.ends[0].RekeyChild), started(c.ends[1].RekeyChild)}, tc.original, answersFirst)
			}))
		}
	}
}

// the end that answered a rekey of the IKE SA creates on the new SA while the other end still waits for that answer, and the other end creates as soon as it has it
func TestCreationsThatCrossAtTheEndOfAnIKESARekeyLeaveTheOriginalInitiators(t *testing.T) {
	for by := range 2 {
		t.Run(fmt.Sprintf("end %d rekeys", by), bubble.Run(func(t *testing.T) {
			c := startCreationCrossing(t, 1-by)
			c.path.holdAnswers()
			rekeyed := started(c.ends[by].RekeyIKE)
			c.path.holdRekeys(true)
			var created [2]<-chan error
			created[1-by] = started(c.ends[1-by].RekeyChild)
			if ahead, behind := c.ends[1-by].currentContext(), c.ends[by].currentContext(); ahead.spiI == behind.spiI {
				t.Fatalf("both ends are on the IKE SA %016x before the answer to its rekey arrives", ahead.spiI)
			}
			c.path.releaseAnswers()
			if err := <-rekeyed; err != nil {
				t.Fatal(err)
			}
			created[by] = started(c.ends[by].RekeyChild)
			c.cross(t, created, by, by)
		}))
	}
}

// the original initiator's own creation starts after it read the peer's request and before it has a Child SA for it, so it waits for Run, which answers the peer's first, and is never sent
func TestCreationThatStartsWhileThePeersIsAnsweredIsNeverSent(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		c := startCreationCrossing(t)
		var own <-chan error
		create := func() {
			if !c.ends[1].childRekeying.Load() {
				t.Error("the original initiator read its lists before the peer's creation ran")
			}
			own = creating(c.ends[0])
		}
		c.onLists.Store(&create)
		if err := c.ends[1].RekeyChild(); err != nil {
			t.Fatalf("the peer's creation ended with %v", err)
		}
		if c.onLists.Load() != nil {
			t.Fatal("the peer's request had the original initiator read no lists")
		}
		if err := <-own; !errors.Is(err, errChildReplaced) {
			t.Errorf("the creation that waited ended with %v, want %v", err, errChildReplaced)
		}
		c.stands(t, 1)
	})(t)
}

// a peer that asks for an additional key exchange gets no Child SA either, and its request opens no chain once the original initiator's creation is on its way
func TestPeersChildChainGivesWayToTheCreationOfTheOriginalInitiator(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		s, _ := initiatingSession(t, chainSuite, chainLists)
		peer, request := newPeerChildRekey(t, s, childOffer, drawnOctets(t, 32))
		own := creating(s)
		creation := requested(t, s, own, CREATE_CHILD_SA)
		if err := creation.starts(); err != nil {
			t.Errorf("the creation did not start: %v", err)
		}
		answer := peer.rekey(t, s.handleChildRekey, s.current, request)
		if !notified(answer, N_TEMPORARY_FAILURE, nil) || findType(answer, PayloadKE) != nil {
			t.Errorf("the peer's creation drew %v, want TEMPORARY_FAILURE alone", payloadTypes(answer))
		}
		if kind := s.chainKind(); kind != "" || s.Child().LocalSPI != 0 {
			t.Errorf("the session holds a chain of the %q and Child SA %08x, want neither", kind, s.Child().LocalSPI)
		}
		ending := errors.New("the test ends the creation")
		creation.result <- requestResult{err: ending}
		if err := <-own; !errors.Is(err, ending) {
			t.Errorf("the creation ended with %v, want %v", err, ending)
		}
	})(t)
}

// a creation that still waits as the peer's opens its chain does not start while that chain is open, so the chain makes the one Child SA and no other is there to retire
func TestCreationThatWaitsBehindThePeersChildChainDoesNotStart(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		s, _ := initiatingSession(t, chainSuite, chainLists)
		peer, request := newPeerChildRekey(t, s, childOffer, drawnOctets(t, 32))
		var own <-chan error
		var read atomic.Bool
		s.suites = func() Suites {
			if !read.Swap(true) {
				own = creating(s)
			}
			return chainLists
		}
		answer := peer.rekey(t, s.handleChildRekey, s.current, request)
		if len(peer.link) != followupLinkLen {
			t.Fatalf("the peer's creation drew %v, want a chain", payloadTypes(answer))
		}
		creation := requested(t, s, own, CREATE_CHILD_SA)
		if err := creation.starts(); err == nil {
			t.Error("the creation started while the peer's chain was open")
		}
		ending := errors.New("the test ends the creation")
		creation.result <- requestResult{err: ending}
		if err := <-own; !errors.Is(err, ending) {
			t.Errorf("the creation ended with %v, want %v", err, ending)
		}
		answer, err := peer.followup(t, s, s.current, ML_KEM_768, peer.link)
		if err != nil || len(answer) != 1 || answer[0].Type != PayloadKE {
			t.Fatalf("the IKE_FOLLOWUP_KE drew %v, %v, want KEr alone", payloadTypes(answer), err)
		}
		if retiring := s.retiringChild(); !peer.installed(s) || retiring.LocalSPI != 0 {
			t.Errorf("the session holds Child SA %08x and retires %08x, want that of the chain, %08x, and none", s.Child().LocalSPI, retiring.LocalSPI, peer.espR)
		}
	})(t)
}

// a creation that waits for another request of its end has nothing on its way, so the original initiator answers the peer's, whose Child SA ends the one that waits
func TestCreationThatWaitsForAnotherRequestLeavesThePeers(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		c := startCreationCrossing(t)
		original, own, peers := c.ends[0], make(chan error, 1), make(chan error, 1)
		original.requestMu.Lock()
		go func() { own <- original.RekeyChild() }()
		for !original.childRekeying.Load() {
			runtime.Gosched()
		}
		go func() { peers <- c.ends[1].RekeyChild() }()
		err := <-peers
		original.requestMu.Unlock()
		if err != nil {
			t.Errorf("the peer's creation ended with %v", err)
		}
		if err := <-own; !errors.Is(err, errChildReplaced) {
			t.Errorf("the creation that waited ended with %v, want %v", err, errChildReplaced)
		}
		c.child(t)
	})(t)
}

// a rekey of a Child SA that both ends lost since makes none, so the original initiator answers the peer's creation while its rekey is on its way
func TestRekeyOfALostChildSALeavesThePeersCreation(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		c := startWithChild(t)
		c.path.holdRekeysFrom(true, false)
		rekeyed := started(c.ends[0].RekeyChild)
		c.forget(t)
		if err := c.ends[1].RekeyChild(); err != nil {
			t.Errorf("the peer's creation ended with %v", err)
		}
		c.path.holdRekeys(false)
		if err := <-rekeyed; err == nil {
			t.Error("the rekey of the lost Child SA completed")
		}
		c.child(t)
	})(t)
}

// a creation that crosses a rekey of the IKE SA is refused as the rekey is, whatever the roles, and the retry makes the one Child SA
func TestCreationThatCrossesAnIKESARekeyIsRetried(t *testing.T) {
	for by := range 2 {
		t.Run(fmt.Sprintf("end %d rekeys", by), bubble.Run(func(t *testing.T) {
			c := startCreationCrossing(t)
			c.path.holdRekeys(true)
			rekeyed, created := started(c.ends[by].RekeyIKE), started(c.ends[1-by].RekeyChild)
			c.path.holdRekeys(false)
			if a, b := <-rekeyed, <-created; !temporaryRefusal(a) || !temporaryRefusal(b) {
				t.Fatalf("the rekey ended with %v and the creation with %v, want TEMPORARY_FAILURE for each", a, b)
			}
			time.Sleep(creationsSettled)
			c.child(t)
		}))
	}
}

// a peer may refuse the creation of the original initiator too, and then the first retry of either end makes the one Child SA
func TestCreationsRefusedAtBothEndsLeaveOneChildSAAfterTheDelay(t *testing.T) {
	const first, second = 0x50607080, 0x50607081
	for _, peerRetries := range []bool{false, true} {
		t.Run(fmt.Sprintf("the peer retries first %t", peerRetries), bubble.Run(func(t *testing.T) {
			s, peer, _, _ := spiSession(t)
			s.childRekeyEnded = make(chan struct{}, 1)
			runSession(t, s)
			created := started(s.RekeyChild)
			_, request, _ := readOwnRequest(t, s, peer)
			p := &closingPeer{conn: peer, held: s.current, to: muxLoopback(s.mux)}
			p.send(t, Header{ExchangeType: CREATE_CHILD_SA}, childCreation(first))
			if err := refusal("the peer's creation", p.answer(t).inner); !temporaryRefusal(err) {
				t.Fatalf("the peer's creation was answered with %v, want TEMPORARY_FAILURE", err)
			}
			answerOwnRequest(t, s, peer, request, []RawPayload{{Type: PayloadN, Body: EncodeNotify(Notify{Type: N_TEMPORARY_FAILURE})}})
			if err := <-created; !temporaryRefusal(err) {
				t.Fatalf("the refused creation ended with %v", err)
			}
			refused := time.Now()
			if peerRetries {
				time.Sleep(creationRetriedEarly)
				p.send(t, Header{ExchangeType: CREATE_CHILD_SA, MessageID: 1}, childCreation(second))
				if got, child := offeredSPI(t, p.answer(t).inner), s.Child(); child.LocalSPI != got || child.RemoteSPI != second {
					t.Fatalf("the session holds Child SA %08x/%08x, want %08x/%08x of the peer's retry", child.LocalSPI, child.RemoteSPI, got, second)
				}
				if err := peer.SetReadDeadline(time.Now().Add(creationsSettled)); err != nil {
					t.Fatal(err)
				}
				if n, _, err := peer.ReadFromUDP(make([]byte, 2048)); err == nil {
					t.Errorf("the session sent %d octets while it held the Child SA of the peer's retry", n)
				}
				return
			}
			_, request, inner := readOwnRequest(t, s, peer)
			if waited := time.Since(refused); waited < DefaultRetryFirst/2 {
				t.Errorf("the session retried %s after the refusal, want at least %s", waited, DefaultRetryFirst/2)
			}
			answerOwnRequest(t, s, peer, request, childCreation(second))
			synctest.Wait()
			if want, child := offeredSPI(t, inner), s.Child(); child.LocalSPI != want || child.RemoteSPI != second {
				t.Fatalf("the session holds Child SA %08x/%08x, want %08x/%08x of its retry", child.LocalSPI, child.RemoteSPI, want, second)
			}
			p.send(t, Header{ExchangeType: CREATE_CHILD_SA, MessageID: 1}, childCreation(first))
			rejected, ok := errors.AsType[*rejectedError](refusal("the peer's creation", p.answer(t).inner))
			if !ok || rejected.notify.Type != N_NO_ADDITIONAL_SAS {
				t.Errorf("the peer's later creation was answered with %v, want NO_ADDITIONAL_SAS", rejected)
			}
		}))
	}
}
