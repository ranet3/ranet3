// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"encoding/binary"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"ranet3.com/pkgs/ranet3/internal/bubble"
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

// a reload leaves out the cipher of a Child SA the peer made while this end's own creation still runs, and the peer deletes that SA before it runs out
// the rekey the reload forced stays due, whenever its delay ends, so the session makes another Child SA with no packet to ask for one
func TestForcedRekeyOutlastsTheCreationThatHeldTheSlot(t *testing.T) {
	const jitter = time.Minute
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
			s, peer, _, _ := spiSession(t)
			// the original responder answers the peer's creation while its own runs
			s.current.responder, s.current.answeredAuth, s.current.suite.DHGroup = true, true, DH_CURVE25519
			if err := s.mux.RegisterIKE(s.current.spiR); err != nil {
				t.Fatal(err)
			}
			s.childRekeyEnded, s.rechecks = make(chan struct{}, 1), make(chan struct{}, 1)
			var lists atomic.Pointer[Suites]
			lists.Store(&Suites{})
			s.suites = func() Suites { return *lists.Load() }
			s.timing.RekeyJitter = jitter
			s.rekeyJitterSource = func(most time.Duration) (time.Duration, error) {
				if most == jitter {
					return tc.delay, nil
				}
				return 0, nil
			}
			runSession(t, s)
			created := started(s.RekeyChild)
			_, request, _ := readOwnRequest(t, s, peer)
			p := &closingPeer{conn: peer, held: s.current, to: muxLoopback(s.mux)}
			p.send(t, Header{ExchangeType: CREATE_CHILD_SA, Flags: FlagInitiator}, childCreation(orderedRemoteSPI))
			holdsCreation(t, s, answeredCreation(t, p.answer(t).inner, "the original responder's own was on its way"))

			lists.Store(&Suites{espCipher: []Transform{encrAES256}})
			s.SuitesChanged()
			synctest.Wait()
			p.send(t, Header{ExchangeType: INFORMATIONAL, Flags: FlagInitiator, MessageID: 1}, []RawPayload{{Type: PayloadD,
				Body: EncodeDelete(Delete{Protocol: ProtoESP, SPIs: [][]byte{binary.BigEndian.AppendUint32(nil, orderedRemoteSPI)}})}})
			p.answer(t)
			if child := s.Child(); child.LocalSPI != 0 {
				t.Fatalf("the session holds Child SA %08x after the peer's Delete", child.LocalSPI)
			}
			time.Sleep(tc.refused)
			answerOwnRequest(t, s, peer, request, []RawPayload{{Type: PayloadN, Body: EncodeNotify(Notify{Type: N_TEMPORARY_FAILURE})}})
			if err := <-created; !temporaryRefusal(err) {
				t.Fatalf("the refused creation ended with %v", err)
			}

			_, again, inner := readOwnRequest(t, s, peer)
			if again.ExchangeType != CREATE_CHILD_SA || findType(inner, PayloadN) != nil {
				t.Errorf("the session sent exchange %d with %v, want a creation of a Child SA", again.ExchangeType, payloadTypes(inner))
			}
		}))
	}
}
