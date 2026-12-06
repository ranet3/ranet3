// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"errors"
	"testing"
	"time"
)

// a Child SA a rekey under an IKE SA of p384+mlkem1024 replaced still holds keys that take ESP while its inbound half drains
// so cap.crypto ike pq required turned on during the drain judges it by the key exchanges that keyed it
// a classical one refuses the session after either end's Delete of it
// one keyed by a listed hybrid leaves the session admitted
func TestPQRequiredJudgesAChildSAThatDrainsAfterItsDelete(t *testing.T) {
	for _, row := range []struct {
		name       string
		keyed      kexEntry
		peerDelete bool
		refused    bool
	}{
		{name: "classical deleted here", keyed: kexEntry{group: DH_CURVE25519}, refused: true},
		{name: "classical deleted by the peer", keyed: kexEntry{group: DH_CURVE25519}, peerDelete: true, refused: true},
		{name: "listed hybrid deleted here", keyed: p384WithMLKEM1024},
	} {
		t.Run(row.name, func(t *testing.T) {
			mux, other := lifecycleMuxes(t)
			lists := Suites{}
			hybrid := &ikeContext{suite: SASuite{EncrID: ENCR_AES_GCM_16, EncrKeyBits: 256, PRFID: PRF_HMAC_SHA2_384, DHGroup: DH_ECP_384, Addition: ML_KEM_1024}}
			s := &Session{mux: mux, current: hybrid, childRetireDelay: 5 * time.Second, suites: func() Suites { return lists }}
			withdrawn := false
			s.SetChildRetireHandler(func(uint32) error { withdrawn = true; return nil })
			drained := ChildSA{EncrID: ENCR_AES_GCM_16, EncrKeyBits: 256, LocalSPI: 41, RemoteSPI: 42}
			if err := s.replaceKeyedChild(drained, row.keyed, kexEntry{}, false); err != nil {
				t.Fatal(err)
			}
			if err := s.replaceKeyedChild(ChildSA{EncrID: ENCR_AES_GCM_16, EncrKeyBits: 256, LocalSPI: 43, RemoteSPI: 44}, p384WithMLKEM1024, kexEntry{}, false); err != nil {
				t.Fatal(err)
			}
			var err error
			if row.peerDelete {
				_, err = s.deleteChildren([]uint32{drained.RemoteSPI})
			} else {
				err = s.retireChild(drained.RemoteSPI)
			}
			if err != nil {
				t.Fatal(err)
			}
			if withdrawn || len(s.retired) != 1 || other.RegisterESP(drained.LocalSPI) == nil {
				t.Fatal("the Child SA does not drain after its Delete")
			}
			lists = requiredLists(t)
			if err := s.PQUnmet(); errors.Is(err, ErrPQUnmet) != row.refused || !row.refused && err != nil {
				t.Errorf("a session whose Child SA keyed by %v drains gave %v under pq required, want refused %t", row.keyed, err, row.refused)
			}
		})
	}
}

// a classical IKE SA a session retains beside a current IKE SA of p384+mlkem1024, replaced by this end's rekey or the candidate a
// simultaneous rekey decided against, still answers requests until it ends, so cap.crypto ike pq required turned on while it is
// held refuses the session
func TestPQRequiredJudgesTheIKESAsASessionRetains(t *testing.T) {
	hybridSuite := SASuite{EncrID: ENCR_AES_GCM_16, EncrKeyBits: 256, PRFID: PRF_HMAC_SHA2_384, DHGroup: DH_ECP_384, Addition: ML_KEM_1024}
	classicalSuite := SASuite{EncrID: ENCR_AES_GCM_16, EncrKeyBits: 256, PRFID: PRF_HMAC_SHA2_384, DHGroup: DH_CURVE25519}
	for _, collision := range []bool{false, true} {
		mux, _ := lifecycleMuxes(t)
		lists := Suites{}
		classical := &ikeContext{suite: classicalSuite, spiI: 51, spiR: 52}
		hybrid := &ikeContext{suite: hybridSuite, spiI: 53, spiR: 54}
		s := &Session{mux: mux, suites: func() Suites { return lists }}
		s.stateMu.Lock()
		if collision {
			s.current = hybrid
			s.retainCollisionLocked(classical)
		} else {
			s.current = classical
			s.replaceLocked(classical, hybrid)
		}
		s.stateMu.Unlock()
		if s.contextForHeader(&Header{SPIInitiator: classical.spiI, SPIResponder: classical.spiR}) != classical {
			t.Fatalf("collision %t: the retained classical IKE SA takes no request", collision)
		}
		lists = requiredLists(t)
		if err := s.PQUnmet(); !errors.Is(err, ErrPQUnmet) {
			t.Errorf("collision %t: a session retaining a classical IKE SA gave %v under pq required, want %v", collision, err, ErrPQUnmet)
		}
	}
}
