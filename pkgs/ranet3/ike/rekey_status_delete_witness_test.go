// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"bytes"
	"encoding/binary"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/bubble"
)

func TestRekeyStatusNotifyDeletesReplacedSA(t *testing.T) {
	bubble.Run(testRekeyStatusNotifyDeletesReplacedSA)(t)
}

func testRekeyStatusNotifyDeletesReplacedSA(t *testing.T) {
	mux, _ := lifecycleMuxes(t)
	suite := SASuite{EncrID: ENCR_AES_GCM_16, EncrKeyBits: 128, PRFID: PRF_HMAC_SHA2_256}
	old := &ikeContext{suite: suite, spiI: 11, spiR: 12, skD: make([]byte, 32), skei: make([]byte, 20), sker: make([]byte, 20)}
	s := seamed(&Session{mux: mux, current: old, requests: make(chan *localRequest, 1), suites: func() Suites { return classicalLists }})
	done := make(chan error, 1)
	go func() { done <- s.RekeyIKE() }()

	rekey := <-s.requests
	dh, err := GenerateDH(DH_CURVE25519)
	if err != nil {
		t.Fatal(err)
	}
	answer := Proposal{Number: 1, Protocol: ProtoIKE, SPI: binary.BigEndian.AppendUint64(nil, 22), Transforms: []Transform{
		{Type: TransEncr, ID: ENCR_AES_GCM_16, KeyLengthBits: 128},
		{Type: TransPRF, ID: PRF_HMAC_SHA2_256},
		{Type: TransDH, ID: DH_CURVE25519},
	}}
	rekey.result <- requestResult{inner: []RawPayload{
		unrecognizedStatus,
		{Type: PayloadSA, Body: EncodeSA([]Proposal{answer})},
		{Type: PayloadNonce, Body: bytes.Repeat([]byte{1}, 32)},
		{Type: PayloadKE, Body: EncodeKE(DH_CURVE25519, dh.PublicBytes())},
	}}

	deletion := requested(t, s, done, INFORMATIONAL)
	if deletion.context != old {
		t.Errorf("the Delete ran on another IKE SA than the one the rekey replaced")
	}
	if len(deletion.inner) != 1 || deletion.inner[0].Type != PayloadD {
		t.Errorf("the INFORMATIONAL request contains %v, want only an IKE Delete", payloadTypes(deletion.inner))
	} else {
		deleted, err := DecodeDelete(deletion.inner[0].Body)
		if err != nil || deleted.Protocol != ProtoIKE {
			t.Errorf("the INFORMATIONAL Delete = %+v, %v, want an IKE Delete", deleted, err)
		}
	}
	deletion.result <- requestResult{}
	if err := ended(t, s, done); err != nil {
		t.Fatalf("RekeyIKE returned %v", err)
	}
}
