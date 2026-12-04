// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"encoding/binary"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/bubble"
)

func TestStatusNotifySPIControlsFragmentation(t *testing.T) {
	for name, spi := range map[string][]byte{
		"without SPI":  nil,
		"with IKE SPI": {0, 0, 0, 1},
	} {
		t.Run(name, func(t *testing.T) {
			want := len(spi) == 0
			notify := Notify{Type: N_IKEV2_FRAGMENTATION_SUPPORTED, SPI: spi}
			if len(spi) != 0 {
				notify.Protocol = ProtoIKE
			}

			t.Run("responder", bubble.Run(func(t *testing.T) {
				h := newResponderHarness(t, nil)
				s, refused := openScriptedWith(t, h, ikeOffer(), []RawPayload{{Type: PayloadN, Body: EncodeNotify(notify)}}, false)
				if s == nil {
					t.Fatalf("responder refused IKE_SA_INIT with notify %d", refused)
				}
				if got := carriesNotify(s.answer, N_IKEV2_FRAGMENTATION_SUPPORTED); got != want {
					t.Errorf("responder advertised fragmentation %v, want %v", got, want)
				}
			}))

			t.Run("initiator", bubble.Run(func(t *testing.T) {
				p := dialPlayed(t, classicalLists, nil)
				p.fragments = true
				p.fragmentSPI = spi
				p.answerSAInit(1, modelBase, false)
				p.answerAuth(1, nil)
				s, err := p.ended()
				if err != nil {
					t.Fatal(err)
				}
				if got, _ := s.Fragments(); got != want {
					t.Errorf("initiator negotiated fragmentation %v, want %v", got, want)
				}
			}))
		})
	}
}

func TestSignatureHashNotifyIgnoresSPI(t *testing.T) {
	malformed := RawPayload{Type: PayloadN, Body: EncodeNotify(Notify{
		Type: N_SIGNATURE_HASH_ALGORITHMS, Protocol: ProtoIKE, SPI: []byte{0, 0, 0, 1},
		Data: binary.BigEndian.AppendUint16(nil, HashIdentity),
	})}
	good := RawPayload{Type: PayloadN, Body: EncodeNotify(Notify{
		Type: N_SIGNATURE_HASH_ALGORITHMS, Data: binary.BigEndian.AppendUint16(nil, HashIdentity),
	})}
	if supported, err := supportsSignatureHash([]RawPayload{malformed}, HashIdentity); err != nil || supported {
		t.Fatalf("malformed notification advertised the signature hash: supported %v, error %v", supported, err)
	}
	if supported, err := supportsSignatureHash([]RawPayload{malformed, good}, HashIdentity); err != nil || !supported {
		t.Fatalf("valid notification after malformed one was ignored: supported %v, error %v", supported, err)
	}
}

func TestStatusNotifySPIInitialContact(t *testing.T) {
	malformed := RawPayload{Type: PayloadN, Body: EncodeNotify(Notify{
		Type: N_INITIAL_CONTACT, Protocol: ProtoIKE, SPI: []byte{0, 0, 0, 1},
	})}
	good := RawPayload{Type: PayloadN, Body: EncodeNotify(Notify{Type: N_INITIAL_CONTACT})}
	if _, found := findNotify([]RawPayload{malformed}, N_INITIAL_CONTACT); found {
		t.Fatal("responder acted on INITIAL_CONTACT with a nonzero SPI size")
	}
	if kind, found := findNotify([]RawPayload{malformed, good}, N_INITIAL_CONTACT); !found || kind != N_INITIAL_CONTACT {
		t.Fatal("responder ignored a valid INITIAL_CONTACT after a malformed one")
	}
}
