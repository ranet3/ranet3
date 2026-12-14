// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"bytes"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/bubble"
	"ranet3.com/pkgs/ranet3/trust"
)

// an on-path removal or edit of an IKE_SA_INIT notification, which AUTH covers, ends the dial with the refusal of an AUTH and forms no session, the next listed algorithm included
// each end holds an Ed25519 and an ML-DSA-65 key, and its record of the other enrolls both
// RFC 7296 section 2.15: "The initiator signs the first message (IKE_SA_INIT request), starting with the first octet of the first SPI in the header and ending with the last octet of the last payload in that first message."
func TestTamperedInitNotificationsCannotAuthenticate(t *testing.T) {
	both := []trust.DeviceAlgorithm{trust.MLDSA65, trust.Ed25519}
	for _, tc := range []struct {
		name      string
		initiator bool
		notify    []byte
		edit      bool
		dial      Suites
		answer    Suites
		// want is in the dial's error, and refused in the responder's refusal where it refuses
		want, refused string
	}{
		// the dial signs by its own list under mldsa65 and refuses the responder's AUTH over the answer it altered
		{"responder methods removed", false, authMethods(both).Body, false, sigLists(false, both...), sigLists(false, both...), "AUTH signature verification failed", ""},
		// the dial reads ed25519 alone and refuses the responder's AUTH over the answer it altered
		{"responder methods edited", false, authMethods(both).Body, true, sigLists(false, both...), sigLists(false, both...), "AUTH signature verification failed", ""},
		// the dial signs by its own list under ed25519, which the responder's list leaves out
		{"required verifier methods removed", false, authMethods([]trust.DeviceAlgorithm{trust.MLDSA65}).Body, false, sigLists(false, trust.Ed25519, trust.MLDSA65), sigLists(true, trust.MLDSA65),
			fmt.Sprintf("notify type %d, answering this end's AUTH signed under ed25519", N_AUTHENTICATION_FAILED), "the peer's AUTH is signed under ed25519, which cap.crypto.ike.sig leaves out"},
		// the dial passes over mldsa65 for the next listed ed25519, which the responder takes, and refuses the responder's AUTH over the answer it altered
		{"responder fragmentation", false, EncodeNotify(Notify{Type: N_IKEV2_FRAGMENTATION_SUPPORTED}), false, sigLists(false, both...), sigLists(false, trust.Ed25519, trust.MLDSA65), "AUTH signature verification failed", ""},
		// the responder answers without fragmentation, so the dial passes over mldsa65 for the next listed ed25519, whose AUTH the responder refuses over the request it altered
		{"initiator fragmentation", true, EncodeNotify(Notify{Type: N_IKEV2_FRAGMENTATION_SUPPORTED}), false, sigLists(false, both...), sigLists(false, both...),
			fmt.Sprintf("notify type %d, answering this end's AUTH signed under ed25519", N_AUTHENTICATION_FAILED), "AUTH signature verification failed"},
	} {
		t.Run(tc.name, bubble.Run(func(t *testing.T) {
			keys := []trust.DeviceSigner{fixedKey(t, trust.Ed25519, 1), fixedKey(t, trust.MLDSA65, 2)}
			cfg, _, refused, _ := signedPair(t, keys, keys, tc.dial, tc.answer)
			var altered atomic.Bool
			cfg.RemotePort = relay(t, cfg.RemotePort, func(fromInitiator bool, header *Header, raw []byte) bool {
				if fromInitiator == tc.initiator && header != nil && header.ExchangeType == IKE_SA_INIT && header.IsResponse() != tc.initiator {
					if at := bytes.Index(raw, tc.notify); at >= 0 {
						if tc.edit {
							raw[at+5] = 15
						} else {
							raw[at+2], raw[at+3] = 0x40, 0x40
						}
						altered.Store(true)
					}
				}
				return true
			})
			err := dialRefused(t, cfg)
			if !altered.Load() || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("the dial ended with %v, altered %v, want %q", err, altered.Load(), tc.want)
			}
			if tc.refused != "" {
				refused.awaitFailure(t, tc.refused)
			}
		}))
	}
}
