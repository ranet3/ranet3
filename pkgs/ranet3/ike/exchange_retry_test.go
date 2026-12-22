// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"errors"
	"net"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/internal/bubble"
)

func TestIntermediateSendErrorRetriesWithoutChangingMessageID(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		h := newResponderHarness(t, nil)
		h.lists.Store(&Suites{kex: []kexEntry{entry768}})
		s, refused := openScripted(t, h, ikeOffer(addkeOf(TransADDKE1, ML_KEM_768)), true)
		if s == nil {
			t.Fatalf("the responder refused the offer with notify %d", refused)
		}
		decapsulate, key := modelKEM(t, ML_KEM_768)
		inner := []RawPayload{{Type: PayloadKE, Body: EncodeKE(ML_KEM_768, key)}}
		header := Header{SPIInitiator: s.spiI, SPIResponder: s.spiR, ExchangeType: IKE_INTERMEDIATE, Flags: FlagInitiator, MessageID: 1}
		request, err := EncryptMessage(modelSuite, s.model.keys[1], header, nil, inner)
		if err != nil {
			t.Fatal(err)
		}
		sends := 0
		started := time.Now()
		raw, _, err := sendRecvWithin(s.mux, nil, &transmission{datagrams: [][]byte{request}}, 2, requestTimeout,
			func(*transmission) (bool, error) {
				sends++
				if sends == 1 {
					return false, &net.OpError{Op: "write", Net: "udp", Err: os.NewSyscallError("sendto", syscall.ENETUNREACH)}
				}
				return false, s.mux.SendIKE(request)
			}, nil, nil)
		if err != nil {
			t.Fatalf("IKE_INTERMEDIATE failed after a transient send error: %v", err)
		}
		if sends != 2 || time.Since(started) < retransmitDelay(requestTimeout, 1) {
			t.Errorf("the request used %d sends over %s, want a retry on the first backoff", sends, time.Since(started))
		}
		answerHeader, answer, response, _ := assembled(t, modelSuite, s.model.keys[2], [][]byte{raw})
		if answerHeader.ExchangeType != IKE_INTERMEDIATE || !answerHeader.IsResponse() || answerHeader.MessageID != header.MessageID || len(answer) != 1 || answer[0].Type != PayloadKE {
			t.Fatalf("the response at Message ID %d has exchange %d and payload types %v", answerHeader.MessageID, answerHeader.ExchangeType, payloadTypes(answer))
		}
		method, ciphertext, err := DecodeKE(answer[0].Body)
		if err != nil || method != ML_KEM_768 {
			t.Fatalf("the intermediate response uses method %d: %v", method, err)
		}
		secret, err := decapsulate(ciphertext)
		if err != nil {
			t.Fatal(err)
		}
		s.model.exchanged(request, encodePayloadChain(inner), response, encodePayloadChain(answer), secret)
		if auth, payloads := s.authenticate(2, 2); auth.ExchangeType != IKE_AUTH || auth.MessageID != 2 || findType(payloads, PayloadAUTH) == nil {
			t.Fatalf("the setup did not complete IKE_AUTH at Message ID 2: %+v", auth)
		}
		s.accepted(2, ML_KEM_768)
	})(t)
}

func TestSendErrorUsesBudgetOnlyForRoutingErrors(t *testing.T) {
	for _, tc := range []struct {
		name     string
		exchange ExchangeType
		err      error
		want     int
	}{
		{"host unreachable", INFORMATIONAL, syscall.EHOSTUNREACH, 2},
		{"network unreachable", INFORMATIONAL, syscall.ENETUNREACH, 2},
		{"send queue full", INFORMATIONAL, syscall.ENOBUFS, 2},
		{"permission denied", INFORMATIONAL, syscall.EPERM, 1},
		// an IKE_SA_INIT holds no SA yet, so its routing error goes to the dialer at once
		{"network unreachable at IKE_SA_INIT", IKE_SA_INIT, syscall.ENETUNREACH, 1},
	} {
		t.Run(tc.name, bubble.Run(func(t *testing.T) {
			peer := listenPeer(t)
			addr := peer.LocalAddr().(*net.UDPAddr)
			mux, err := testNetwork(t).Dial(addr.IP, addr.Port)
			if err != nil {
				t.Fatal(err)
			}
			defer mux.Close()
			header := Header{SPIInitiator: randUint64Nonzero(), ExchangeType: tc.exchange, Flags: FlagInitiator}
			if tc.exchange != IKE_SA_INIT {
				header.SPIResponder = randUint64Nonzero()
			}
			request := encodeTestMessage(t, header, nil)
			sends := 0
			_, _, err = sendRecvWithin(mux, nil, &transmission{datagrams: [][]byte{request}}, 2, requestTimeout,
				func(*transmission) (bool, error) {
					sends++
					return false, &net.OpError{Op: "write", Net: "udp", Err: os.NewSyscallError("sendto", tc.err)}
				}, nil, nil)
			if sends != tc.want {
				t.Errorf("sent %d times, want %d", sends, tc.want)
			}
			if tc.want == 1 && !errors.Is(err, tc.err) {
				t.Errorf("non-recoverable send error = %v, want %v", err, tc.err)
			}
			if tc.want == 2 && (err == nil || !strings.Contains(err.Error(), "after 2 attempts")) {
				t.Errorf("exhausted request budget = %v", err)
			}
		}))
	}
}
