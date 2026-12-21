// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"slices"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/bubble"
)

// cookie2Wire is the octets of a COOKIE2 ahead of its data, its Protocol ID, SPI Size and type as they go out, whatever this package names them
// RFC 4555 section 4.2.5: "The Notify Message Type for this message is 16401." and "The Protocol ID and SPI Size fields are set to zero."
var cookie2Wire = []byte{0, 0, 0x40, 0x11}

// cookieOf is a COOKIE2 of size octets, which differ from one another and from those of another first octet
func cookieOf(first byte, size int) RawPayload {
	data := make([]byte, size)
	for i := range data {
		data[i] = first + byte(i)
	}
	return cookieNotify(0, nil, data)
}

func cookieNotify(protocol ProtocolID, spi, data []byte) RawPayload {
	return RawPayload{Type: PayloadN, Body: EncodeNotify(Notify{Protocol: protocol, SPI: spi, Type: N_COOKIE2, Data: data})}
}

func notifyOf(notifyType NotifyType, data []byte) RawPayload {
	return RawPayload{Type: PayloadN, Body: EncodeNotify(Notify{Type: notifyType, Data: data})}
}

func deleteOf(protocol ProtocolID, spis ...uint32) RawPayload {
	d := Delete{Protocol: protocol}
	for _, spi := range spis {
		d.SPIs = append(d.SPIs, binary.BigEndian.AppendUint32(nil, spi))
	}
	return RawPayload{Type: PayloadD, Body: EncodeDelete(d)}
}

var (
	// malformedDelete names two SPIs and holds none
	malformedDelete = RawPayload{Type: PayloadD, Body: []byte{byte(ProtoESP), 4, 0, 2}}
	questionSource  = netip.MustParseAddrPort("192.0.2.1:4500")
)

// RFC 4555 section 3.7: "the recipient of an INFORMATIONAL request MUST copy the notification as-is to the response."
// RFC 7296 section 1.4.1: "The response to a request that deletes the IKE SA is an empty INFORMATIONAL response."
func TestAnswersToInformationalRequestsCopyCOOKIE2(t *testing.T) {
	cookie := cookieOf(1, 16)
	for _, test := range []struct {
		name      string
		exchange  ExchangeType
		cleartext []RawPayload
		request   []RawPayload
		// want is the answer beside the copied COOKIE2
		want   []RawPayload
		copied bool
	}{
		{"liveness check", INFORMATIONAL, nil, nil, nil, true},
		{"question", INFORMATIONAL, nil, []RawPayload{seenNotify(nil)}, []RawPayload{seenNotify(encodeSeen(questionSource))}, true},
		{"refusal of this end's IKE_AUTH", INFORMATIONAL, nil, []RawPayload{notifyOf(N_AUTHENTICATION_FAILED, nil)}, nil, true},
		{"Delete of a Child SA", INFORMATIONAL, nil, []RawPayload{deleteOf(ProtoESP, 22)}, []RawPayload{deleteOf(ProtoESP, 21)}, true},
		{"Delete of an unknown Child SA", INFORMATIONAL, nil, []RawPayload{deleteOf(ProtoESP, 23)}, nil, true},
		{"Delete that does not decode", INFORMATIONAL, nil, []RawPayload{malformedDelete}, notifyAnswer(N_INVALID_SYNTAX), true},
		{"unsupported critical payload", INFORMATIONAL, nil, []RawPayload{unsupportedCritical}, []RawPayload{notifyOf(N_UNSUPPORTED_CRITICAL_PAYLOAD, []byte{byte(unsupportedCritical.Type)})}, true},
		{"unsupported critical payload in the clear", INFORMATIONAL, []RawPayload{unsupportedCritical}, nil, []RawPayload{notifyOf(N_UNSUPPORTED_CRITICAL_PAYLOAD, []byte{byte(unsupportedCritical.Type)})}, true},
		{"Delete of the IKE SA", INFORMATIONAL, nil, deleteIKEPayloads(), nil, false},
		{"unsupported critical payload of another exchange", CREATE_CHILD_SA, nil, []RawPayload{unsupportedCritical}, []RawPayload{notifyOf(N_UNSUPPORTED_CRITICAL_PAYLOAD, []byte{byte(unsupportedCritical.Type)})}, false},
		{"unknown exchange", 99, nil, nil, notifyAnswer(N_INVALID_SYNTAX), false},
	} {
		t.Run(test.name, bubble.Run(func(t *testing.T) {
			_, s := closingAfterAuth(t)
			s.announced = true
			s.child = ChildSA{EncrID: ENCR_AES_GCM_16, EncrKeyBits: 128, LocalSPI: 21, RemoteSPI: 22}
			ctx := s.current
			ctx.answeredAuth, ctx.authMID = true, 1
			header := Header{SPIInitiator: ctx.spiI, SPIResponder: ctx.spiR, ExchangeType: test.exchange, MessageID: 2}
			source, err := listenHub(t).NewMux(questionSource.Addr().AsSlice(), int(questionSource.Port()))
			if err != nil {
				t.Fatal(err)
			}
			want := test.want
			if test.copied {
				want = append(want[:len(want):len(want)], cookie)
			}
			response, _ := s.handleRequest(ctx, &header, test.cleartext, append(test.request[:len(test.request):len(test.request)], cookie), source.Endpoint())
			if response == nil {
				t.Fatal("the request drew no answer")
			}
			if got := sealedAnswer(t, ctx, response.whole); !samePayloads(got, want) {
				t.Errorf("the request drew %v, want %v", got, want)
			}
		}))
	}
}

// the wait after IKE_AUTH answers an INFORMATIONAL request as Run does
func TestAnswersInTheWaitAfterAuthCopyCOOKIE2(t *testing.T) {
	cookie := cookieOf(1, 16)
	for _, test := range []struct {
		name    string
		request []RawPayload
		want    []RawPayload
	}{
		{"liveness check", nil, []RawPayload{cookie}},
		{"Delete of a Child SA", []RawPayload{deleteOf(ProtoESP, 22)}, []RawPayload{cookie}},
		{"Delete that does not decode", []RawPayload{malformedDelete}, append(notifyAnswer(N_INVALID_SYNTAX), cookie)},
		{"unsupported critical payload", []RawPayload{unsupportedCritical}, []RawPayload{notifyOf(N_UNSUPPORTED_CRITICAL_PAYLOAD, []byte{byte(unsupportedCritical.Type)}), cookie}},
		{"Delete of the IKE SA", deleteIKEPayloads(), nil},
	} {
		t.Run(test.name, bubble.Run(func(t *testing.T) {
			peer, initiator := closingAfterAuth(t)
			done := make(chan error, 1)
			go func() { done <- initiator.deleteAuthenticatedIKE() }()
			own := peer.read(t)
			peer.send(t, Header{ExchangeType: INFORMATIONAL}, append(test.request, cookie))
			if answer := peer.answer(t); answer.Header.MessageID != 0 || !samePayloads(answer.inner, test.want) {
				t.Errorf("the request drew %v at Message ID %d, want %v at 0", answer.inner, answer.Header.MessageID, test.want)
			}
			peer.send(t, Header{ExchangeType: INFORMATIONAL, Flags: FlagResponse, MessageID: own.Header.MessageID}, nil)
			<-done
		}))
	}
}

// RFC 4555 section 4.2.5: "The data associated with this notification MUST be between 8 and 64 octets in length (inclusive)"
// and "The Protocol ID and SPI Size fields are set to zero."
// RFC 7296 section 3.10 on the Protocol ID: "If the SPI field is empty, this field MUST be sent as zero and MUST be ignored on receipt."
func TestCopiedCOOKIE2KeepsItsDataAlone(t *testing.T) {
	data := bytes.Repeat([]byte{0xa5}, 16)
	first, second := cookieOf(1, 8), cookieOf(100, 64)
	wire := RawPayload{Type: PayloadN, Body: slices.Concat(cookie2Wire, data)}
	for name, test := range map[string]struct{ request, want []RawPayload }{
		"type 16401":                            {[]RawPayload{wire}, []RawPayload{wire}},
		"7 octets":                              {[]RawPayload{cookieOf(1, 7)}, nil},
		"8 octets":                              {[]RawPayload{first}, []RawPayload{first}},
		"64 octets":                             {[]RawPayload{second}, []RawPayload{second}},
		"65 octets":                             {[]RawPayload{cookieOf(1, 65)}, nil},
		"SPI":                                   {[]RawPayload{cookieNotify(ProtoESP, []byte{0, 0, 0, 1}, data)}, nil},
		"Protocol ID and no SPI":                {[]RawPayload{cookieNotify(ProtoESP, nil, data)}, []RawPayload{cookieNotify(0, nil, data)}},
		"two of them":                           {[]RawPayload{first, second}, []RawPayload{first, second}},
		"notify that does not decode beside it": {[]RawPayload{{Type: PayloadN, Body: []byte{0}}, first}, []RawPayload{first}},
	} {
		t.Run(name, bubble.Run(func(t *testing.T) {
			if got := runAnswer(t, Header{ExchangeType: INFORMATIONAL}, nil, test.request); !samePayloads(got, test.want) {
				t.Errorf("the request drew %v, want %v", got, test.want)
			}
		}))
	}
}

// RFC 7296 section 2.1: "The responder MUST remember each response until it receives a request whose sequence number is larger than or equal to the sequence number in the response plus its window size."
func TestRepeatDrawsTheAnswerThatCopiedCOOKIE2(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		p, _ := seenPeer(t, false)
		cookie := cookieOf(1, 16)
		raw, err := EncryptMessage(p.old.suite, p.old.sker, Header{SPIInitiator: collisionOldSPIi, SPIResponder: collisionOldSPIr, ExchangeType: INFORMATIONAL}, nil, []RawPayload{cookie})
		if err != nil {
			t.Fatal(err)
		}
		var answers [2][]byte
		for i := range answers {
			p.send("the peer's request", raw, nil)
			answers[i] = readFrom(t, p.conn)
		}
		if !bytes.Equal(answers[0], answers[1]) {
			t.Error("the repeat drew another answer than the request")
		}
		if got := sealedAnswer(t, p.old, answers[0]); !samePayloads(got, []RawPayload{cookie}) {
			t.Errorf("the request drew %v, want its COOKIE2", got)
		}
	})(t)
}
