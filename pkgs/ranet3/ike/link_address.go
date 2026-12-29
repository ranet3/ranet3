// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"ranet3.com/pkgs/ranet3/transport"
)

// LinkResult says whether an answer names a pair, and why where it names none
type LinkResult byte

// TagKey keys the tags of one attempt on the link
// its PRF is the one the link exchange that carried the secret negotiated, so both ends know it before the first message on the link
type TagKey struct {
	prf    uint16
	secret [tagSecretLen]byte
}

// LinkQuestion is the peer's question which of this end's link addresses reaches one of its own
type LinkQuestion struct {
	// From is the address and port the question came from
	From netip.AddrPort
	// Listed is the peer's link addresses in its order, each with the port it has there
	Listed []netip.AddrPort
	// Key is drawn for this question, and only an answer of LinkPair tells it to the peer
	Key TagKey
}

// LinkAnswer is the answer to a LinkQuestion
type LinkAnswer struct {
	Result LinkResult
	// Asker, one of the listed, and Answerer are the ends of the pair, which LinkPair alone has
	Asker, Answerer netip.AddrPort
}

// linkExchange is the state of a link exchange, a session that carries one LinkQuestion and nothing else
// whoever opened it checks once that the peer owns the address it is at, so the session follows the peer nowhere
type linkExchange struct {
	// began is when IKE_AUTH ended
	began time.Time
	// announced is whether both ends announced linkAddressVendor in IKE_AUTH, written before the session is handed out
	announced bool
	// answer is nil at the end that asks
	answer func(LinkQuestion) LinkAnswer
	// asked is set at the peer's question, and only Run's goroutine touches it
	asked bool
}

var (
	errLinkUnannounced = errors.New("ike: no question for a link address goes to a peer that did not announce it")
	errLinkRequest     = errors.New("ike: a link exchange takes one question and no other request")
	errLinkOver        = errors.New("ike: a link exchange is over at its lifetime")
	errLinkLists       = errors.New("ike: the lists in force refuse an SA of a link exchange")
)

// asLinkExchange turns s into a link exchange before its IKE_AUTH, which has no time for a rekey
func (s *Session) asLinkExchange() {
	s.link, s.pinned, s.timing = new(linkExchange), true, RekeyTiming{}
}

// AnswerLink has Run answer the one question of a link exchange with what answer returns
// it comes before Run, on whose goroutine answer runs, so answer does not wait for the session
func (s *Session) AnswerLink(answer func(LinkQuestion) LinkAnswer) { s.link.answer = answer }

// AskLink asks the peer of a link exchange which of its link addresses reaches one of listed, each with the port this end has there
// a question ctx cuts short takes the session with it, since it holds the one request the window has room for and no Delete could follow
// a peer asked twice ends the session
func (s *Session) AskLink(ctx context.Context, listed []netip.AddrPort) (LinkAnswer, TagKey, error) {
	if s.link == nil || !s.link.announced {
		return LinkAnswer{}, TagKey{}, errLinkUnannounced
	}
	data := encodeLinkQuestion(listed)
	// as the peer reads them, which refuses a list no peer takes and gives the addresses the form an answer has
	asked, err := decodeLinkQuestion(data)
	if err != nil {
		return LinkAnswer{}, TagKey{}, err
	}
	defer context.AfterFunc(ctx, func() { _ = s.mux.Close() })()
	inner, err := s.request(INFORMATIONAL, []RawPayload{{Type: PayloadN, Body: EncodeNotify(Notify{Type: N_LINK_QUESTION, Data: data})}})
	if err != nil {
		return LinkAnswer{}, TagKey{}, cmp.Or(ctx.Err(), err)
	}
	answer, secret, err := readLinkAnswer(inner, asked)
	if err != nil || answer.Result != LinkPair {
		return answer, TagKey{}, err
	}
	return answer, TagKey{prf: s.currentContext().suite.PRFID, secret: secret}, nil
}

func readLinkAnswer(inner []RawPayload, asked []netip.AddrPort) (answer LinkAnswer, secret [tagSecretLen]byte, err error) {
	if err := refusal("INFORMATIONAL", inner); err != nil {
		return answer, secret, err
	}
	data, found, err := linkNotify(inner, N_LINK_ANSWER)
	if err == nil && !found {
		err = errors.New("ike: the response answers no question for a link address")
	}
	if err != nil {
		return answer, secret, err
	}
	answer, secret, err = decodeLinkAnswer(data)
	if err == nil && answer.Result == LinkPair && !slices.Contains(asked, answer.Asker) {
		return LinkAnswer{}, secret, fmt.Errorf("ike: the peer chose %s, which this end did not list", answer.Asker)
	}
	return answer, secret, err
}

// answerInLink answers an INFORMATIONAL request on a link exchange that deletes no IKE SA
// beside the one question it takes a liveness check, whose payloads are notifies alone, and any other request ends the IKE SA
// RFC 7296 section 3.10.1: "Unrecognized error types in a request and status types in a request or response MUST be ignored, and they should be logged."
// and the error types this end knows say nothing in a request here either, but for those of a refused IKE_AUTH, which handleRequest takes first
// RFC 7296 section 3.10.1 on INVALID_SYNTAX: "Indicates the IKE message that was received was invalid because some type, length, or value was out of range or because the request was rejected for policy reasons."
// a question that does not decode draws one refusal, and the IKE SA ends with it
func (s *Session) answerInLink(ctx *ikeContext, msgID uint32, inner []RawPayload, source transport.Endpoint, copied []RawPayload) (*outbound, error) {
	if slices.ContainsFunc(inner, func(p RawPayload) bool {
		if p.Type == PayloadN {
			_, err := DecodeNotify(p.Body)
			return err != nil
		}
		return p.Type != PayloadV && supportedPayloadType(p.Type)
	}) {
		return s.refuseRequest(ctx, msgID, INFORMATIONAL, errLinkRequest, copied...)
	}
	data, found, malformed := linkNotify(inner, N_LINK_QUESTION)
	// the notify's type is of the private range and means a question from a peer that announced it alone
	if !found || !s.link.announced {
		return s.response(ctx, msgID, INFORMATIONAL, copied)
	}
	if s.link.answer == nil || s.link.asked {
		return s.refuseRequest(ctx, msgID, INFORMATIONAL, errLinkRequest, copied...)
	}
	s.link.asked = true
	var listed []netip.AddrPort
	if malformed == nil {
		listed, malformed = decodeLinkQuestion(data)
	}
	answer, key := LinkAnswer{Result: LinkRefused}, TagKey{prf: ctx.suite.PRFID}
	if malformed == nil {
		rand.Read(key.secret[:])
		answer = s.link.answer(LinkQuestion{From: source.AddrPort(), Listed: listed, Key: key})
	}
	response, err := s.response(ctx, msgID, INFORMATIONAL,
		append([]RawPayload{{Type: PayloadN, Body: EncodeNotify(Notify{Type: N_LINK_ANSWER, Data: encodeLinkAnswer(answer, key.secret)})}}, copied...))
	if err != nil {
		return nil, err
	}
	return response, malformed
}

// linkNotify returns the data of the one notify of type kind in inner, and an error for several or one with an SPI
func linkNotify(inner []RawPayload, kind NotifyType) (data []byte, found bool, err error) {
	for _, p := range inner {
		if p.Type != PayloadN {
			continue
		}
		notify, decodeErr := DecodeNotify(p.Body)
		if decodeErr != nil || notify.Type != kind {
			continue
		}
		if found || len(notify.SPI) != 0 {
			return nil, true, fmt.Errorf("ike: notify type %d comes twice or with an SPI", kind)
		}
		data, found = notify.Data, true
	}
	return data, found, nil
}

// encodeLinkQuestion is the Notification Data of N_LINK_QUESTION, an entry of encodeSeen for each address
func encodeLinkQuestion(listed []netip.AddrPort) []byte {
	var data []byte
	for _, address := range listed {
		data = append(data, encodeSeen(address)...)
	}
	return data
}

func decodeLinkQuestion(data []byte) ([]netip.AddrPort, error) {
	if len(data) == 0 || len(data) > maxListedLinks*seenEntryLen {
		return nil, fmt.Errorf("ike: a list of link addresses in %d octets, want 1 to %d entries of %d", len(data), maxListedLinks, seenEntryLen)
	}
	var listed []netip.AddrPort
	for entry := range slices.Chunk(data, seenEntryLen) {
		address, err := decodeLinkAddress(entry)
		if err != nil {
			return nil, err
		}
		listed = append(listed, address)
	}
	return listed, nil
}

func decodeLinkAddress(entry []byte) (netip.AddrPort, error) {
	address, err := decodeSeen(entry)
	if err == nil && address.Port() == 0 {
		return netip.AddrPort{}, fmt.Errorf("ike: the link address %s comes with port 0", address.Addr())
	}
	return address, err
}

// encodeLinkAnswer is the Notification Data of N_LINK_ANSWER, the octet of the result and for LinkPair the entries of the asking and the answering end and the secret
func encodeLinkAnswer(answer LinkAnswer, secret [tagSecretLen]byte) []byte {
	data := []byte{byte(answer.Result)}
	if answer.Result != LinkPair {
		return data
	}
	return slices.Concat(data, encodeSeen(answer.Asker), encodeSeen(answer.Answerer), secret[:])
}

func decodeLinkAnswer(data []byte) (answer LinkAnswer, secret [tagSecretLen]byte, err error) {
	switch {
	case len(data) == 1 && data[0] > byte(LinkPair) && data[0] <= byte(LinkRefused):
		return LinkAnswer{Result: LinkResult(data[0])}, secret, nil
	case len(data) != 1+2*seenEntryLen+tagSecretLen || data[0] != byte(LinkPair):
		return answer, secret, fmt.Errorf("ike: an answer for a link address of %d octets does not read", len(data))
	}
	asker, err := decodeLinkAddress(data[1:][:seenEntryLen])
	if err != nil {
		return answer, secret, err
	}
	answerer, err := decodeLinkAddress(data[1+seenEntryLen:][:seenEntryLen])
	if err != nil {
		return answer, secret, err
	}
	if asker.Addr().Is4() != answerer.Addr().Is4() {
		return answer, secret, fmt.Errorf("ike: no datagram goes between the link addresses %s and %s", asker, answerer)
	}
	return LinkAnswer{Asker: asker, Answerer: answerer}, [tagSecretLen]byte(data[1+2*seenEntryLen:]), nil
}
