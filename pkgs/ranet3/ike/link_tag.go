// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"bytes"
	"cmp"
	"context"
	"crypto/hmac"
	"errors"
	"fmt"
	"slices"
	"time"

	"ranet3.com/pkgs/ranet3/transport"
)

// a tag is the last payload of each IKE_SA_INIT message of an attempt on the link, a private notify whose data is a MAC over a label and the whole message with the MAC's octets as zero
// that of an answer also covers the MAC of its request, and its label differs, so neither passes for another
// the two IKE_SA_INIT messages are part of what AUTH signs (RFC 7296 section 2.15), so no later message needs one
const (
	tagRequestLabel = "ranet3.com IKE_SA_INIT request"
	tagAnswerLabel  = "ranet3.com IKE_SA_INIT answer"
)

var (
	errTagged = errors.New("ike: a tagged IKE_SA_INIT request that no attempt expects")
	errLonger = errors.New("ike: the answer to a tagged IKE_SA_INIT request is longer than the request")
)

// mac is the MAC of raw, whose own MAC octets are zero, an answer to the request whose MAC is request or, where that is nil, a request
func (k TagKey) mac(raw, request []byte) []byte {
	label := tagRequestLabel
	if request != nil {
		label = tagAnswerLabel
	}
	return prf(k.prf, k.secret[:], slices.Concat([]byte(label), request, raw))
}

// macIn is the MAC's octets of raw, a message that ends with a tag of k's length
func (k TagKey) macIn(raw []byte) []byte { return raw[len(raw)-PRFOutputLen(k.prf):] }

func tagNotify(mac []byte) []byte { return EncodeNotify(Notify{Type: N_LINK_TAG, Data: mac}) }

// tagged is raw, an IKE_SA_INIT message this end encoded, with its tag, and request is that of mac
func (k TagKey) tagged(raw, request []byte) []byte {
	m, err := DecodeMessage(raw)
	if err != nil {
		panic(err)
	}
	m.Payloads = append(m.Payloads, RawPayload{Type: PayloadN, Body: tagNotify(make([]byte, PRFOutputLen(k.prf)))})
	raw = m.Encode()
	copy(k.macIn(raw), k.mac(raw, request))
	return raw
}

// read says how the tag of raw reads under k, and request is that of mac
// a tag of another length, with an SPI or with a payload after it is invalid, and costs no MAC
// RFC 7296 section 3.10 on the Protocol ID: "If the SPI field is empty, this field MUST be sent as zero and MUST be ignored on receipt."
// so whatever stands there passes where the MAC, which covers it, holds
func (k TagKey) read(raw, request []byte) transport.Tag {
	m, err := DecodeMessage(raw)
	if err != nil {
		return transport.TagNone
	}
	at := tagAt(m)
	if at < 0 {
		return transport.TagNone
	}
	tag, err := DecodeNotify(m.Payloads[at].Body)
	if err != nil || at != len(m.Payloads)-1 || len(tag.SPI) != 0 || len(tag.Data) != PRFOutputLen(k.prf) {
		return transport.TagInvalid
	}
	zeroed := bytes.Clone(raw)
	clear(k.macIn(zeroed))
	if !hmac.Equal(tag.Data, k.mac(zeroed, request)) {
		return transport.TagInvalid
	}
	return transport.TagValid
}

// readRequest is read for a message no mux claimed, of which only an IKE_SA_INIT request can belong to an attempt
func (k TagKey) readRequest(raw []byte) transport.Tag {
	header, err := decodeHeader(raw)
	if err != nil || header.MajorVersion != 2 || header.ExchangeType != IKE_SA_INIT || header.IsResponse() || len(raw) > maxTaggedRequest {
		return transport.TagNone
	}
	return k.read(raw, nil)
}

// tagAt is the place of the first tag among m's payloads, whoever made it, and -1 where m has none
func tagAt(m *Message) int {
	return slices.IndexFunc(m.Payloads, func(p RawPayload) bool {
		if p.Type != PayloadN {
			return false
		}
		notify, err := DecodeNotify(p.Body)
		return err == nil && notify.Type == N_LINK_TAG
	})
}

// requestTag tags the answers to the request whose MAC is mac, and a nil one leaves an answer as it is
type requestTag struct {
	key TagKey
	mac []byte
	// octets is the length of the request, which bounds its answers
	octets int
	// refused is the request whose key exchange group the attempt refused, and nil ahead of one
	refused []byte
	// ended is Err of the attempt's context
	ended func() error
}

// corrects reports whether raw, a request in a group the lists refuse, draws the refusal, which an attempt sends for one such request and each copy of it
func (t *requestTag) corrects(raw []byte) bool {
	return t == nil || t.refused == nil || bytes.Equal(raw, t.refused)
}

// over is an error once the attempt ended, and nil for a request without a tag
func (t *requestTag) over() error {
	if t == nil || t.ended() == nil {
		return nil
	}
	return fmt.Errorf("ike: the attempt ended ahead of an answer: %w", t.ended())
}

// send has out hand one datagram to the socket, and nothing once the attempt ended
// each answer to a tagged request and to whatever comes in its handshake goes through here, in clear or not, up to the one with this end's AUTH, for which endsAttempt asks
func (t *requestTag) send(out func() error) error {
	if err := t.over(); err != nil {
		return err
	}
	return out()
}

// answer is raw with its tag, and errLonger where that is longer than the request, apart octets aside, which are those of a payload no request carries
// the peer named the address an attempt expects and has not shown it to be its own, and each request of this package's own dial is long enough for its answer
func (t *requestTag) answer(raw []byte, apart int) ([]byte, error) {
	if t == nil {
		return raw, nil
	}
	if raw = t.key.tagged(raw, t.mac); len(raw) > t.octets+apart {
		return nil, errLonger
	}
	return raw, nil
}

// Attempt answers the one tagged handshake this end told a peer to start
type Attempt struct {
	r        *Responder
	key      TagKey
	expected *transport.Expected
	open     func() error
}

// Attempt expects a request tagged under key from pair's remote address, and sends the first octet that has a firewall of this host let it in
// an error leaves nothing expected, transport.ErrSourceRefused among them where the kernel refused pair's own address
// Serve comes next, since only its return ends what Attempt started
func (r *Responder) Attempt(pair transport.Pair, key TagKey) (*Attempt, error) {
	expected, err := r.cfg.Hub.Expect(pair, key.readRequest)
	if err != nil {
		return nil, err
	}
	a := &Attempt{r: r, key: key, expected: expected, open: expected.Open}
	if r.openAttempt != nil {
		a.open = r.openAttempt
	}
	if err := a.open(); err != nil {
		expected.Close()
		return nil, err
	}
	return a, nil
}

// Serve answers one handshake, after at most one correction of its key exchange group, and returns the session it led to
// until a tagged request comes, it repeats the octet as the peer's dial repeats that request, up to linkOctets in all
// one from an interface the responder's Excluded names counts as none, since the peer's next copy can come in on another
// once ctx ends it answers nothing more, those already queued included, and the pair is expected no more before a handshake under way ends
// a handshake whose last answer went to the socket ahead of that leads to its session all the same and without an error, since the peer may hold it
func (a *Attempt) Serve(ctx context.Context) (*Session, Accepted, error) {
	defer a.expected.Close()
	handshakes, end := context.WithCancel(context.WithoutCancel(ctx))
	defer end()
	defer context.AfterFunc(ctx, func() { a.expire(end) })()
	opened, reopens := 1, time.NewTimer(requestTimeout)
	defer reopens.Stop()
	var refused []byte
	for {
		select {
		case <-ctx.Done():
			return nil, Accepted{}, ctx.Err()
		case <-a.r.cfg.Hub.Done():
			return nil, Accepted{}, transport.ErrClosed
		// the select draws among the cases that are ready, so the two below look at ctx once more
		case <-reopens.C:
			if ctx.Err() != nil {
				return nil, Accepted{}, ctx.Err()
			}
			if err := a.open(); err != nil {
				return nil, Accepted{}, cmp.Or(ctx.Err(), err)
			}
			if opened++; opened < linkOctets {
				reopens.Reset(retransmitDelay(requestTimeout, opened))
			}
		case request := <-a.expected.Unclaimed():
			if ctx.Err() != nil {
				return nil, Accepted{}, ctx.Err()
			}
			if a.r.cfg.Excluded != nil && a.r.cfg.Excluded(request.Interface) {
				a.expected.RefuseInterface()
				continue
			}
			reopens.Stop()
			tag := &requestTag{key: a.key, mac: a.key.macIn(request.Raw), octets: len(request.Raw), refused: refused, ended: ctx.Err}
			session, accepted, err := a.r.answer(handshakes, request, tag)
			// a lost refusal has the peer send the refused request again, which draws the refusal again
			if _, wrongGroup := errors.AsType[*invalidKEError](err); wrongGroup && tag.corrects(request.Raw) {
				refused = request.Raw
				continue
			}
			if err != nil {
				return nil, Accepted{}, cmp.Or(ctx.Err(), err)
			}
			return session, accepted, nil
		}
	}
}

// expire has nobody take a request from the pair any more and then ends a handshake under way with end
func (a *Attempt) expire(end func()) {
	a.expected.Close()
	end()
}
