// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

// Package lan holds the IPv4 discovery wire and its per-link soft state.
package lan

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/trust"
)

type Kind byte

const (
	Query  Kind = 1
	Answer Kind = 2
)

const signatureDomain = "ranet3 lan v2\x00"

type Message struct {
	Kind     Kind
	Port     uint16
	Time     int64
	Tag      [16]byte
	Source   netip.Addr
	AnswerTo netip.Addr
}

func (m Message) header() ([64]byte, error) {
	var b [64]byte
	if (m.Kind != Query && m.Kind != Answer) || m.Port == 0 || !m.Source.Is4() {
		return b, errors.New("lan: invalid kind, port or source")
	}
	if (m.Kind == Query && m.AnswerTo.IsValid()) || (m.Kind == Answer && !m.AnswerTo.Is4()) {
		return b, errors.New("lan: invalid answer address")
	}
	copy(b[:4], "r3ld")
	b[4], b[5] = 2, byte(m.Kind)
	binary.BigEndian.PutUint16(b[6:8], m.Port)
	binary.BigEndian.PutUint64(b[8:16], uint64(m.Time))
	copy(b[16:32], m.Tag[:])
	putAddress(b[32:48], m.Source)
	if m.Kind == Answer {
		putAddress(b[48:64], m.AnswerTo)
	}
	return b, nil
}

func putAddress(dst []byte, addr netip.Addr) {
	dst[10], dst[11] = 0xff, 0xff
	a := addr.As4()
	copy(dst[12:], a[:])
}

func address(src []byte) (netip.Addr, bool) {
	var mapped [16]byte
	copy(mapped[:], src)
	a := netip.AddrFrom16(mapped)
	return a.Unmap(), a.Is4In6()
}

func signed(header []byte) [78]byte {
	var b [78]byte
	copy(b[:14], signatureDomain)
	copy(b[14:], header)
	return b
}

func Sign(m Message, key ed25519.PrivateKey) ([DatagramSize]byte, error) {
	var b [DatagramSize]byte
	if len(key) != ed25519.PrivateKeySize {
		return b, errors.New("lan: invalid signing key")
	}
	header, err := m.header()
	if err != nil {
		return b, err
	}
	copy(b[:64], header[:])
	payload := signed(b[:64])
	copy(b[64:], ed25519.Sign(key, payload[:]))
	return b, nil
}

func Decode(b []byte) (Message, error) {
	var m Message
	if len(b) != DatagramSize || string(b[:4]) != "r3ld" || b[4] != 2 {
		return m, errors.New("lan: invalid datagram header")
	}
	m.Kind, m.Port, m.Time = Kind(b[5]), binary.BigEndian.Uint16(b[6:8]), int64(binary.BigEndian.Uint64(b[8:16]))
	copy(m.Tag[:], b[16:32])
	var ok bool
	m.Source, ok = address(b[32:48])
	if !ok || m.Port == 0 || (m.Kind != Query && m.Kind != Answer) {
		return Message{}, errors.New("lan: invalid kind, port or source")
	}
	if m.Kind == Query {
		var zero [16]byte
		if !slices.Equal(b[48:64], zero[:]) {
			return Message{}, errors.New("lan: query has an answer address")
		}
	} else {
		m.AnswerTo, ok = address(b[48:64])
		if !ok {
			return Message{}, errors.New("lan: invalid answer address")
		}
	}
	return m, nil
}

type record struct {
	id  identity.Identity
	key ed25519.PublicKey
	der []byte
}

// Wire is owned by one caller at a time. Its caches and buckets are not synchronized.
type Wire struct {
	self            identity.Identity
	key             ed25519.PrivateKey
	mine            record
	records         []record
	mesh            trust.MeshID
	epoch           int64
	tags            map[[16]byte]*record
	verified        map[[DatagramSize]byte]verification
	buckets         map[sourceKey]bucket
	links           map[string]bucket
	lastCleanup     time.Time
	verifySignature func(ed25519.PublicKey, []byte, []byte) bool
	Warning         string
}

type sourceKey struct {
	link    string
	address netip.Addr
}

type bucket struct {
	balance float64
	last    time.Time
}

type verification struct {
	until time.Time
}

func (b *bucket) available(now time.Time, rate float64) bool {
	if b.last.IsZero() || now.Sub(b.last) >= bucketIdle {
		b.balance = rate
	} else if elapsed := now.Sub(b.last).Seconds(); elapsed > 0 {
		b.balance = min(rate, b.balance+elapsed*rate)
	}
	b.last = now
	return b.balance >= 1
}

func New(index *trust.Index, mesh trust.MeshID, self identity.Identity, key ed25519.PrivateKey) (*Wire, error) {
	if index == nil || mesh.Validate() != nil || self.IsZero() || self != self.Node() || len(key) != ed25519.PrivateKeySize {
		return nil, errors.New("lan: invalid local identity, mesh or signing key")
	}
	w := &Wire{self: self, key: key, mesh: mesh, verifySignature: ed25519.Verify,
		verified: make(map[[DatagramSize]byte]verification), buckets: make(map[sourceKey]bucket), links: make(map[string]bucket)}
	organization, _ := self.NodeParts()
	counts := make(map[[32]byte]int)
	for _, id := range index.Nodes() {
		pub, ok := ed25519Key(index, id)
		if !ok {
			continue
		}
		var raw [32]byte
		copy(raw[:], pub)
		counts[raw]++
	}
	for _, id := range index.Nodes() {
		pub, ok := ed25519Key(index, id)
		if !ok {
			continue
		}
		var raw [32]byte
		copy(raw[:], pub)
		if counts[raw] != 1 {
			if id == self {
				w.Warning = "lan: local node shares its key, discovery is off"
			}
			continue
		}
		org, _ := id.NodeParts()
		if org != organization {
			continue
		}
		der, err := x509.MarshalPKIXPublicKey(pub)
		if err != nil {
			return nil, fmt.Errorf("lan: node key: %w", err)
		}
		w.records = append(w.records, record{id: id, key: pub, der: der})
		if id == self {
			w.mine = w.records[len(w.records)-1]
		}
	}
	if w.mine.id.IsZero() && w.Warning == "" {
		return nil, errors.New("lan: local node has no discovery key, which is an Ed25519 key in its signed record")
	}
	if !w.mine.id.IsZero() && !slices.Equal(w.mine.key, key.Public().(ed25519.PublicKey)) {
		return nil, errors.New("lan: signing key does not match local record")
	}
	return w, nil
}

// ed25519Key is the Ed25519 key a node's signed record enrolls, the one key discovery admits it under, since a 128-octet datagram carries no ML-DSA signature
func ed25519Key(index *trust.Index, id identity.Identity) (ed25519.PublicKey, bool) {
	verifier, err := index.Verifier(id, trust.Ed25519)
	if err != nil {
		return nil, false
	}
	pub, ok := verifier.Key.(ed25519.PublicKey)
	return pub, ok
}

// HasRecord reports whether the wire admitted a node from the signed index.
func (w *Wire) HasRecord(id identity.Identity) bool {
	for _, record := range w.records {
		if record.id == id {
			return true
		}
	}
	return false
}

// The node name and ASCII ip4 are delimited by a fixed 44-octet Ed25519 SPKI DER.
// This framing is unambiguous only while records use that key format.
func tag(mesh trust.MeshID, r record, epoch int64) [16]byte {
	h := sha256.New()
	h.Write([]byte("ranet3 lan tag v2"))
	h.Write(mesh[:])
	h.Write([]byte(r.id.String()))
	h.Write([]byte("ip4"))
	h.Write(r.der)
	var timeBytes [8]byte
	binary.BigEndian.PutUint64(timeBytes[:], uint64(epoch))
	h.Write(timeBytes[:])
	var sum [32]byte
	h.Sum(sum[:0])
	return [16]byte(sum[:16])
}

func epochAt(now time.Time) int64 {
	return now.Unix() / 600
}

func (w *Wire) Tag(now time.Time) ([16]byte, error) {
	if w.mine.id.IsZero() {
		return [16]byte{}, errors.New("lan: local key is shared")
	}
	return tag(w.mesh, w.mine, epochAt(now)), nil
}

func (w *Wire) Send(kind Kind, port uint16, source, answerTo netip.Addr, now time.Time) ([DatagramSize]byte, error) {
	t, err := w.Tag(now)
	if err != nil {
		return [DatagramSize]byte{}, err
	}
	return Sign(Message{Kind: kind, Port: port, Time: now.Unix(), Tag: t, Source: source, AnswerTo: answerTo}, w.key)
}

func (w *Wire) table(now time.Time) {
	epoch := epochAt(now)
	if w.tags != nil && w.epoch == epoch {
		return
	}
	w.epoch = epoch
	w.tags = make(map[[16]byte]*record, 3*len(w.records))
	for i := range w.records {
		for offset := int64(-1); offset <= 1; offset++ {
			t := tag(w.mesh, w.records[i], epoch+offset)
			if _, exists := w.tags[t]; exists {
				w.tags[t] = nil
			} else {
				w.tags[t] = &w.records[i]
			}
		}
	}
}

type Arrival struct {
	Link      string
	Underlay  bool
	TTL       int
	Source    netip.Addr
	Connected []netip.Prefix
	Own       []netip.Addr
}

type Reason string

const (
	Accepted  Reason = ""
	Disabled  Reason = "local key shared"
	Outside   Reason = "outside mesh link"
	Hop       Reason = "wrong ttl"
	Prefix    Reason = "source outside connected prefix"
	Source    Reason = "signed source differs"
	Clock     Reason = "discovery.skew"
	Unknown   Reason = "unknown tag"
	Limited   Reason = "verification rate exceeded"
	Flood     Reason = "arrival rate exceeded"
	Signature Reason = "invalid signature"
	Self      Reason = "own node"
	Target    Reason = "answer to another address"
	Malformed Reason = "invalid datagram"
)

type Verdict struct {
	Message   Message
	Node      identity.Identity
	Reason    Reason
	Duplicate bool
}

func (w *Wire) Receive(now time.Time, at Arrival, datagram []byte) Verdict {
	if w.mine.id.IsZero() {
		return Verdict{Reason: Disabled}
	}
	if !at.Underlay || at.Link == "" {
		return Verdict{Reason: Outside}
	}
	if at.TTL != 255 {
		return Verdict{Reason: Hop}
	}
	connected := false
	if at.Source.Is4() {
		for _, p := range at.Connected {
			if p.IsValid() && p.Addr().Is4() && p.Contains(at.Source) {
				connected = true
				break
			}
		}
	}
	if !connected {
		return Verdict{Reason: Prefix}
	}
	m, err := Decode(datagram)
	if err != nil {
		return Verdict{Reason: Malformed}
	}
	if m.Source != at.Source {
		return Verdict{Reason: Source}
	}
	if delta := now.Sub(time.Unix(m.Time, 0)); delta < -Skew || delta > Skew {
		return Verdict{Reason: Clock}
	}
	w.table(now)
	r := w.tags[m.Tag]
	if r == nil {
		return Verdict{Reason: Unknown}
	}
	var exact [DatagramSize]byte
	copy(exact[:], datagram)
	cached := false
	if result, ok := w.verified[exact]; ok && now.Before(result.until) {
		cached = true
	} else {
		if now.Sub(w.lastCleanup) >= cacheCleanup {
			for packet, result := range w.verified {
				if !now.Before(result.until) {
					delete(w.verified, packet)
				}
			}
			for key, b := range w.buckets {
				if now.Sub(b.last) >= bucketIdle {
					delete(w.buckets, key)
				}
			}
			for link, b := range w.links {
				if now.Sub(b.last) >= bucketIdle {
					delete(w.links, link)
				}
			}
			w.lastCleanup = now
		}
		lb := w.links[at.Link]
		if !lb.available(now, linkRate) {
			return Verdict{Reason: Limited}
		}
		source := sourceKey{at.Link, at.Source}
		sb := w.buckets[source]
		if !sb.available(now, sourceRate) {
			w.buckets[source] = sb
			return Verdict{Reason: Limited}
		}
		sb.balance--
		lb.balance--
		w.buckets[source], w.links[at.Link] = sb, lb
		payload := signed(datagram[:64])
		if !w.verifySignature(r.key, payload[:], datagram[64:]) {
			return Verdict{Reason: Signature}
		}
		w.verified[exact] = verification{until: now.Add(Skew)}
	}
	if r.id == w.self {
		return Verdict{Reason: Self}
	}
	if m.Kind == Answer && !slices.Contains(at.Own, m.AnswerTo) {
		return Verdict{Reason: Target}
	}
	return Verdict{Message: m, Node: r.id, Reason: Accepted, Duplicate: cached}
}
