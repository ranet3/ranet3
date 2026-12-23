// SPDX-FileCopyrightText: 2026 Nick Cao
// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: MIT AND FSL-1.1-ALv2

// Package esp implements userspace ESP (RFC 4303) tunnel-mode AEAD
// encapsulation/decapsulation for exactly the Child SA negotiated by
// package ike: AES-GCM or ChaCha20-Poly1305, no ESN, one SA per direction.
// Peer-initiated Child SA rekeys replace these instances in the production
// data plane. Packets are carried UDP-encapsulated (RFC 3948), on the socket
// package transport shares between IKE and ESP.
package esp

import (
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
)

const (
	NextHeaderIPv4 = 4
	NextHeaderIPv6 = 41
	// NextHeaderNone marks the dummy packet of RFC 4303 section 2.6, which is
	// recognized on receive and discarded there. Nothing here generates one,
	// and appendSealed writes only the alignment padding, not the traffic flow
	// confidentiality padding of section 2.7. Section 2.6 says "A transmitter
	// MUST be capable of generating dummy packets", so this is a known gap
	// rather than a decision: section 2.7's padding additionally has to be
	// negotiated by the SA management protocol, which this IKE does not do, so
	// the two would land together.
	NextHeaderNone = 59

	headerLen = 8 // SPI + 32-bit Sequence Number
)

// OutboundSA encrypts packets for the direction this client originates.
// Sequence/IV assignment is atomic because Babel and the mesh may reserve
// packets from separate goroutines. Reusing a sequence/IV with AES-GCM would
// break confidentiality and authentication outright.
type OutboundSA struct {
	aead   cipher.AEAD
	params aeadParams
	salt   []byte
	spi    uint32
	serial uint64

	seq         atomic.Uint64 // next sequence number to use, and 0 is never sent (RFC 4303 section 2.2)
	onRekey     func()
	byteLimit   uint64
	byteMark    uint64
	bytes       atomic.Uint64
	byteRekey   atomic.Bool
	onByteRekey func() bool
}

// ErrSequenceExhausted is returned once a non-ESN SA has no sequence numbers
// left. RFC 4303 section 3.3.3 requires the refusal ("the sender MUST NOT
// send a packet on an SA if doing so would cause the sequence number to
// cycle"), but it says nothing about the IKE SA, and RFC 7296
// section 1.3.1 does: "A failed attempt to create a Child SA SHOULD NOT tear
// down the IKE SA." It is a sentinel so a caller can tell the one refusal a
// replacement fixes from a real transport failure.
var ErrSequenceExhausted = errors.New("esp: sequence number space exhausted, SA must be re-established")

// SequenceRange is an ordered run of sequence numbers reserved from one SA.
// Copies share consumption state, so even an accidental copy cannot reuse a nonce.
// A range belongs to one worker, which seals it whole with SealBatchInto,
// while separate ranges can perform their AEAD work in parallel. Only this
// package creates one, through OutboundSA.ReserveSequenceRange or inside
// OutboundSA.Seal, so callers cannot accidentally choose or reuse a nonce.
type SequenceRange struct {
	noCopy noCopy
	sa     *OutboundSA
	state  *SequenceRange // points to the original range across value copies
	next   atomic.Uint64
	end    uint64
}

type noCopy struct{}

func (*noCopy) Lock() {}

// SetRekeyCallback installs a one-shot notification fired when the outbound
// packet counter reaches ProactiveRekeySequence. Configure it before Seal is
// called concurrently.
func (o *OutboundSA) SetRekeyCallback(fn func()) { o.onRekey = fn }

// SetByteRekeyCallback installs a notification called for each batch that
// brings the bytes sent to mark or past it, or that the byte lifetime refuses,
// until the callback accepts it. Configure it before sealing concurrently.
func (o *OutboundSA) SetByteRekeyCallback(mark uint64, fn func() bool) {
	o.byteMark, o.onByteRekey = mark, fn
}

// InboundSA decrypts packets sent to this client's SPI. Authentication checks
// the replay window before AEAD work. Committing checks it again atomically
// with advancing the window. AEAD always runs outside the replay mutex.
type InboundSA struct {
	aead   cipher.AEAD
	params aeadParams
	salt   []byte
	spi    uint32

	mu          sync.Mutex
	byteLimit   uint64
	byteMark    uint64
	bytes       uint64 // guarded by mu
	byteRekey   bool
	onByteRekey func() bool
	onByteSpent func()
	// sequenceRekey is set once onSequenceRekey accepted an ask, guarded by mu
	sequenceRekey   bool
	onSequenceRekey func() bool
	// sequenceSpent is set once onSequenceSpent ran, guarded by mu
	sequenceSpent   bool
	onSequenceSpent func()
	window          replayWindow
}

// SetByteRekeyCallback installs a notification called for each authenticated
// packet that brings the bytes received to mark or past it, or that the byte
// lifetime refuses, until the callback accepts it. It runs with the replay
// mutex held, so it must not block. Configure it before authenticating
// concurrently.
func (in *InboundSA) SetByteRekeyCallback(mark uint64, fn func() bool) {
	in.byteMark, in.onByteRekey = mark, fn
}

// SetByteSpentCallback installs a notification called for each authenticated
// packet the byte lifetime refuses. It runs with the replay mutex held, so it
// must not block. Configure it before authenticating concurrently.
func (in *InboundSA) SetByteSpentCallback(fn func()) { in.onByteSpent = fn }

// SetSequenceRekeyCallback installs a notification called for each packet
// committed at or past ProactiveRekeySequence until the callback accepts it.
// It runs with the replay mutex held, so it must not block. Configure it
// before authenticating concurrently.
func (in *InboundSA) SetSequenceRekeyCallback(fn func() bool) { in.onSequenceRekey = fn }

// SetSequenceSpentCallback installs a notification called once, for the first
// packet committed with sequence number 2^32-1, the last a non-ESN SA holds,
// also where a zero replay window lets a copy of that packet commit again. It
// runs with the replay mutex held, so it must not block. Configure it before
// authenticating concurrently.
func (in *InboundSA) SetSequenceSpentCallback(fn func()) { in.onSequenceSpent = fn }

// AuthenticatedPacket carries an authentication result until its replay check
// is committed. Receive workers authenticate in parallel, then the ordered
// emitter calls CommitBatch and Plaintext. Its zero value cannot be accepted.
// Each result belongs to one worker or emitter at a time.
type AuthenticatedPacket struct {
	sa         *InboundSA
	seq        uint32
	committed  bool
	nextHeader byte
	plain      []byte
	// datagram is the packet decrypted in place, plain a view of it behind its ESP header and IV
	datagram []byte
	Err      error
}

// InboundOption configures inbound ESP processing.
type InboundOption func(*InboundSA)

// WithReplayWindow sets the anti-replay window, clamped to MaxReplayWindow. A
// zero value disables replay checking, matching strongSwan's
// replay_window = 0 behavior.
func WithReplayWindow(window uint32) InboundOption {
	return func(in *InboundSA) { in.window = newReplayWindow(min(window, MaxReplayWindow)) }
}

func NewOutbound(child ChildSA) (*OutboundSA, error) {
	aead, params, err := newESPAEAD(child.EncrID, child.EncrKeyBits, child.OutboundKey)
	if err != nil {
		return nil, err
	}
	return &OutboundSA{
		aead: aead, params: params,
		salt:      child.OutboundKey[params.keyLen:],
		byteLimit: child.ByteLimit,
		spi:       child.RemoteSPI,
		serial:    child.Serial,
	}, nil
}

// Serial is the serial of the Child SA the outbound SA was made from
func (o *OutboundSA) Serial() uint64 { return o.serial }

func NewInbound(child ChildSA, options ...InboundOption) (*InboundSA, error) {
	aead, params, err := newESPAEAD(child.EncrID, child.EncrKeyBits, child.InboundKey)
	if err != nil {
		return nil, err
	}
	in := &InboundSA{
		aead: aead, params: params,
		salt:      child.InboundKey[params.keyLen:],
		spi:       child.LocalSPI,
		window:    newReplayWindow(DefaultReplayWindow),
		byteLimit: child.ByteLimit,
	}
	for _, option := range options {
		option(in)
	}
	return in, nil
}

// Seal wraps one tunnel-mode IP packet (nextHeader identifies its version,
// NextHeaderIPv4/IPv6) into a full ESP packet ready for UDP encapsulation,
// sealing a range of one sequence number as a batch. The data plane
// reserves larger ranges so whole TUN batches can encrypt concurrently without
// allocating their ESP sequence numbers in scheduler-dependent order.
func (o *OutboundSA) Seal(innerIPPacket []byte, nextHeader byte) ([]byte, error) {
	first, _, err := o.reserveSequenceNumbers(1)
	if err != nil {
		return nil, err
	}
	total := o.sealedLen(len(innerIPPacket))
	if err := o.countBytes(uint64(total)); err != nil {
		return nil, err
	}
	storage := make([]byte, 0, total+o.aead.NonceSize())
	return o.appendSealed(storage, storage[total:cap(storage)], innerIPPacket, nextHeader, first), nil
}

// ReserveSequenceRange atomically reserves count consecutive ESP sequence
// numbers. Reserving is cheap and may be serialized with packet intake, while the
// returned range performs the expensive AEAD operations later and in parallel
// with other ranges.
func (o *OutboundSA) ReserveSequenceRange(count int) (*SequenceRange, error) {
	if o.byteLimit != 0 && o.bytes.Load() >= o.byteLimit {
		o.askByteRekey()
		return nil, ErrByteLimit
	}
	first, end, err := o.reserveSequenceNumbers(count)
	if err != nil {
		return nil, err
	}
	r := &SequenceRange{sa: o, end: end}
	r.state = r
	r.next.Store(first)
	return r, nil
}

func (o *OutboundSA) reserveSequenceNumbers(count int) (uint64, uint64, error) {
	if count <= 0 {
		return 0, 0, fmt.Errorf("esp: sequence range must contain at least one packet")
	}
	n := uint64(count)
	// The 64 bit counter behind the space must never wrap, or the numbers it
	// handed out would be handed out again. A count larger than the 2^32-1
	// numbers an SA holds is refused before the counter moves, and once the
	// counter is past the end, a reservation leaves it where it is and is
	// refused below. Reservers that pass the load together add at most 2^32-1
	// each, and it would take 2^32 of them at once to carry the counter from
	// the end of the space to 2^64.
	if n > 0xffffffff {
		return 0, 0, fmt.Errorf("esp: sequence range of %d packets is larger than the sequence space", count)
	}
	end := o.seq.Load()
	if end <= 0xffffffff {
		end = o.seq.Add(n)
	}
	first := end - n + 1
	// Asked on every reservation past the mark rather than once for the life
	// of the SA, so an ask the callback turns away, as its floor between
	// attempts does one that comes too soon, is made again by the next
	// reservation. ProactiveRekeySequence's margin is sized for a rekey that
	// has already failed, which the session retries on its own delay whatever
	// the asks in between. The callback carries its own one-at-a-time guard
	// and its own floor between attempts, so this costs a compare past the
	// mark and nothing before it.
	//
	// A reservation that is wholly past the end asks too. That SA will never
	// carry another packet, so it is the moment a replacement matters most,
	// and it is the moment an ask conditioned on having a usable number left
	// would fall silent.
	if end >= ProactiveRekeySequence && o.onRekey != nil {
		o.onRekey()
	}
	if end > 0xffffffff {
		// No ESN: do not return even the in-range prefix of a reservation that
		// crosses the boundary. The caller must move the whole batch to a fresh
		// SA rather than partially transmitting it.
		return 0, 0, ErrSequenceExhausted
	}
	return first, end, nil
}

// SealBatchInto consumes the rest of the range and encrypts it into one backing
// allocation. Besides reducing allocator traffic, the adjacent packet slices
// let the UDP transport use GSO without first repacking the ciphertext. reuse
// must be nil, empty, or the complete result of an earlier SealBatchInto call.
// The caller must exclusively own that result: its previous consumer must have
// finished, and the plaintext must not alias it. The returned vector and its
// backing storage replace reuse, including when a larger batch requires growth.
func (r *SequenceRange) SealBatchInto(innerIPPackets [][]byte, nextHeaders []byte, reuse [][]byte) ([][]byte, error) {
	if r == nil || r.sa == nil || r.state == nil || len(innerIPPackets) != len(nextHeaders) {
		return nil, fmt.Errorf("esp: invalid sequence batch")
	}
	n := uint64(len(innerIPPackets))
	// Each addition is bounded by the sequence space, and failed claims
	// restore or clamp the counter before another attempt can wrap it.
	if n > 0xffffffff {
		return nil, fmt.Errorf("esp: sequence batch has %d packets, maximum is %d", n, uint64(0xffffffff))
	}
	after := r.state.next.Add(n)
	start := after - n
	remaining := uint64(0)
	if start <= r.state.end {
		remaining = r.state.end - start + 1
	}
	if start > r.state.end || n != remaining {
		// A rejected batch must not consume numbers when no other copy has
		// advanced the range. Beyond the end, pin it there so repeated
		// refusals cannot eventually wrap the counter back into the range.
		if n != 0 {
			r.state.next.CompareAndSwap(after, start)
			for current := r.state.next.Load(); current > r.state.end+1; current = r.state.next.Load() {
				r.state.next.CompareAndSwap(current, r.state.end+1)
			}
		}
		return nil, fmt.Errorf("esp: sequence batch has %d packets, range has %d", n, remaining)
	}
	total := 0
	for _, packet := range innerIPPackets {
		total += r.sa.sealedLen(len(packet))
	}
	if err := r.sa.countBytes(uint64(total)); err != nil {
		return nil, err
	}
	nonceLen := r.sa.aead.NonceSize()
	var storage []byte
	if len(reuse) != 0 {
		storage = reuse[0][:0]
	}
	if cap(storage) < total+nonceLen {
		storage = make([]byte, 0, total+nonceLen)
	}
	// Keep the escaping nonce after the packets, so the first packet retains
	// the allocation's full capacity when this batch is recycled.
	nonce := storage[total : total+nonceLen]
	sealed := reuse
	if cap(sealed) < len(innerIPPackets) {
		sealed = make([][]byte, len(innerIPPackets))
	} else {
		sealed = sealed[:len(innerIPPackets)]
	}
	if len(reuse) > len(sealed) {
		clear(reuse[len(sealed):])
	}
	for i, packet := range innerIPPackets {
		offset := len(storage)
		storage = r.sa.appendSealed(storage, nonce, packet, nextHeaders[i], start+uint64(i))
		sealed[i] = storage[offset:]
	}
	return sealed, nil
}

func (o *OutboundSA) sealedLen(innerLen int) int {
	const trailerLen = 2 // pad length + next header octets
	padLen := (4 - (innerLen+trailerLen)%4) % 4
	return headerLen + o.params.IVLen + innerLen + padLen + trailerLen + o.params.ICVLen
}

// Inner is the largest inner packet one ESP-in-UDP datagram carries on a path whose MTU is wire
// under an outer IP header of header bytes, 20 for IPv4 and 40 for IPv6
// every suite here takes an 8 byte IV and a 16 byte ICV, RFC 4106 and RFC 7634
// and pads the plaintext with its two trailer octets to a multiple of 4, as sealedLen does
// a result under zero is a path no packet fits
func Inner(wire, header int) int {
	const udpHeaderLen, ivLen, icvLen, trailerLen = 8, 8, 16, 2
	room := wire - header - udpHeaderLen - headerLen - ivLen - icvLen
	return room - room%4 - trailerLen
}

func (o *OutboundSA) appendSealed(dst, nonce, innerIPPacket []byte, nextHeader byte, seq uint64) []byte {
	const trailerLen = 2 // pad length + next header octets
	total := len(innerIPPacket) + trailerLen
	padLen := (4 - total%4) % 4

	framingLen := headerLen + o.params.IVLen
	plainLen := len(innerIPPacket) + padLen + trailerLen
	packetLen := framingLen + plainLen + o.params.ICVLen
	start := len(dst)
	// Callers reserve the complete output capacity before encrypting. Extending
	// the slice avoids a temporary zero buffer under race instrumentation.
	dst = dst[:start+packetLen]
	out := dst[start : start+framingLen+plainLen]
	binary.BigEndian.PutUint32(out[0:4], o.spi)
	binary.BigEndian.PutUint32(out[4:8], uint32(seq))
	binary.BigEndian.PutUint64(out[8:framingLen], seq) // unique per packet, monotonic

	plain := out[framingLen:]
	copy(plain, innerIPPacket)
	for i := 1; i <= padLen; i++ {
		plain[len(innerIPPacket)+i-1] = byte(i)
	}
	plain[len(plain)-2] = byte(padLen)
	plain[len(plain)-1] = nextHeader

	copy(nonce, o.salt)
	copy(nonce[len(o.salt):], out[headerLen:framingLen])
	aad := out[:headerLen]
	sealed := o.aead.Seal(out[:framingLen], nonce, plain, aad)
	return dst[:start+len(sealed)]
}
