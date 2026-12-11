// SPDX-FileCopyrightText: 2026 Nick Cao
// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: MIT AND FSL-1.1-ALv2

package esp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
)

var (
	errUnauthenticated = errors.New("esp: packet was not authenticated")
	errUncommitted     = errors.New("esp: packet replay check was not committed")
	errCommitted       = errors.New("esp: packet was already committed")
)

var (
	// ErrShort is a packet too short for the ESP header, IV and ICV of its SA
	ErrShort = errors.New("esp: packet too short")
	// ErrAuthentication is a packet whose ICV does not verify under its SA's key
	ErrAuthentication = errors.New("esp: authentication failed")
	// ErrTrailer is an authenticated packet whose padding, pad length or alignment no conforming sender produces
	ErrTrailer = errors.New("esp: invalid trailer")
)

func (in *InboundSA) checkHeader(pkt []byte) (uint32, error) {
	if len(pkt) < headerLen+in.params.IVLen+in.params.ICVLen {
		return 0, ErrShort
	}
	if spi := binary.BigEndian.Uint32(pkt[:4]); spi != in.spi {
		return 0, fmt.Errorf("esp: SPI mismatch (got %08x, want %08x)", spi, in.spi)
	}
	return binary.BigEndian.Uint32(pkt[4:8]), nil
}

func (in *InboundSA) decrypt(pkt []byte, nonce []byte) ([]byte, error) {
	iv := pkt[headerLen : headerLen+in.params.IVLen]
	ciphertext := pkt[headerLen+in.params.IVLen:]
	copy(nonce, in.salt)
	copy(nonce[len(in.salt):], iv)
	plain, err := in.aead.Open(ciphertext[:0], nonce, ciphertext, pkt[:headerLen])
	if err != nil {
		// the AEAD's error says no more than the sentinel, and wrapping it would allocate for each forged packet, which needs no key
		return nil, ErrAuthentication
	}
	return plain, nil
}

// AuthenticateBatchInPlace appends one result per packet in receive order.
// Results and ciphertext storage belong to the caller and may be reused only
// after their consumer finishes. Errors are recorded per packet. Invalid input
// never advances replay state or prevents other packets from authenticating.
func (in *InboundSA) AuthenticateBatchInPlace(packets [][]byte, results []AuthenticatedPacket) []AuthenticatedPacket {
	start := len(results)
	results = slices.Grow(results, len(packets))[:start+len(packets)]
	batch := results[start:]
	in.mu.Lock()
	for i, pkt := range packets {
		seq, err := in.checkHeader(pkt)
		if err == nil {
			err = in.window.check(seq)
		}
		batch[i] = AuthenticatedPacket{sa: in, seq: seq, datagram: pkt, Err: err}
	}
	in.mu.Unlock()
	// cipher.AEAD's interface makes nonce storage escape. One buffer per batch
	// avoids a heap allocation per packet without sharing it between workers.
	var nonce [12]byte
	for i := range batch {
		if batch[i].Err == nil {
			batch[i].plain, batch[i].Err = in.decrypt(packets[i], nonce[:])
		}
	}
	return results
}

// CommitBatch advances replay state in slice order, taking the mutex once per
// consecutive run of packets from the same SA. The slice may span multiple SAs
// during rekey overlap. Authentication failures, duplicates, and invalid ESP
// trailers retain their individual errors. Call Plaintext to read each result.
func CommitBatch(packets []AuthenticatedPacket) {
	for len(packets) > 0 {
		sa := packets[0].sa
		end := 1
		for end < len(packets) && packets[end].sa == sa {
			end++
		}
		if sa != nil {
			sa.mu.Lock()
		}
		for i := range end {
			packets[i].commitLocked()
		}
		if sa != nil {
			sa.mu.Unlock()
		}
		packets = packets[end:]
	}
}

func (p *AuthenticatedPacket) commitLocked() {
	if p.committed {
		p.Err = errCommitted
		return
	}
	p.committed = true
	if p.Err != nil {
		return
	}
	if p.sa == nil {
		p.Err = errUnauthenticated
		return
	}
	if p.Err = p.sa.window.check(p.seq); p.Err != nil {
		return
	}
	// An authenticated malformed trailer still consumes the sequence number.
	p.sa.window.commit(p.seq)
	// the sender spent the number whatever the trailer holds
	if uint64(p.seq) >= ProactiveRekeySequence && !p.sa.sequenceRekey && p.sa.onSequenceRekey != nil {
		p.sa.sequenceRekey = p.sa.onSequenceRekey()
	}
	// once for the SA, since a zero replay window lets a copy of the last packet commit again
	if p.seq == 0xffffffff && !p.sa.sequenceSpent && p.sa.onSequenceSpent != nil {
		p.sa.sequenceSpent = true
		p.sa.onSequenceSpent()
	}
	p.plain, p.nextHeader, p.Err = parseTrailer(p.plain)
	if p.Err == nil && p.sa.byteLimit != 0 {
		n := uint64(len(p.datagram))
		if n > p.sa.byteLimit-p.sa.bytes {
			p.Err = ErrByteLimit
		} else {
			p.sa.bytes += n
		}
		if !p.sa.byteRekey && p.sa.onByteRekey != nil &&
			(p.Err == ErrByteLimit || p.sa.bytes >= p.sa.byteLimit-p.sa.byteLimit/10) {
			p.sa.byteRekey = p.sa.onByteRekey()
		}
		if p.Err == ErrByteLimit && p.sa.onByteSpent != nil {
			p.sa.onByteSpent()
		}
	}
}

func parseTrailer(plain []byte) ([]byte, byte, error) {
	if len(plain) < 2 {
		return nil, 0, fmt.Errorf("%w: plaintext too short", ErrTrailer)
	}
	// RFC 4303 section 2.4 right-aligns the Pad Length and Next Header octets
	// in a four-byte word, so a conformant sender's plaintext is always a
	// multiple of four. Accepting anything else would take a payload whose
	// length no sender should have produced.
	if len(plain)%4 != 0 {
		return nil, 0, fmt.Errorf("%w: plaintext length %d is not four-byte aligned", ErrTrailer, len(plain))
	}
	padLen := int(plain[len(plain)-2])
	nextHeader := plain[len(plain)-1]
	if padLen+2 > len(plain) {
		return nil, 0, fmt.Errorf("%w: invalid padding", ErrTrailer)
	}
	// RFC 4303 section 2.4: "If Padding bytes are needed but the encryption
	// algorithm does not specify the padding contents, then the following
	// default processing MUST be used. The Padding bytes are initialized with
	// a series of (unsigned, 1-byte) integer values. The first padding byte
	// appended to the plaintext is numbered 1, with subsequent padding bytes
	// making up a monotonically increasing sequence: 1, 2, 3, .... When this
	// padding scheme is employed, the receiver SHOULD inspect the Padding
	// field." RFC 4106 specifies no contents for AES-GCM and RFC 7634 none for
	// ChaCha20-Poly1305, which are the two this package has, so a conforming
	// sender MUST put the sequence here, and Linux's esp_output_fill_trailer
	// produces it. Inspected rather than
	// skipped because the bytes are inside the ICV: anything else here is a
	// sender this end does not understand, not an attacker.
	for i, value := range plain[len(plain)-2-padLen : len(plain)-2] {
		if value != byte(i+1) {
			return nil, 0, fmt.Errorf("%w: invalid padding contents", ErrTrailer)
		}
	}
	return plain[:len(plain)-2-padLen], nextHeader, nil
}

// Plaintext returns the packet only after both authentication and replay commit
// succeeded. An uncommitted or failed result never exposes its plaintext.
func (p *AuthenticatedPacket) Plaintext() ([]byte, byte, error) {
	if p == nil || !p.committed {
		return nil, 0, errUncommitted
	}
	if p.Err != nil {
		return nil, 0, p.Err
	}
	return p.plain, p.nextHeader, nil
}

// Header is the SPI and sequence number of the packet's ESP header as its datagram holds them, both 0 for a datagram too short to hold them
// a frame's headroom may cover them, so they read as the packet arrived only until the frame's holder writes there
func (p *AuthenticatedPacket) Header() (spi, seq uint32) {
	if p == nil || len(p.datagram) < headerLen {
		return 0, 0
	}
	return binary.BigEndian.Uint32(p.datagram[:4]), binary.BigEndian.Uint32(p.datagram[4:headerLen])
}

// Refused is the result of a datagram refused with err before any SA took it, one on an SPI with no SA installed among them
// it commits to err and never opens, and its Header reads datagram
func Refused(datagram []byte, err error) AuthenticatedPacket {
	return AuthenticatedPacket{datagram: datagram, Err: err}
}

// Frame is Plaintext with headroom bytes of its datagram in front of it, the tail of the ESP header and IV it was decrypted behind
// a caller that owns the datagram may write into them, and the frame ends where the plaintext does
// it refuses a headroom past the header and IV
func (p *AuthenticatedPacket) Frame(headroom int) ([]byte, byte, error) {
	plain, nextHeader, err := p.Plaintext()
	if err != nil {
		return nil, 0, err
	}
	framing := headerLen + p.sa.params.IVLen
	if headroom < 0 || headroom > framing {
		return nil, 0, fmt.Errorf("esp: a headroom of %d bytes is past the %d of the ESP header and IV", headroom, framing)
	}
	end := framing + len(plain)
	return p.datagram[framing-headroom : end : end], nextHeader, nil
}

// Open authenticates, replay-checks and decrypts one packet through the batch
// path, decrypting a copy so the caller's ciphertext is left as it was.
func (in *InboundSA) Open(pkt []byte) ([]byte, byte, error) {
	results := in.AuthenticateBatchInPlace([][]byte{slices.Clone(pkt)}, nil)
	CommitBatch(results)
	return results[0].Plaintext()
}
