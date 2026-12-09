// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package esp

import (
	"encoding/binary"
	"errors"
	"testing"
)

// refusalWindow is the replay window of the SA the refusal test opens, narrow so a packet falls behind it within a few packets
const refusalWindow = 32

// refusalChecks is every sentinel a refused inbound packet's error matches
var refusalChecks = []error{ErrShort, ErrSequenceZero, ErrTooOld, ErrReplayed, ErrAuthentication, ErrTrailer, ErrByteLimit}

// sealPlaintext seals plain whole as the plaintext of a packet with seq, so the packet's trailer is whatever plain ends in
func sealPlaintext(o *OutboundSA, plain []byte, seq uint32) []byte {
	framing := headerLen + o.params.IVLen
	out := make([]byte, framing, framing+len(plain)+o.params.ICVLen)
	binary.BigEndian.PutUint32(out[:4], o.spi)
	binary.BigEndian.PutUint32(out[4:headerLen], seq)
	binary.BigEndian.PutUint64(out[headerLen:framing], uint64(seq))
	nonce := make([]byte, o.aead.NonceSize())
	copy(nonce, o.salt)
	copy(nonce[len(o.salt):], out[headerLen:framing])
	return o.aead.Seal(out, nonce, plain, out[:headerLen])
}

// each check that refuses an inbound packet, before AEAD, at it or at the commit, leaves an error that matches its own sentinel and no other
// and the result's Header names the SPI and sequence number the packet carried
func TestRefusedPacketsCarryTheirCheckAndHeader(t *testing.T) {
	child := testChild(t)
	out, err := NewOutbound(child)
	if err != nil {
		t.Fatal(err)
	}
	in, err := NewInbound(ChildSA{EncrID: child.EncrID, EncrKeyBits: child.EncrKeyBits, LocalSPI: child.RemoteSPI, InboundKey: child.OutboundKey},
		WithReplayWindow(refusalWindow))
	if err != nil {
		t.Fatal(err)
	}
	// two octets of payload, no padding, a Pad Length of 0 and a Next Header, four octets as RFC 4303 section 2.4 aligns them
	seal := func(seq uint32) []byte { return sealPlaintext(out, []byte{1, 2, 0, NextHeaderIPv4}, seq) }
	receive := func(datagrams ...[]byte) []AuthenticatedPacket {
		results := in.AuthenticateBatchInPlace(datagrams, nil)
		CommitBatch(results)
		return results
	}
	refused := func(name string, result AuthenticatedPacket, want error, seq uint32) {
		t.Helper()
		if _, _, err := result.Plaintext(); err == nil {
			t.Fatalf("%s: the packet opened", name)
		}
		for _, check := range refusalChecks {
			if got := errors.Is(result.Err, check); got != (check == want) {
				t.Errorf("%s: its error %q matching %q is %v", name, result.Err, check, got)
			}
		}
		if spi, got := result.Header(); spi != child.RemoteSPI || got != seq {
			t.Errorf("%s: the header reads SPI %08x and sequence number %d, want %08x and %d", name, spi, got, child.RemoteSPI, seq)
		}
	}

	for _, result := range receive(seal(1), seal(2), seal(refusalWindow+3)) {
		if _, _, err := result.Plaintext(); err != nil {
			t.Fatalf("a packet in order was refused: %v", err)
		}
	}
	refused("a repeat", receive(seal(refusalWindow + 3))[0], ErrReplayed, refusalWindow+3)
	refused("a packet behind the window", receive(seal(3))[0], ErrTooOld, 3)
	refused("sequence number 0", receive(seal(0))[0], ErrSequenceZero, 0)
	short := seal(refusalWindow + 4)[:headerLen+1]
	refused("a packet shorter than its IV and ICV", receive(short)[0], ErrShort, refusalWindow+4)
	forged := seal(refusalWindow + 5)
	forged[len(forged)-1] ^= 1
	refused("a forged packet", receive(forged)[0], ErrAuthentication, refusalWindow+5)
	misaligned := sealPlaintext(out, []byte{1, 0, NextHeaderIPv4}, refusalWindow+6)
	refused("a packet whose plaintext is not aligned", receive(misaligned)[0], ErrTrailer, refusalWindow+6)
	// both copies pass the window before either commits, so the commit refuses the second
	twice := seal(refusalWindow + 7)
	results := receive(twice, append([]byte(nil), twice...))
	if _, _, err := results[0].Plaintext(); err != nil {
		t.Fatalf("the first copy was refused: %v", err)
	}
	refused("a repeat in the batch of the first copy", results[1], ErrReplayed, refusalWindow+7)
	refused("a plaintext too short for its Pad Length and Next Header", receive(sealPlaintext(out, nil, refusalWindow+9))[0], ErrTrailer, refusalWindow+9)
	refused("a Pad Length past the plaintext", receive(sealPlaintext(out, []byte{0, 0, 9, NextHeaderIPv4}, refusalWindow+10))[0], ErrTrailer, refusalWindow+10)
	refused("padding out of sequence", receive(sealPlaintext(out, []byte{1, 7, 1, NextHeaderIPv4}, refusalWindow+11))[0], ErrTrailer, refusalWindow+11)

	unmatched := errors.New("no SA under this SPI")
	result := Refused(seal(refusalWindow+8), unmatched)
	batch := []AuthenticatedPacket{result}
	CommitBatch(batch)
	if _, _, err := batch[0].Frame(0); !errors.Is(err, unmatched) {
		t.Errorf("a refused datagram's frame came with %v, want %v", err, unmatched)
	}
	refused("a datagram no SA took", batch[0], nil, refusalWindow+8)
	if spi, seq := (&AuthenticatedPacket{}).Header(); spi != 0 || seq != 0 {
		t.Errorf("a result with no datagram reads SPI %08x and sequence number %d, want 0 and 0", spi, seq)
	}
}

// a forged packet, which needs an SPI and a sequence number ahead of the window but no key, fails authentication
// without an allocation of its own, so a flood of them costs the workers no more allocations than one does
func TestForgedPacketsCostNoAllocationOfTheirOwn(t *testing.T) {
	child := testChild(t)
	out, err := NewOutbound(child)
	if err != nil {
		t.Fatal(err)
	}
	in, err := NewInbound(ChildSA{EncrID: child.EncrID, EncrKeyBits: child.EncrKeyBits, LocalSPI: child.RemoteSPI, InboundKey: child.OutboundKey},
		WithReplayWindow(refusalWindow))
	if err != nil {
		t.Fatal(err)
	}
	forged := func(count int) [][]byte {
		datagrams := make([][]byte, count)
		for i := range datagrams {
			datagrams[i] = sealPlaintext(out, []byte{1, 2, 0, NextHeaderIPv4}, uint32(i+1))
			datagrams[i][len(datagrams[i])-1] ^= 1
		}
		return datagrams
	}
	results := make([]AuthenticatedPacket, 0, 16)
	// nothing commits, so the window takes every forged packet again, and an open that failed leaves one that fails again
	allocations := func(datagrams [][]byte) float64 {
		return testing.AllocsPerRun(100, func() { results = in.AuthenticateBatchInPlace(datagrams, results[:0]) })
	}
	one, many := allocations(forged(1)), allocations(forged(16))
	for _, result := range results {
		if !errors.Is(result.Err, ErrAuthentication) {
			t.Fatalf("a forged packet was refused with %v, want %v", result.Err, ErrAuthentication)
		}
	}
	if many != one {
		t.Errorf("16 forged packets allocated %.1f times and 1 forged packet %.1f times, want the same", many, one)
	}
}
