// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package lan

import (
	"crypto/ed25519"
	"net/netip"
	"testing"

	"hegel.dev/go/hegel"

	"ranet3.com/pkgs/ranet3/internal/pbt"
)

func TestDatagramMutationProperty(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		self, peer := lanWires(t)
		kind := Query
		answer := netip.Addr{}
		if hegel.Draw(ht, pbt.Spanning(0, 1)) == 1 {
			kind, answer = Answer, lanOwn
		}
		packet, err := peer.Send(kind, 4500, lanSource, answer, lanNow)
		if err != nil {
			ht.Fatal(err)
		}
		position := hegel.Draw(ht, pbt.Spanning(0, DatagramSize-1))
		packet[position] ^= 1
		if v := self.Receive(lanNow, lanArrival(), packet[:]); v.Reason == Accepted || v.Reason == Limited {
			ht.Fatalf("changed octet %d passed or was rate limited with kind %d: %+v", position, kind, v)
		}
	})
}

func TestCacheExactDatagramProperty(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		self, peer := lanWires(t)
		packet, err := peer.Send(Answer, 4500, lanSource, lanOwn, lanNow)
		if err != nil {
			ht.Fatal(err)
		}
		var checks int
		self.verifySignature = func(key ed25519.PublicKey, text, sig []byte) bool {
			checks++
			return ed25519.Verify(key, text, sig)
		}
		if v := self.Receive(lanNow, lanArrival(), packet[:]); v.Reason != Accepted {
			ht.Fatal(v)
		}
		if v := self.Receive(lanNow, lanArrival(), packet[:]); !v.Duplicate || checks != 1 {
			ht.Fatalf("exact cache failed: %+v, %d", v, checks)
		}
		switch hegel.Draw(ht, pbt.Spanning(0, 3)) {
		case 0:
			packet, err = peer.Send(Query, 4500, lanSource, netip.Addr{}, lanNow)
		case 1:
			packet, err = peer.Send(Answer, 4501, lanSource, lanOwn, lanNow)
		case 2:
			packet, err = peer.Send(Answer, 4500, lanSource, netip.MustParseAddr("192.0.2.12"), lanNow)
		case 3:
			position := hegel.Draw(ht, pbt.Spanning(64, DatagramSize-1))
			packet[position] ^= 1
		}
		if err != nil {
			ht.Fatal(err)
		}
		self.Receive(lanNow, lanArrival(), packet[:])
		if checks != 2 {
			ht.Fatalf("changed datagram used cache: %d", checks)
		}
	})
}

func TestSignDecodeRoundTripProperty(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		m := Message{
			Kind:   Query,
			Port:   uint16(hegel.Draw(ht, pbt.Spanning(1, 65535))),
			Time:   int64(hegel.Draw(ht, pbt.Spanning(0, 1200000))) - 600000,
			Source: netip.AddrFrom4([4]byte{192, 0, 2, byte(hegel.Draw(ht, pbt.Spanning(1, 254)))}),
		}
		m.Tag[0] = byte(hegel.Draw(ht, pbt.Spanning(0, 255)))
		if hegel.Draw(ht, pbt.Spanning(0, 1)) == 1 {
			m.Kind, m.AnswerTo = Answer, lanOwn
		}
		packet, err := Sign(m, lanKey(2))
		if err != nil {
			ht.Fatal(err)
		}
		got, err := Decode(packet[:])
		if err != nil || got != m {
			ht.Fatalf("round trip %+v became %+v: %v", m, got, err)
		}
		s := signed(packet[:64])
		if !ed25519.Verify(lanKey(2).Public().(ed25519.PublicKey), s[:], packet[64:]) {
			ht.Fatal("round trip failed signature verification")
		}
	})
}
