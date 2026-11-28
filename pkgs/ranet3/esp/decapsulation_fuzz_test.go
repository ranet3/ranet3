// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package esp

import (
	"bytes"
	"testing"
)

func FuzzDecapsulation(f *testing.F) {
	f.Add([]byte{})
	f.Add(make([]byte, headerLen-1))
	f.Add([]byte{1, 2, 3, 4})
	f.Add([]byte("ordinary inner packet"))
	child := ChildSA{EncrID: ENCRAESGCM16, EncrKeyBits: 128, RemoteSPI: 1, LocalSPI: 1, OutboundKey: make([]byte, 20)}
	out, err := NewOutbound(child)
	if err != nil {
		f.Fatal(err)
	}
	packet, err := out.Seal([]byte("inner"), NextHeaderIPv4)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(packet)

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 512 {
			return
		}
		key := make([]byte, 20)
		child := ChildSA{EncrID: ENCRAESGCM16, EncrKeyBits: 128, RemoteSPI: 1, LocalSPI: 1, OutboundKey: key, InboundKey: key}
		out, err := NewOutbound(child)
		if err != nil {
			t.Fatal(err)
		}
		in, err := NewInbound(child)
		if err != nil {
			t.Fatal(err)
		}
		if plain, _, err := in.Open(data); err != nil && plain != nil {
			t.Fatal("rejected datagram yielded plaintext")
		}
		in, err = NewInbound(child)
		if err != nil {
			t.Fatal(err)
		}
		packet, err := out.Seal(data, NextHeaderIPv4)
		if err != nil {
			t.Fatal(err)
		}
		bad := bytes.Clone(packet)
		bad[len(bad)-1] ^= 1
		if plain, _, err := in.Open(bad); err == nil || plain != nil {
			t.Fatal("modified ciphertext authenticated")
		}
		got, next, err := in.Open(packet)
		if err != nil || next != NextHeaderIPv4 || !bytes.Equal(got, data) {
			t.Fatalf("sealed packet failed to decapsulate: %v", err)
		}
		if plain, _, err := in.Open(packet); err == nil || plain != nil {
			t.Fatal("replayed packet yielded plaintext")
		}
	})
}
