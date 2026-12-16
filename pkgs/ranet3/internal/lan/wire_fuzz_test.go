// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package lan

import (
	"bytes"
	"crypto/ed25519"
	"slices"
	"testing"
)

func FuzzDecode(f *testing.F) {
	const signature = DatagramSize - ed25519.SignatureSize
	key := lanKey(2)
	query, err := Sign(Message{Kind: Query, Port: 4500, Time: lanNow.Unix(), Tag: [16]byte{1}, Source: lanSource}, key)
	if err != nil {
		f.Fatal(err)
	}
	answer, err := Sign(Message{Kind: Answer, Port: 4500, Time: lanNow.Unix(), Source: lanSource, AnswerTo: lanOwn}, key)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(query[:])
	f.Add(answer[:])
	f.Add(query[:DatagramSize-1])

	f.Fuzz(func(t *testing.T, datagram []byte) {
		datagram = slices.Clip(datagram)
		message, err := Decode(datagram)
		if err != nil {
			if message != (Message{}) {
				t.Fatal("rejected datagram retained a result")
			}
			return
		}
		again, err := Sign(message, key)
		if err != nil {
			t.Fatalf("decoded message did not encode: %v", err)
		}
		if !bytes.Equal(again[:signature], datagram[:signature]) {
			t.Fatalf("datagram %x encodes to %x", datagram[:signature], again[:signature])
		}
	})
}
