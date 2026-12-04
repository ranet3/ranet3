// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package esp

import (
	"errors"
	"testing"

	"hegel.dev/go/hegel"

	"ranet3.com/pkgs/ranet3/internal/pbt"
)

func TestByteLifetimeNeverSealsBeyondItsWireBudget(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		limit := uint64(hegel.Draw(ht, hegel.Integers(1, 4096)))
		child := ChildSA{EncrID: ENCRAESGCM16, EncrKeyBits: 128, RemoteSPI: 7,
			OutboundKey: make([]byte, 20), ByteLimit: limit}
		out, err := NewOutbound(child)
		if err != nil {
			ht.Fatal(err)
		}
		var used uint64
		for i := range 8 {
			size := hegel.Draw(ht, hegel.Integers(0, 512))
			plain := make([]byte, size)
			cost := uint64(32 + ((size + 2 + 3) &^ 3))
			var packet []byte
			if i%2 == 0 {
				packet, err = out.Seal(plain, NextHeaderIPv4)
			} else {
				var r *SequenceRange
				r, err = out.ReserveSequenceRange(1)
				if err == nil {
					var packets [][]byte
					packets, err = r.SealBatchInto([][]byte{plain}, []byte{NextHeaderIPv4}, nil)
					if err == nil {
						packet = packets[0]
					}
				}
			}
			if used+cost > limit {
				if !errors.Is(err, ErrByteLimit) || len(packet) != 0 {
					ht.Fatalf("packet of %d bytes was not refused at %d/%d: %v", cost, used, limit, err)
				}
			} else {
				if err != nil || uint64(len(packet)) != cost {
					ht.Fatalf("packet cost %d at %d/%d returned %d bytes and %v", cost, used, limit, len(packet), err)
				}
				used += cost
			}
			if out.bytes.Load() != used {
				ht.Fatalf("byte counter = %d, want %d", out.bytes.Load(), used)
			}
		}
	})
}
