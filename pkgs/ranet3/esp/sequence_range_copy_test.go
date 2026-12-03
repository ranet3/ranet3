// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package esp

import (
	"encoding/binary"
	"reflect"
	"sync"
	"testing"
)

func TestSequenceRangeCopyCannotReuse(t *testing.T) {
	for _, order := range []string{"original", "copy", "concurrent"} {
		t.Run(order, func(t *testing.T) {
			out, err := NewOutbound(testChild(t))
			if err != nil {
				t.Fatal(err)
			}
			original, err := out.ReserveSequenceRange(1)
			if err != nil {
				t.Fatal(err)
			}
			// Use reflection to exercise an accidental value copy without making go vet accept it.
			copied := new(SequenceRange)
			reflect.ValueOf(copied).Elem().Set(reflect.ValueOf(original).Elem())
			ranges := [2]*SequenceRange{original, copied}
			if order == "copy" {
				ranges = [2]*SequenceRange{copied, original}
			}
			var results [2]struct {
				packet []byte
				err    error
			}
			seal := func(i int) {
				sealed, err := ranges[i].SealBatchInto([][]byte{[]byte{byte(i)}}, []byte{NextHeaderIPv4}, nil)
				results[i].err = err
				if err == nil {
					results[i].packet = sealed[0]
				}
			}
			if order == "concurrent" {
				var wg sync.WaitGroup
				for i := range ranges {
					wg.Go(func() { seal(i) })
				}
				wg.Wait()
			} else {
				seal(0)
				seal(1)
			}
			var successes int
			for _, result := range results {
				if result.err != nil {
					continue
				}
				successes++
				if seq, iv := binary.BigEndian.Uint32(result.packet[4:8]), binary.BigEndian.Uint64(result.packet[8:16]); seq != 1 || iv != 1 {
					t.Fatalf("sealed sequence %d and IV %d, want 1", seq, iv)
				}
			}
			if successes != 1 {
				t.Fatalf("copied range sealed %d packets with one reserved sequence, want 1", successes)
			}
		})
	}
}

func TestSequenceRangeRejectsEmptyBatchAfterExhaustion(t *testing.T) {
	out, err := NewOutbound(testChild(t))
	if err != nil {
		t.Fatal(err)
	}
	r, err := out.ReserveSequenceRange(1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.SealBatchInto([][]byte{nil}, []byte{NextHeaderIPv4}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := r.SealBatchInto(nil, nil, nil); err == nil {
		t.Fatal("empty batch on exhausted range succeeded")
	}

	for range 128 {
		if _, err := r.SealBatchInto([][]byte{nil}, []byte{NextHeaderIPv4}, nil); err == nil {
			t.Fatal("exhausted range reused a sequence number")
		}
	}
}

func TestSequenceRangeRejectedSizeKeepsReservation(t *testing.T) {
	out, err := NewOutbound(testChild(t))
	if err != nil {
		t.Fatal(err)
	}
	r, err := out.ReserveSequenceRange(2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.SealBatchInto([][]byte{nil}, []byte{NextHeaderIPv4}, nil); err == nil {
		t.Fatal("undersized batch succeeded")
	}
	if _, err := r.SealBatchInto(make([][]byte, 3), make([]byte, 3), nil); err == nil {
		t.Fatal("oversized batch succeeded")
	}
	sealed, err := r.SealBatchInto(make([][]byte, 2), []byte{NextHeaderIPv4, NextHeaderIPv4}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i, packet := range sealed {
		if got := binary.BigEndian.Uint32(packet[4:8]); got != uint32(i+1) {
			t.Fatalf("packet %d sequence = %d, want %d", i, got, i+1)
		}
	}
}
