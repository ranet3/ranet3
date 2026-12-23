// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package esp

import (
	"errors"
	"sync/atomic"
	"testing"
)

func TestByteLifetimeRefusesBothSendPathsBeforeSealing(t *testing.T) {
	for _, batch := range []bool{false, true} {
		t.Run(map[bool]string{false: "single", true: "batch"}[batch], func(t *testing.T) {
			child := testChild(t)
			child.ByteLimit = 72
			out, err := NewOutbound(child)
			if err != nil {
				t.Fatal(err)
			}
			var asks atomic.Int32
			out.SetByteRekeyCallback(72, func() bool {
				asks.Add(1)
				return true
			})
			seal := func(count int) error {
				if !batch {
					_, err := out.Seal(nil, NextHeaderIPv4)
					return err
				}
				r, err := out.ReserveSequenceRange(count)
				if err != nil {
					return err
				}
				plain := make([][]byte, count)
				headers := make([]byte, count)
				for i := range headers {
					headers[i] = NextHeaderIPv4
				}
				_, err = r.SealBatchInto(plain, headers, nil)
				return err
			}
			if got := out.sealedLen(0); got != 36 {
				t.Fatalf("empty ESP packet is %d bytes, want 36", got)
			}
			if err := seal(1); err != nil {
				t.Fatal(err)
			}
			if asks.Load() != 0 {
				t.Fatal("rekey requested before the soft byte limit")
			}
			if err := seal(1); err != nil {
				t.Fatal(err)
			}
			if asks.Load() != 1 {
				t.Fatalf("soft byte limit requested %d rekeys, want one", asks.Load())
			}
			before := out.bytes.Load()
			if err := seal(1); !errors.Is(err, ErrByteLimit) {
				t.Fatalf("past the hard byte limit: %v", err)
			}
			if out.bytes.Load() != before || asks.Load() != 1 {
				t.Fatalf("refusal changed bytes to %d or requested %d rekeys", out.bytes.Load(), asks.Load())
			}
		})
	}
}

func TestByteLifetimeRefusesWholeOversizedBatch(t *testing.T) {
	child := testChild(t)
	child.ByteLimit = 72
	out, err := NewOutbound(child)
	if err != nil {
		t.Fatal(err)
	}
	r, err := out.ReserveSequenceRange(3)
	if err != nil {
		t.Fatal(err)
	}
	if sealed, err := r.SealBatchInto([][]byte{nil, nil, nil}, []byte{NextHeaderIPv4, NextHeaderIPv4, NextHeaderIPv4}, nil); !errors.Is(err, ErrByteLimit) || len(sealed) != 0 {
		t.Fatalf("oversized batch returned %d packets and %v", len(sealed), err)
	}
	if out.bytes.Load() != 0 {
		t.Fatalf("refused batch charged %d bytes", out.bytes.Load())
	}
	if _, err := out.Seal(nil, NextHeaderIPv4); err != nil {
		t.Fatalf("a packet that still fits was refused: %v", err)
	}
}

func TestInboundByteLifetimeCountsOnlyAcceptedPackets(t *testing.T) {
	child := testChild(t)
	child.LocalSPI = child.RemoteSPI
	child.ByteLimit = 72
	unlimited := child
	unlimited.ByteLimit = 0
	out, err := NewOutbound(unlimited)
	if err != nil {
		t.Fatal(err)
	}
	in, err := NewInbound(child)
	if err != nil {
		t.Fatal(err)
	}
	var asks atomic.Int32
	in.SetByteRekeyCallback(72, func() bool {
		asks.Add(1)
		return true
	})
	for i := range 3 {
		packet, err := out.Seal(nil, NextHeaderIPv4)
		if err != nil {
			t.Fatal(err)
		}
		_, _, err = in.Open(packet)
		if i == 2 && !errors.Is(err, ErrByteLimit) {
			t.Fatalf("inbound packet past byte limit: %v", err)
		}
		if i < 2 && err != nil {
			t.Fatal(err)
		}
		if asks.Load() != 1 && i >= 1 {
			t.Fatalf("inbound byte lifetime requested %d rekeys after packet %d, want one", asks.Load(), i)
		}
	}
	if in.bytes != child.ByteLimit {
		t.Fatalf("inbound counted %d bytes, want %d", in.bytes, child.ByteLimit)
	}
}
