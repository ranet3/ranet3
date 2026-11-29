// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"os"
	"os/exec"
	"sync/atomic"
	"testing"
)

type spiCollisionReader struct {
	io.Reader
	draws atomic.Uint32
}

func (r *spiCollisionReader) Read(b []byte) (int, error) {
	if len(b) != 8 {
		return r.Reader.Read(b)
	}
	if r.draws.Add(1) <= 2 {
		binary.BigEndian.PutUint64(b, 41)
	} else {
		binary.BigEndian.PutUint64(b, 42)
	}
	return len(b), nil
}

// RFC 7296 section 2.6 requires locally chosen SPIs to differ across concurrent IKE SAs
func TestResponderRedrawsDuplicateLocalIKESPI(t *testing.T) {
	if os.Getenv("RANET3_SPI_COLLISION_SUBPROCESS") != "1" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestResponderRedrawsDuplicateLocalIKESPI$", "-test.count=1")
		cmd.Env = append(os.Environ(), "RANET3_SPI_COLLISION_SUBPROCESS=1")
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("isolated SPI collision test: %v\n%s", err, output)
		}
		return
	}
	h := newResponderHarness(t, nil)
	original := rand.Reader
	reader := &spiCollisionReader{Reader: original}
	rand.Reader = reader
	t.Cleanup(func() {
		h.cancel()
		<-h.done
		rand.Reader = original
	})
	answer := func(spiI uint64) uint64 {
		t.Helper()
		mux, err := h.initiator.NewMux(net.ParseIP("127.0.0.1"), h.remotePort)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { mux.Close() })
		if err := mux.RegisterIKE(spiI); err != nil {
			t.Fatal(err)
		}
		raw := statelessAnswer(t, mux, encodeTestSAInit(t, spiI, bytes.Repeat([]byte{1}, 32), ikeProposal(), nil), "IKE_SA_INIT did not answer")
		msg, err := DecodeMessage(raw)
		if err != nil {
			t.Fatal(err)
		}
		if !msg.Header.IsResponse() || msg.find(PayloadSA) == nil {
			t.Fatalf("IKE_SA_INIT did not select an SA: %v", msg.Payloads)
		}
		return msg.Header.SPIResponder
	}
	if got := answer(101); got != 41 {
		t.Fatalf("first responder SPI = %d, want 41", got)
	}
	if got := reader.draws.Load(); got != 1 {
		t.Fatalf("first response used %d SPI draws, want 1", got)
	}
	if got := answer(102); got != 42 {
		t.Fatalf("colliding responder SPI = %d, want 42", got)
	}
	if got := reader.draws.Load(); got != 3 {
		t.Errorf("two responses used %d SPI draws, want 3", got)
	}
}
