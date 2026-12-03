// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package srv6

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
)

func TestDeclaredPayloadLengthRefusesBytesBeyondThePacket(t *testing.T) {
	oneSegment, err := Encapsulate(innerV6("payload"), addr("3fff:b:0:100::1"), []netip.Addr{addr("3fff:b:0:506::1")})
	if err != nil {
		t.Fatal(err)
	}
	if oneSegment[ipv6HeaderLen+1] != 2 {
		t.Fatal("expected a 24-byte routing header")
	}
	arrived := segmentRouted(t)
	for _, packet := range [][]byte{oneSegment, arrived, steered(t)} {
		binary.BigEndian.PutUint16(packet[4:], 8)
		before := bytes.Clone(packet)
		if _, _, err := Decap(packet); !refusedWith(err, icmpErroneousHeader, payloadLengthInIPv6) {
			t.Errorf("Decap accepted a header beyond declared payload: %v", err)
		}
		if _, err := End(packet); !refusedWith(err, icmpErroneousHeader, payloadLengthInIPv6) {
			t.Errorf("End accepted a header beyond declared payload: %v", err)
		}
		if !bytes.Equal(packet, before) {
			t.Error("a refused packet was mutated")
		}
		if _, _, ok := StepExtension(packet, nextHeaderRouting, ipv6HeaderLen); ok {
			t.Error("StepExtension read an SRH beyond the declared payload")
		}
	}
}

func TestPayloadLengthMismatchIsRefusedInBothDirections(t *testing.T) {
	for _, packet := range [][]byte{segmentRouted(t)[:ipv6HeaderLen+8], append(segmentRouted(t), 0)} {
		if _, err := End(packet); !refusedWith(err, icmpErroneousHeader, payloadLengthInIPv6) {
			t.Errorf("End accepted a mismatched length: %v", err)
		}
		if _, _, err := Decap(packet); !refusedWith(err, icmpErroneousHeader, payloadLengthInIPv6) {
			t.Errorf("Decap accepted a mismatched length: %v", err)
		}
	}
}
