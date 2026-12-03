// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package srv6

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"slices"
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

func TestJumboPayloadWithSRHIsForwardedAndDelivered(t *testing.T) {
	inner := innerV6("payload")
	inner = append(inner, make([]byte, 65536-extensionUnit-srhFixedLen-2*addrLen-len(inner))...)
	binary.BigEndian.PutUint16(inner[4:], uint16(len(inner)-ipv6HeaderLen))
	waypoint, exit := addr("3fff:b:0:206::2"), addr("3fff:b:0:506::1")
	raw, err := Encapsulate(inner, addr("3fff:b:0:100::1"), []netip.Addr{waypoint, exit})
	if err != nil {
		t.Fatal(err)
	}
	raw = slices.Concat(raw[:ipv6HeaderLen], []byte{nextHeaderRouting, 0, 0xc2, 4, 0, 0, 0, 0}, raw[ipv6HeaderLen:])
	raw[6] = nextHeaderHopByHop
	binary.BigEndian.PutUint16(raw[4:], 0)
	binary.BigEndian.PutUint32(raw[ipv6HeaderLen+4:], uint32(len(raw)-ipv6HeaderLen))
	if next, end, ok := StepExtension(raw, nextHeaderRouting, ipv6HeaderLen+extensionUnit); !ok || next != NextHeaderIPv6 || end != ipv6HeaderLen+extensionUnit+srhFixedLen+2*addrLen {
		t.Fatalf("StepExtension returned next %d end %d valid %t for jumbo SRH", next, end, ok)
	}
	for name, damage := range map[string]func([]byte){
		"no jumbo option":        func(raw []byte) { raw[ipv6HeaderLen+2] = 1 },
		"wrong jumbo length":     func(raw []byte) { raw[ipv6HeaderLen+7]-- },
		"nonzero payload length": func(raw []byte) { binary.BigEndian.PutUint16(raw[4:], 1) },
	} {
		t.Run(name, func(t *testing.T) {
			broken := bytes.Clone(raw)
			damage(broken)
			if _, err := End(broken); !refusedWith(err, icmpErroneousHeader, payloadLengthInIPv6) {
				t.Errorf("End accepted an invalid jumbo payload: %v", err)
			}
			if _, _, err := Decap(broken); !refusedWith(err, icmpErroneousHeader, payloadLengthInIPv6) {
				t.Errorf("Decap accepted an invalid jumbo payload: %v", err)
			}
		})
	}
	if next, err := End(raw); err != nil || next != exit {
		t.Fatalf("End forwarded jumbo payload to %s: %v", next, err)
	}
	delivered, family, err := Decap(raw)
	if err != nil || family != NextHeaderIPv6 || !bytes.Equal(delivered, inner) {
		t.Errorf("Decap returned family %d, %v, inner matches %t", family, err, bytes.Equal(delivered, inner))
	}
}
