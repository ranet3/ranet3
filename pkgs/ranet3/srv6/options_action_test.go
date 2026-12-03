// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package srv6

import (
	"bytes"
	"encoding/binary"
	"errors"
	"slices"
	"testing"

	"ranet3.com/pkgs/ranet3/schema"
)

func TestUnknownOptionsBeforeSRHFollowActionBits(t *testing.T) {
	sid := addr("3fff:b:0:206::2")
	table, err := NewLocalTable([]Segment{{SID: schema.AddrFrom(sid), Behavior: BehaviorEnd}}, everySource)
	if err != nil {
		t.Fatal(err)
	}
	for _, header := range []byte{nextHeaderHopByHop, nextHeaderDestOpts} {
		for _, option := range []byte{0x20, 0x40, 0x80, 0xc0} {
			raw := steered(t)
			raw = slices.Concat(raw[:ipv6HeaderLen], []byte{raw[6], 0, option, 4, 0, 0, 0, 0}, raw[ipv6HeaderLen:])
			raw[6] = header
			binary.BigEndian.PutUint16(raw[4:], uint16(len(raw)-ipv6HeaderLen))
			before := bytes.Clone(raw)
			result := table.Handle(raw)
			switch option >> 6 {
			case 0:
				if result.Action != ActionForward || result.Err != nil {
					t.Errorf("header %d option %#x returned %v, %v, want forwarding", header, option, result.Action, result.Err)
				}
			case 1:
				if result.Action != ActionDrop || result.Err == nil {
					t.Errorf("header %d option %#x returned %v, %v, want silent discard", header, option, result.Action, result.Err)
				} else if _, ok := errors.AsType[*Refusal](result.Err); ok {
					t.Errorf("header %d option %#x requested an ICMP error", header, option)
				}
			default:
				if result.Action != ActionDrop || !refusedWith(result.Err, 2, ipv6HeaderLen+2) {
					t.Errorf("header %d option %#x returned %v, %v, want code 2 at option type", header, option, result.Action, result.Err)
				}
				if option == 0x80 {
					refusal, ok := errors.AsType[*Refusal](result.Err)
					if ok {
						answer := ParameterProblem(raw, sid, refusal, always)
						if len(answer) < 48 || answer[40] != icmpParameterProblem || answer[41] != 2 || binary.BigEndian.Uint32(answer[44:]) != ipv6HeaderLen+2 {
							t.Errorf("header %d produced no code 2 error at the option type", header)
						}
					}
				}
			}
			if option>>6 != 0 && !bytes.Equal(raw, before) {
				t.Errorf("header %d option %#x mutated a discarded packet", header, option)
			}
		}
	}
}

func TestUnknownOptionAction10AnswersMulticastDestination(t *testing.T) {
	sid := addr("3fff:b:0:206::2")
	for _, header := range []byte{nextHeaderHopByHop, nextHeaderDestOpts} {
		raw := steered(t)
		raw = slices.Concat(raw[:ipv6HeaderLen], []byte{raw[6], 0, 0x80, 4, 0, 0, 0, 0}, raw[ipv6HeaderLen:])
		raw[6] = header
		raw[24] = 0xff
		binary.BigEndian.PutUint16(raw[4:], uint16(len(raw)-ipv6HeaderLen))
		_, err := End(raw)
		if !refusedWith(err, 2, ipv6HeaderLen+2) {
			t.Errorf("header %d returned %v, want code 2 at the option type", header, err)
			continue
		}
		refusal, _ := errors.AsType[*Refusal](err)
		answer := ParameterProblem(raw, sid, refusal, always)
		if len(answer) < 48 || answer[40] != icmpParameterProblem || answer[41] != 2 || binary.BigEndian.Uint32(answer[44:]) != ipv6HeaderLen+2 {
			t.Errorf("header %d produced no code 2 error for a multicast destination", header)
		}
	}
}

func TestUnknownOptionSuppressesICMPForMulticastDestination(t *testing.T) {
	raw := steered(t)
	raw = slices.Concat(raw[:ipv6HeaderLen], []byte{raw[6], 0, 0xc0, 4, 0, 0, 0, 0}, raw[ipv6HeaderLen:])
	raw[6] = nextHeaderHopByHop
	raw[24] = 0xff
	binary.BigEndian.PutUint16(raw[4:], uint16(len(raw)-ipv6HeaderLen))
	if _, err := End(raw); err == nil {
		t.Fatal("End forwarded an unknown option with discard action")
	} else if _, ok := errors.AsType[*Refusal](err); ok {
		t.Fatalf("End requested ICMP for a multicast destination: %v", err)
	}
}
