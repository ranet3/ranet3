// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package srv6

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
)

func TestErrorsQuoteOffendingPacketPrefix(t *testing.T) {
	sid := addr("3fff:b:0:106::2")
	short := segmentRouted(t)
	tail := make([]byte, 2000)
	for i := range tail {
		tail[i] = byte(i*37 + i/7)
	}
	long := append(segmentRouted(t), tail...)
	binary.BigEndian.PutUint16(long[4:], uint16(len(long)-ipv6HeaderLen))

	for _, packet := range []struct {
		name string
		raw  []byte
	}{
		{"short", short},
		{"long", long},
	} {
		t.Run(packet.name, func(t *testing.T) {
			quoted := packet.raw[:min(len(packet.raw), MinimumIPv6MTU-ipv6HeaderLen-icmpHeaderLen)]
			for _, builder := range errorBuilders {
				t.Run(builder.name, func(t *testing.T) {
					answer := builder.build(packet.raw, sid, always)
					if len(answer) != ipv6HeaderLen+icmpHeaderLen+len(quoted) {
						t.Fatalf("answer is %d bytes, want %d", len(answer), ipv6HeaderLen+icmpHeaderLen+len(quoted))
					}
					if got := answer[ipv6HeaderLen+icmpHeaderLen:]; !bytes.Equal(got, quoted) {
						t.Errorf("quoted %d bytes differ from the offending packet prefix", len(got))
					}
					if got := verify(sid, netip.AddrFrom16([16]byte(answer[24:40])), answer[ipv6HeaderLen:]); got != 0 {
						t.Errorf("receiver sums the answer to %#04x, want zero", got)
					}
				})
			}
		})
	}
}
