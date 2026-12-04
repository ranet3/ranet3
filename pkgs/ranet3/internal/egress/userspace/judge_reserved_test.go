// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package userspace

import "testing"

func TestJudgeIPv4ReservedFlag(t *testing.T) {
	malformed := judgment{act: drop, reason: reasonMalformed}
	cases := []struct {
		name     string
		fragment uint16
		ttl      byte
		protocol byte
		want     judgment
	}{
		{"whole UDP", 0, 2, protoUDP, judgment{act: deliver}},
		{"do not fragment", 0x4000, 2, protoUDP, judgment{act: deliver}},
		{"first fragment", 0x2000, 2, protoUDP, judgment{act: deliver}},
		{"later fragment", 3, 2, protoUDP, judgment{act: deliver}},
		{"reserved", 0x8000, 2, protoUDP, malformed},
		{"reserved with do not fragment", 0xc000, 2, protoUDP, malformed},
		{"reserved with more fragments", 0xa000, 2, protoUDP, malformed},
		{"reserved with offset", 0x8003, 2, protoUDP, malformed},
		{"reserved with expired TTL", 0x8000, 1, protoUDP, malformed},
		{"reserved with uncarried protocol", 0x8000, 2, protoUncarried, malformed},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			raw := ip4(leaf4, server4, c.protocol, 7, c.fragment, c.ttl, make([]byte, 24))
			if got := judge(raw, heldByHost); got != c.want {
				t.Errorf("judged %+v, want %+v", got, c.want)
			}
		})
	}
}
