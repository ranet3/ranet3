// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/control"
)

// While the network stays the same, a session is not asked again within seenAskInterval, so debug nat has to compare an answer that old.
func TestAnswerAsOldAsTheIntervalIsCompared(t *testing.T) {
	local := netip.MustParseAddrPort("192.0.2.33:13000")
	answered := func(peer string, ago time.Duration) control.Session {
		return control.Session{Remote: peer, NAT: "none", Seen: &control.SeenAddress{Address: local, Local: local, Ago: control.Duration(ago)}}
	}
	var out strings.Builder
	control.RenderNAT(&out, []control.Session{answered("198.51.100.4:13000", 0), answered("198.51.100.5:13000", seenAskInterval+time.Nanosecond)})
	if want := "NAT: peers at 2 addresses see 192.0.2.33:13000 as one address and port"; !strings.Contains(out.String(), want) {
		t.Errorf("with an answer older than the interval of %v debug nat printed %q, want it to carry %q", seenAskInterval, out.String(), want)
	}
}
