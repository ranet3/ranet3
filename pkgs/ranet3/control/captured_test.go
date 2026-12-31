// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package control

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
)

// A status names each captured entry on a line of its own, and a node without one has neither the line nor the field
func TestStatusNamesEachCapturedEntry(t *testing.T) {
	to, source := netip.MustParsePrefix("198.51.100.0/24"), netip.MustParseAddr("3fff::2")
	for _, tc := range []struct {
		entry      CapturedEntry
		line, wire string
	}{
		{CapturedEntry{To: to, Source: source, State: CaptureOn},
			"Steering: to 198.51.100.0/24 is captured, sent from 3fff::2",
			`{"to":"198.51.100.0/24","source":"3fff::2","state":"captured"}`},
		{CapturedEntry{From: netip.MustParsePrefix("192.0.2.2/32"), To: to, Source: source, State: CaptureOn, Longer: 1},
			"Steering: from 192.0.2.2/32 to 198.51.100.0/24 is captured, 1 longer route of main goes first, sent from 3fff::2",
			`{"from":"192.0.2.2/32","to":"198.51.100.0/24","source":"3fff::2","state":"captured","longer":1}`},
		{CapturedEntry{To: to, Source: source, State: CaptureRefused, Reason: "3fff:b:0:206::1, no route", Longer: 3},
			"Steering: to 198.51.100.0/24 is refused, 3fff:b:0:206::1, no route, 3 longer routes of main go first, sent from 3fff::2",
			`{"to":"198.51.100.0/24","source":"3fff::2","state":"refused","reason":"3fff:b:0:206::1, no route","longer":3}`},
		{CapturedEntry{To: to, Source: source, State: CaptureOff, Reason: "main holds all of it by 198.0.0.0/8"},
			"Steering: to 198.51.100.0/24 is not captured, main holds all of it by 198.0.0.0/8, sent from 3fff::2",
			`{"to":"198.51.100.0/24","source":"3fff::2","state":"not captured","reason":"main holds all of it by 198.0.0.0/8"}`},
	} {
		var out strings.Builder
		RenderStatus(&out, Status{Capture: []CapturedEntry{tc.entry, {To: to, Source: source, State: CaptureLeaving}}})
		for _, want := range []string{tc.line, "Steering: to 198.51.100.0/24 is leaving, sent from 3fff::2"} {
			if !strings.Contains(out.String(), "\n"+want+"\n") {
				t.Errorf("the status lacks the line %q:\n%s", want, out.String())
			}
		}
		wire, err := json.Marshal(tc.entry)
		if err != nil || string(wire) != tc.wire {
			t.Errorf("the entry is %s on the wire, %v, want %s", wire, err, tc.wire)
		}
	}
	var out strings.Builder
	RenderStatus(&out, Status{})
	if strings.Contains(out.String(), "Steering: ") {
		t.Errorf("a node without a captured entry shows one:\n%s", out.String())
	}
	if wire, err := json.Marshal(Status{}); err != nil || strings.Contains(string(wire), "capture") {
		t.Errorf("a node without a captured entry has the field on the wire: %s, %v", wire, err)
	}
}
