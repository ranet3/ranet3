// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package control

import (
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// The segments view tells an entry's capture in the entry's own row. The status counts the captured ones and names each other one, and a
// node without one has neither the line nor the field.
func TestCaptureStandsAtItsEntry(t *testing.T) {
	policy := SteerPolicy{To: netip.MustParsePrefix("198.51.100.0/24"), Source: netip.MustParseAddr("3fff::2"), Path: []netip.Addr{netip.MustParseAddr("3fff:b:0:206::1")}, Overhead: 64}
	for _, tc := range []struct {
		capture    Capture
		text, wire string
	}{
		{Capture{State: CaptureOn}, "captured", `{"state":"captured"}`},
		{Capture{State: CaptureOn, Longer: 1}, "captured, 1 longer route of the host goes first", `{"state":"captured","longer":1}`},
		{Capture{State: CaptureRefused, Reason: "3fff:b:0:206::1, no route", Longer: 3}, "refused, 3fff:b:0:206::1, no route, 3 longer routes of the host go first",
			`{"state":"refused","reason":"3fff:b:0:206::1, no route","longer":3}`},
		{Capture{State: CaptureOff, Reason: "the kernel\nlacks a rule"}, "not captured, the kernel lacks a rule", `{"state":"not captured","reason":"the kernel\nlacks a rule"}`},
	} {
		captured := policy
		captured.Capture = &tc.capture
		policies := []SteerPolicy{policy, captured}
		var out strings.Builder
		RenderSegments(&out, SegmentsInfo{Steering: &Steering{Enabled: true, Overhead: 64, Policies: policies}})
		rows := slices.DeleteFunc(strings.Split(out.String(), "\n"), func(line string) bool { return !strings.Contains(line, "to 198.51.100.0/24") })
		if len(rows) != 2 || !strings.HasSuffix(rows[0], "64 B      -") || !strings.HasSuffix(rows[1], "64 B      "+tc.text) {
			t.Errorf("the segments view lacks %q at the second entry alone:\n%s", tc.text, out.String())
		}
		wire, err := json.Marshal(policies)
		if err != nil || strings.Count(string(wire), `"capture":`) != 1 || !strings.Contains(string(wire), `,"capture":`+tc.wire+"}]") {
			t.Errorf("the entries are %s on the wire, %v, want %s at the second alone", wire, err, tc.wire)
		}

		summary, count, notes := SummarizeCapture(policies), 0, []string{"Steering: to 198.51.100.0/24 is " + tc.text}
		if tc.capture.State == CaptureOn {
			count, notes = 1, nil
		}
		out.Reset()
		RenderStatus(&out, Status{Steering: []string{"an entry"}, Capture: summary})
		got := slices.DeleteFunc(strings.Split(out.String(), "\n"), func(line string) bool { return !strings.HasPrefix(line, "Steering: ") })
		if summary.Captured != count || len(summary.Exceptions) != len(notes) || !slices.Equal(got, notes) {
			t.Errorf("the status sums up %+v and notes %q, want %d captured and %q", summary, got, count, notes)
		}
		if want := map[int]string{0: "0 captured)", 1: "1 captured)"}[count]; !strings.Contains(out.String(), want) {
			t.Errorf("the status lacks %q:\n%s", want, out.String())
		}
	}

	var out strings.Builder
	plain := []SteerPolicy{policy}
	RenderSegments(&out, SegmentsInfo{Steering: &Steering{Enabled: true, Overhead: 64, Policies: plain}})
	RenderStatus(&out, Status{Steering: []string{"an entry"}, Capture: SummarizeCapture(plain)})
	wire, err := json.Marshal(Status{Capture: SummarizeCapture(plain)})
	if text := strings.ToLower(out.String() + string(wire)); err != nil || strings.Contains(text, "capture") {
		t.Errorf("a node without a captured entry shows one, %v:\n%s", err, text)
	}
}
