// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package egress

import (
	"slices"
	"testing"

	"ranet3.com/pkgs/ranet3/schema"
)

// A border holds each other overlay once and never its own, each list and the
// lists in one order however they are written
func TestBorderHoldsEachOtherOverlayOnce(t *testing.T) {
	same := func(a, b [][]schema.Prefix) bool {
		return slices.EqualFunc(a, b, func(x, y []schema.Prefix) bool { return slices.Equal(x, y) })
	}
	own := prefixes(t, "203.0.113.0/24", "3fff::/20")
	one, two := prefixes(t, "198.51.100.0/24", "3fff::/20"), prefixes(t, "192.0.2.0/24")
	written := [][]schema.Prefix{
		prefixes(t, "3fff::/20", "198.51.100.0/24"), two, prefixes(t, "3fff::/20", "203.0.113.0/24"), nil, one,
	}
	want := [][]schema.Prefix{two, one}
	b := Border{Overlay: prefixes(t, "3fff::/20", "203.0.113.0/24")}
	if got := b.Across(written...).Toward; !same(got, want) {
		t.Errorf("across %v the border holds %v, want %v", written, got, want)
	}
	b.Toward = written
	if got := b.Normalized().Overlays(); !same(got, [][]schema.Prefix{own, two, one}) {
		t.Errorf("the border as the filter runs it counts an address inside %v, want %v", got, [][]schema.Prefix{own, two, one})
	}
	if got := b.Across().Toward; got != nil {
		t.Errorf("across no other overlay the border holds %v, want none", got)
	}
	if got := b.Across(own).Overlays(); !same(got, [][]schema.Prefix{b.Overlay}) {
		t.Errorf("across its own overlay the border counts an address inside %v, want its own alone", got)
	}
}
