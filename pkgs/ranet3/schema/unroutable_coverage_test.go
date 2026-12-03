// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package schema

import (
	"net/netip"
	"testing"
)

func TestUnroutableAdjacentClassesCoverWholePrefix(t *testing.T) {
	for _, c := range []struct {
		prefix string
		reason string
		whole  bool
	}{
		{"224.0.0.0/3", multicast4, true},
		{"::/127", unspecified, true},
		{"192.0.0.0/2", multicast4, false},
		{"128.0.0.0/1", linkLocal4, false},
	} {
		reason, whole := Unroutable(netip.MustParsePrefix(c.prefix))
		if reason != c.reason || whole != c.whole {
			t.Errorf("%s: %q whole %v, want %q whole %v", c.prefix, reason, whole, c.reason, c.whole)
		}
	}
}
