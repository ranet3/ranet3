// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package srv6

import (
	"bytes"
	"net/netip"
	"testing"
)

func TestOuterHopBudgetIsIndependentOfInnerIPv6(t *testing.T) {
	path := []netip.Addr{addr("3fff:b:0:206::2"), addr("3fff:b:0:406::2"), addr("3fff:b:0:506::1")}
	inner := innerV6Hops("payload", 2)
	out, err := Encapsulate(inner, addr("3fff:b:0:100::1"), path)
	if err != nil {
		t.Fatal(err)
	}
	if out[7] != DefaultHopLimit || out[Overhead(len(path))+7] != 2 {
		t.Fatalf("outer hop limit %d and inner hop limit %d", out[7], out[Overhead(len(path))+7])
	}
	for _, next := range path[1:] {
		if got, err := End(out); err != nil || got != next {
			t.Fatalf("waypoint returned %v, %v, want %v", got, err, next)
		}
	}
	delivered, family, err := Decap(out)
	if err != nil || family != NextHeaderIPv6 || !bytes.Equal(delivered, inner) {
		t.Fatalf("exit delivered family %d, %v, inner unchanged %t", family, err, bytes.Equal(delivered, inner))
	}
}
