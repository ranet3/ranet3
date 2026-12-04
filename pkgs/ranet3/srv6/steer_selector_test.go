// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package srv6

import (
	"net/netip"
	"slices"
	"testing"

	"ranet3.com/pkgs/ranet3/schema"
)

func TestPairedSteeringMatchesBothSourceAndDestination(t *testing.T) {
	table, err := NewSteerTable([]Steer{
		steering("192.0.2.0/24", "198.51.100.0/24", "3fff:b:0:100::1", "3fff:b:0:206::1"),
	}, schema.Addr{})
	if err != nil {
		t.Fatal(err)
	}

	if got := table.Lookup(addr("192.0.2.7"), addr("198.51.100.8")); got == nil || got.Source != addr("3fff:b:0:100::1") || !slices.Equal(got.Path, []netip.Addr{addr("3fff:b:0:206::1")}) {
		t.Errorf("the paired selector returned %v", got)
	}
	if got := table.Lookup(addr("203.0.113.7"), addr("198.51.100.8")); got != nil {
		t.Errorf("a source outside the paired selector was steered by %v", got)
	}
	if got := table.Lookup(addr("192.0.2.7"), addr("203.0.113.8")); got != nil {
		t.Errorf("a destination outside the paired selector was steered by %v", got)
	}
}
