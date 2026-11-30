// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux

package client

import (
	"slices"
	"testing"
)

func TestDebugDNSShowsTheViewAndTheHolds(t *testing.T) {
	f := newDNSFixture(t)
	d := f.c.DebugDNS()
	if d.Zone != dnsTestZone || !d.Snapshot || len(d.Members) != 1 || d.Members[0].Label != "local" || d.Members[0].Identity != "example/local" {
		t.Fatalf("debug view %+v", d)
	}
	if len(d.Withheld) != 1 || d.Withheld[0].Reason != "reserved_label" || d.Withheld[0].Identities[0] != "example/ns" {
		t.Fatalf("withheld %+v", d.Withheld)
	}
	if !slices.Equal(d.Mismatch, []string{"ipv4", "ipv6"}) || !slices.Equal(d.Held, addresses("192.0.2.1", "192.0.2.3", "2001:db8::1")) || d.Listeners != nil {
		t.Fatalf("mismatch %v, held %v, listeners %v", d.Mismatch, d.Held, d.Listeners)
	}
}
