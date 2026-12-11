// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"net/netip"
	"slices"
	"testing"
)

func TestRejectRowsWriteContinuesAfterCollision(t *testing.T) {
	keys := []netip.Prefix{
		netip.MustParsePrefix("198.51.100.0/24"),
		netip.MustParsePrefix("203.0.113.0/24"),
		netip.MustParsePrefix("2001:db8::/32"),
	}
	rows := make(rejectRows)
	var added []netip.Prefix
	wantHolder := "another program's route held route holds a key of the switch's"

	err := rows.write(keys, func(key netip.Prefix) error {
		added = append(added, key)
		if key == keys[0] {
			return errKeyTaken
		}
		return nil
	}, func(netip.Prefix) string { return "held route" })
	if err != nil {
		t.Fatalf("write returned %v, want no error", err)
	}
	if !slices.Equal(added, keys) {
		t.Errorf("add was called for %v, want %v", added, keys)
	}
	if got := rows[keys[0]]; got != wantHolder {
		t.Errorf("rows names the first key's holder as %q, want %q", got, wantHolder)
	}
	for _, key := range keys[1:] {
		if got, ok := rows[key]; !ok || got != "" {
			t.Errorf("rows at %s is %q, %t, want the switch's reject", key, got, ok)
		}
	}
	if got := rows.fault(keys); got != wantHolder {
		t.Errorf("fault names %q, want %q", got, wantHolder)
	}
}
