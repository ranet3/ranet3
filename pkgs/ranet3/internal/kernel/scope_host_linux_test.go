// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"net/netip"
	"slices"
	"testing"

	"golang.org/x/sys/unix"
)

func TestLinuxScopeHostLeavesFamilyUnaddressed(t *testing.T) {
	for _, fallback := range []Fallback{FallbackUplink, FallbackNone} {
		for _, family := range []Family{FamilyIPv4, FamilyIPv6} {
			t.Run(string(fallback)+"/"+string(family), func(t *testing.T) {
				plat, conn := writePlatform(t)
				r, _, _ := harness(t, Table{}.WithMode(&ExitMode{Fallback: fallback}), Runtime{Overlay: exitPassOverlay})
				r.plat = plat
				var address netip.Prefix
				for _, overlay := range exitPassOverlay {
					if familyOf(overlay.Addr()) == family {
						address = netip.PrefixFrom(overlay.Addr().Next(), overlay.Addr().BitLen())
					}
				}
				for _, scope := range []byte{unix.RT_SCOPE_HOST, unix.RT_SCOPE_UNIVERSE, unix.RT_SCOPE_LINK, unix.RT_SCOPE_HOST} {
					message := addressMessage(plat.index, address.Addr(), address.Addr(), uint8(address.Bits()), 0, false)
					message.Data[3] = scope
					conn.replies = append(conn.replies[:0], message)
					held, err := plat.Addrs()
					if err != nil {
						t.Fatal(err)
					}
					if !slices.Contains(held, address) {
						t.Fatal("the address listing lost an address needed for ownership")
					}
					view, status := r.exitPass(held, nil, passNetwork{})
					want := []Family{FamilyIPv4, FamilyIPv6}
					if scope != unix.RT_SCOPE_HOST {
						want = slices.DeleteFunc(want, func(f Family) bool { return f == family })
					}
					if !slices.Equal(status.Unaddressed, want) {
						t.Errorf("scope %d: unaddressed %v, want %v", scope, status.Unaddressed, want)
					}
					checkScopeHostRules(t, derivedRules(r.table.ID, exitPassOverlay, nil, view), want, fallback)

					if scope == unix.RT_SCOPE_HOST {
						other := address.Addr().Next()
						conn.replies = append(conn.replies, addressMessage(plat.index, other, other, uint8(address.Bits()), 0, false))
						held, err = plat.Addrs()
						if err != nil {
							t.Fatal(err)
						}
						view, status = r.exitPass(held, nil, passNetwork{})
						want = slices.DeleteFunc(want, func(f Family) bool { return f == family })
						if !slices.Equal(status.Unaddressed, want) {
							t.Errorf("a usable address beside scope host left families %v unaddressed, want %v", status.Unaddressed, want)
						}
						checkScopeHostRules(t, derivedRules(r.table.ID, exitPassOverlay, nil, view), want, fallback)
					}
				}
			})
		}
	}
}

func checkScopeHostRules(t *testing.T, rules []Rule, unaddressed []Family, fallback Fallback) {
	t.Helper()
	for _, family := range []Family{FamilyIPv4, FamilyIPv6} {
		catch, refuse := false, false
		for _, rule := range rules {
			if rule.Family == family && rule.IIF == linuxLoopback {
				catch = catch || rule.Priority == priorityCatchAll
				refuse = refuse || rule.Priority == priorityRefused
			}
		}
		if catch != !slices.Contains(unaddressed, family) || refuse != (fallback == FallbackNone) {
			t.Errorf("%s: catch-all %v and refusal %v under fallback %s, unaddressed %v", family, catch, refuse, fallback, unaddressed)
		}
	}
}
