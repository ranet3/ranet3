// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"net/netip"
	"reflect"
	"slices"
	"testing"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/nftables"
)

// Each set of the switch gives back the members it was filled with, also a range of addresses no one prefix holds
func TestFallbackSetsKeepTheMembersASetHolds(t *testing.T) {
	want := fallbackSample
	want.lan4 = []netip.Prefix{prefix("192.0.2.1/32"), prefix("192.0.2.2/31"), prefix("198.51.100.0/25")}
	want.self6 = []netip.Prefix{prefix("2001:db8:b::/48")}
	got := fallbackSets{tun: want.tun}
	for _, set := range fallbackNamed {
		if err := got.keep(set, want.elements()[set.Name]); err != nil {
			t.Fatal(err)
		}
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("the sets keep %+v, want %+v", got, want)
	}
	for _, set := range fallbackNamed {
		// an element carrying an expression reads as an interval with no key
		if err := got.keep(set, []nftables.Interval{{}}); err == nil {
			t.Errorf("the set %s keeps an element the switch does not write", set.Name)
		}
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("past the refused elements the sets keep %+v, want %+v", got, want)
	}
}

// Beside a switch that stands the sets keep the members it holds and are named where others would be written. A set that is gone says
// nothing of what the switch passed, so it takes the members that would be written. With no chain every set does.
func TestNetlinkKeepFallbackReadsTheSwitchThatStands(t *testing.T) {
	plat := rootRulePlatform(t, fallbackSample.tun)
	now := fallbackSample
	now.forwarded, now.lan4, now.from4, now.tcp = nil, nil, nil, nil
	keeps := func(when string, want fallbackSets, wantKept ...string) {
		t.Helper()
		sets, kept, err := plat.keepFallback(now)
		if err != nil || !reflect.DeepEqual(sets, want) || !slices.Equal(kept, wantKept) {
			t.Errorf("%s the sets are %+v with %q kept (%v), want %+v with %q", when, sets, kept, err, want, wantKept)
		}
	}
	keeps("with no switch", now)
	if err := plat.writeFallback(fallbackSample, false); err != nil {
		t.Fatal(err)
	}
	keeps("beside a whole switch", fallbackSample, "forwarded", "lan4", "tcpports", "from4")

	another, err := nftables.Dial()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = another.Close() })
	from4 := fallbackNamed[slices.IndexFunc(fallbackNamed, func(set nftables.Set) bool { return set.Name == "from4" })]
	if err := another.Batch([]nftables.Request{
		fallbackChain.Flush(unix.NFPROTO_INET), fallbackOutput.Flush(unix.NFPROTO_INET), fallbackRouted.Flush(unix.NFPROTO_INET), from4.Delete(unix.NFPROTO_INET),
	}); err != nil {
		t.Fatalf("another writer takes from4: %v", err)
	}
	want := fallbackSample
	want.from4 = nil
	keeps("beside a switch without one of its sets", want, "forwarded", "lan4", "tcpports")

	if err := another.Batch([]nftables.Request{fallbackChain.Delete(unix.NFPROTO_INET), fallbackOutput.Delete(unix.NFPROTO_INET), fallbackRouted.Delete(unix.NFPROTO_INET)}); err != nil {
		t.Fatalf("another writer deletes the chains: %v", err)
	}
	keeps("with the sets alone", now)
}
