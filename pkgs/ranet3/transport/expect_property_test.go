// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package transport

import (
	"maps"
	"net/netip"
	"testing"

	"hegel.dev/go/hegel"

	"ranet3.com/pkgs/ranet3/internal/pbt"
)

// expectedEnds are the addresses the property's attempts and messages draw both ends from, two of them two ports of one address
var expectedEnds = []netip.AddrPort{
	netip.MustParseAddrPort("192.0.2.1:4500"),
	netip.MustParseAddrPort("192.0.2.1:4501"),
	netip.MustParseAddrPort("192.0.2.2:4500"),
	netip.MustParseAddrPort("[2001:db8::1]:4500"),
}

// over drawn attempts, some closed again, and drawn messages from and to a few addresses, with no tag or that of a secret some attempt may hold
// each message reaches the one place the rule names, kept here as a rule apart from the hub's code
// a tag that an attempt expecting its source holds reaches that attempt, any other tag from an expected source nobody,
// and every other message the responder where the hub listens and nobody where it does not
func TestExpectedMessagesGoWhereTheRuleSays(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		h := idleHub(t)
		listening := hegel.Draw(ht, hegel.Booleans())
		var listen <-chan Unclaimed
		if listening {
			listen = h.Listen()
		}
		type attempt struct {
			local  netip.Addr
			remote netip.AddrPort
			got    *Expected
			want   int
		}
		attempts := map[byte]*attempt{}
		for i := range hegel.Draw(ht, pbt.Spanning(0, 4)) {
			remote := hegel.Draw(ht, hegel.SampledFrom(expectedEnds))
			local := hegel.Draw(ht, hegel.Filter(hegel.SampledFrom(expectedEnds), func(a netip.AddrPort) bool { return a.Addr().Is4() == remote.Addr().Is4() })).Addr()
			secret := byte(i + 1)
			e, err := h.Expect(Pair{Local: local, Remote: remote}, readTag(secret))
			if err != nil {
				ht.Fatal(err)
			}
			if hegel.Draw(ht, hegel.WeightedBooleans(1.0/4)) {
				e.Close()
				continue
			}
			attempts[secret] = &attempt{local: local, remote: remote, got: e}
		}
		var messages []arrivedMessage
		responder, refused := 0, map[string]uint64{}
		for i := range hegel.Draw(ht, pbt.Spanning(1, ikeQueueSize)) {
			from, at := hegel.Draw(ht, hegel.SampledFrom(expectedEnds)), hegel.Draw(ht, hegel.SampledFrom(expectedEnds))
			secret := hegel.Draw(ht, pbt.Spanning(byte(0), 5))
			messages = append(messages, arrivedMessage{taggedMessage(uint64(i+1), secret), from, at})
			expected := false
			for _, a := range attempts {
				expected = expected || a.remote == from && a.local == at.Addr()
			}
			holder := attempts[secret]
			switch {
			case holder != nil && holder.remote == from && holder.local == at.Addr():
				holder.want++
			case expected && secret != 0:
				refused["tag"]++
			case listening:
				responder++
			default:
				refused["unknown_ike"]++
			}
		}
		read(h, messages)
		for secret, a := range attempts {
			if got := len(a.got.Unclaimed()); got != a.want {
				ht.Errorf("the attempt of secret %d got %d messages, want %d", secret, got, a.want)
			}
		}
		if len(listen) != responder {
			ht.Errorf("the responder got %d messages, want %d", len(listen), responder)
		}
		if got := refusedByLabel(h); !maps.Equal(got, refused) {
			ht.Errorf("the hub refused %v, want %v", got, refused)
		}
	})
}
