// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package underlay

import (
	"context"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"ranet3.com/pkgs/ranet3/internal/dnstest"
	"ranet3.com/pkgs/ranet3/schema"
)

// handoverNameservers are a nameserver of each family on lo, the IPv6 one also
// with a zone, as resolv.conf may write it
var handoverNameservers = []string{"127.0.0.53", "::1", "::1%lo"}

// handoverLookup bounds one lookup, past the 3 nameservers' timeouts of
// dnstest.QueryTimeout each
const handoverLookup = 5 * time.Second

// The query ResolveRemote sends to each nameserver resolv.conf lists carries no
// mark where the overlay holds that nameserver, and the underlay's mark where
// it does not. Go's resolver reads the resolv.conf this test binds in its
// own mount namespace. It runs as root under unshare -rmn.
func TestResolverQueryFollowsTheOverlayResolveRemoteIsHanded(t *testing.T) {
	nameserver := dnstest.Start(t, handoverNameservers...)
	for family, question := range map[string]dnsmessage.Type{"ip4": dnsmessage.TypeA, "ip6": dnsmessage.TypeAAAA} {
		address := "gateway.example."
		for _, test := range []struct {
			name    string
			overlay []schema.Prefix
			want    uint32
		}{
			{"inside the overlay", overlayOf("127.0.0.0/8", "::1/128"), 0},
			{"with no overlay", nil, schema.UnderlayMark},
			{"outside the overlay", overlayOf("192.0.2.0/24", "3fff::/20"), schema.UnderlayMark},
		} {
			ctx, cancel := context.WithTimeout(context.Background(), handoverLookup)
			_, err := ResolveRemote(ctx, family, address, "1", test.overlay, Marked())
			cancel()
			queries := nameserver.Take()
			if len(queries) != len(handoverNameservers) {
				t.Errorf("%s endpoint %s: %d queries reached the %d nameservers, want 1 each: %v, lookup %v", family, test.name, len(queries), len(handoverNameservers), queries, err)
			}
			for _, query := range queries {
				if query.Mark != test.want {
					t.Errorf("%s endpoint %s: the query to %s carried mark %#x, want %#x", family, test.name, query.To, query.Mark, test.want)
				}
				if query.Type != question {
					t.Errorf("%s endpoint %s: the query to %s asked for %v, want %v alone", family, test.name, query.To, query.Type, question)
				}
			}
		}
	}
}
