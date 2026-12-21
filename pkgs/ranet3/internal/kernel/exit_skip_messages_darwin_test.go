// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"errors"
	"net/netip"
	"reflect"
	"testing"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

func TestExitSkipMessages(t *testing.T) {
	for _, shape := range []struct {
		name string
		dst  netip.Prefix
	}{
		{"network", prefix("2001:db8:2::/64")},
		{"host", prefix("2001:db8:2::7/128")},
	} {
		wide := Route{Destination: shape.dst, Source: prefix("2001:db8:1::/48"), Metric: routeMetric(shape.dst, false)}
		wideReject := wide
		wideReject.Unreachable, wideReject.Metric = true, routeMetric(shape.dst, true)
		narrow, narrowReject := wide, wideReject
		narrow.Source = prefix("2001:db8:1:2::/64")
		narrowReject.Source = narrow.Source

		for _, tc := range []struct {
			name          string
			first, second Route
			want          routeOmission
		}{
			{"wide live then narrow live", wide, narrow, omitEquivalent},
			{"narrow live then wide live", narrow, wide, omitEquivalent},
			{"wide reject then narrow reject", wideReject, narrowReject, omitEquivalent},
			{"narrow reject then wide reject", narrowReject, wideReject, omitEquivalent},
			{"wide reject then narrow live", wideReject, narrow, omitConflict},
			{"narrow live then wide reject", narrow, wideReject, omitConflict},
			{"wide live then narrow reject", wide, narrowReject, omitConflict},
			{"narrow reject then wide live", narrowReject, wide, omitConflict},
		} {
			t.Run(shape.name+"/"+tc.name, func(t *testing.T) {
				p, sock, first := messagesSkipWrite(t, tc.first)
				_, _, second := messagesSkipWrite(t, tc.second)
				if !reflect.DeepEqual(first.Addrs, second.Addrs) {
					t.Fatalf("standalone adds of %s and %s wrote different addresses %v and %v", tc.first, tc.second, first.Addrs, second.Addrs)
				}
				delta := 0
				if tc.want == omitConflict {
					delta = unix.RTF_REJECT
				}
				if first.Flags^second.Flags != delta {
					t.Fatalf("standalone flags %#x and %#x differ by %#x, want %#x", first.Flags, second.Flags, first.Flags^second.Flags, delta)
				}

				for attempt := 1; attempt <= 2; attempt++ {
					err := p.AddRoute(tc.second)
					if len(sock.sent) != 1 {
						t.Fatalf("add %s after %s on attempt %d left %d writes, want 1", tc.second, tc.first, attempt, len(sock.sent))
					}
					if err != tc.want {
						t.Fatalf("add %s after %s on attempt %d returned %T(%#v), want routeOmission(%d)", tc.second, tc.first, attempt, err, err, tc.want)
					}
					if !errors.Is(err, errRouteSkipped) || err.Error() != errRouteSkipped.Error() {
						t.Fatalf("add %s returned %q without preserving the route skip and its text", tc.second, err)
					}
					if got := p.scoped[shape.dst]; got != tc.first.Source {
						t.Fatalf("add %s left source %s at %s, want %s", tc.second, got, shape.dst, tc.first.Source)
					}
				}
			})
		}
	}
}

func messagesSkipWrite(t *testing.T, r Route) (*routePlatform, *fakeRouteSocket, *route.RouteMessage) {
	t.Helper()
	p, sock := testPlatform(t, Table{}, Runtime{})
	p.addrs = func() ([]netip.Prefix, error) {
		return []netip.Prefix{prefix("2001:db8:1:2::7/64")}, nil
	}
	if err := p.AddRoute(r); err != nil {
		t.Fatalf("standalone add %s failed with %v", r, err)
	}
	if got := p.scoped[r.Destination]; got != r.Source {
		t.Fatalf("add %s recorded source %s, want %s", r, got, r.Source)
	}
	written := sock.messages(t)
	if len(sock.sent) != 1 || len(written) != 1 {
		t.Fatalf("add %s made %d writes with %d messages, want one of each", r, len(sock.sent), len(written))
	}
	m := written[0]
	flags := unix.RTF_UP | unix.RTF_STATIC | unix.RTF_IFSCOPE
	if r.Unreachable {
		flags |= unix.RTF_REJECT
	}
	if r.Destination.IsSingleIP() {
		flags |= unix.RTF_HOST
	}
	if m.Type != unix.RTM_ADD || m.Index != testIndex || m.Flags != flags {
		t.Fatalf("add %s wrote type %d index %d flags %#x, want RTM_ADD index %d flags %#x", r, m.Type, m.Index, m.Flags, testIndex, flags)
	}
	if len(m.Addrs) <= unix.RTAX_IFP {
		t.Fatalf("add %s wrote only %d address slots", r, len(m.Addrs))
	}
	if dst, ok := addressFromRouteAddr(m.Addrs[unix.RTAX_DST]); !ok || dst != r.Destination.Addr() {
		t.Fatalf("add %s wrote destination %v", r, m.Addrs[unix.RTAX_DST])
	}
	if gw, ok := m.Addrs[unix.RTAX_GATEWAY].(*route.LinkAddr); !ok || gw.Index != testIndex {
		t.Fatalf("add %s wrote gateway %v, want link %d", r, m.Addrs[unix.RTAX_GATEWAY], testIndex)
	}
	mask, ifp := m.Addrs[unix.RTAX_NETMASK], m.Addrs[unix.RTAX_IFP]
	if r.Destination.IsSingleIP() {
		if link, ok := ifp.(*route.LinkAddr); !ok || link.Index != testIndex || mask != nil {
			t.Fatalf("add %s wrote interface %v and mask %v, want link %d and no mask", r, ifp, mask, testIndex)
		}
	} else {
		ip, ok := addressFromRouteAddr(mask)
		if !ok || !ip.Is6() || ifp != nil {
			t.Fatalf("add %s wrote mask %v and interface %v, want an IPv6 mask and no interface slot", r, mask, ifp)
		}
		if bits, ok := maskBits(ip); !ok || bits != r.Destination.Bits() {
			t.Fatalf("add %s wrote netmask %s", r, ip)
		}
	}
	return p, sock, m
}
