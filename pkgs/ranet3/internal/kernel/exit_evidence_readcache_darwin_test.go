// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"errors"
	"net/netip"
	"slices"
	"testing"

	"golang.org/x/sys/unix"
)

func TestExitEvidenceReadCache(t *testing.T) {
	p, socket := testPlatform(t, Table{}, Runtime{})
	offers := []Route{
		{Destination: prefix("2001:db8:20::/64"), Source: prefix("2001:db8:10::/127"), Metric: defaultIPv6Metric},
		{Destination: prefix("2001:db8:30::/64"), Source: prefix("2001:db8:10::6/127"), Metric: defaultIPv6Metric},
	}
	failure := errors.New("tun address lookup failed")
	writes := 0
	for _, pass := range []struct {
		name    string
		addrs   []netip.Prefix
		readErr error
		want    []error
	}{
		{"nil listing", nil, nil, []error{omitNonlocal, omitNonlocal}},
		{"nonnil empty listing", []netip.Prefix{}, nil, []error{omitNonlocal, omitNonlocal}},
		{"local host", []netip.Prefix{prefix("2001:db8:10::7/64")}, nil, []error{omitNonlocal, nil}},
		{"failed listing", nil, failure, []error{failure}},
	} {
		reads := 0
		p.addrs = func() ([]netip.Prefix, error) {
			reads++
			return pass.addrs, pass.readErr
		}
		if _, err := p.ownedRoutes(dumpRIB(t)); err != nil {
			t.Fatalf("%s route dump failed: %v", pass.name, err)
		}
		if reads != 0 {
			t.Fatalf("%s route dump made %d address reads, want 0", pass.name, reads)
		}
		if got, ok := p.sampledAddrs(); ok || got != nil || reads != 0 {
			t.Fatalf("%s before offers, sample %v, present %t, reads %d", pass.name, got, ok, reads)
		}
		for i, want := range pass.want {
			r := offers[i]
			if err := p.AddRoute(r); err != want {
				t.Fatalf("%s add %s returned %#v, want %#v", pass.name, r, err, want)
			}
			got, ok := p.sampledAddrs()
			if ok != (pass.readErr == nil) || !slices.Equal(got, pass.addrs) {
				t.Fatalf("%s after %s, sample %v, present %t, want %v, present %t",
					pass.name, r, got, ok, pass.addrs, pass.readErr == nil)
			}
			if want == nil {
				writes++
			}
			if reads != 1 || len(socket.sent) != writes {
				t.Fatalf("%s after %s, address reads %d, want 1, socket writes %d, want %d",
					pass.name, r, reads, len(socket.sent), writes)
			}
		}
	}
	messages := socket.messages(t)
	if len(messages) != 1 {
		t.Fatalf("got %d route messages, want one scoped add", len(messages))
	}
	m := messages[0]
	dst, ok := dumpedPrefix(m)
	if !ok || dst != offers[1].Destination || m.Type != unix.RTM_ADD || m.Flags&unix.RTF_IFSCOPE == 0 || m.Index != testIndex {
		t.Fatalf("got route message %+v for %v, want scoped add for %s on index %d", m, dst, offers[1].Destination, testIndex)
	}
}
