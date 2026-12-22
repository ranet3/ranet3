// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package ike

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/netnstest"
	"ranet3.com/pkgs/ranet3/transport"
)

// linux refuses a kept source while its link is down or its route is away, and takes it again after
// it keeps an IPv4 address over that and drops an IPv6 one with its link, so the first session goes on and the second ends
// the link has no peer behind it, so the one request of each session goes again and again
func TestSessionOutlivesALinkThatKeepsItsAddress(t *testing.T) {
	netnstest.RunIsolated(t, func(t *testing.T) {
		netlink, err := netnstest.OpenNetlink()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(netlink.Close)
		near4, near6 := netip.MustParsePrefix("192.0.2.1/24"), netip.MustParsePrefix("2001:db8::1/64")
		link := dummyLink(t, netlink, "link0", near4, near6)
		up := func(up bool) func() error {
			return func() error {
				message := netnstest.IfInfo(link.Index, unix.IFF_UP)
				if !up {
					binary.NativeEndian.PutUint32(message[8:], 0)
				}
				return netlink.Request(unix.RTM_NEWLINK, 0, message)
			}
		}
		route := func(kind, flags uint16, to netip.Prefix) func() error {
			header := []byte{unix.AF_INET6, byte(to.Bits()), 0, 0, unix.RT_TABLE_MAIN, unix.RTPROT_KERNEL, unix.RT_SCOPE_UNIVERSE, unix.RTN_UNICAST, 0, 0, 0, 0}
			return func() error {
				return netlink.Request(kind, flags, slices.Concat(header, netnstest.Attr(unix.RTA_DST, to.Addr().AsSlice()), netnstest.Attr(unix.RTA_OIF, netnstest.U32(uint32(link.Index)))))
			}
		}
		hub, err := transport.NewHub(0, transport.Runtime{Prepare: testPrepare()})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { hub.Close() })
		for _, test := range []struct {
			name       string
			near       netip.Addr
			far        string
			away, back func() error
			ends       bool
		}{
			{"IPv4, link down and up", near4.Addr(), "192.0.2.2:4500", up(false), up(true), false},
			{"IPv6, route away and back", near6.Addr(), "[2001:db8::2]:4500",
				route(unix.RTM_DELROUTE, 0, near6.Masked()), route(unix.RTM_NEWROUTE, unix.NLM_F_CREATE, near6.Masked()), false},
			{"IPv6, link down and up", near6.Addr(), "[2001:db8::2]:4500", up(false), up(true), true},
		} {
			t.Run(test.name, func(t *testing.T) {
				// the link before this case lost its IPv6 address
				if held, err := holds(link, near6.Addr()); err != nil {
					t.Fatal(err)
				} else if !held {
					if err := netlink.AddAddress(link.Index, near6); err != nil {
						t.Fatal(err)
					}
				}
				s, events := keptSession(t, hub, link, test.near, test.far)
				ended := runSession(t, s)
				if err := test.away(); err != nil {
					t.Fatal(err)
				}
				s.Probe()
				if !waitUntil(func() bool { return recordedKind(events, "ike.send.failed") == 1 }) {
					t.Fatal("no send was refused")
				}
				if err := test.back(); err != nil {
					t.Fatal(err)
				}
				if test.ends {
					if err := endedWithin(t, ended, "local"); !errors.Is(err, ErrSourceLost) {
						t.Errorf("the session ended with %v, want %v", err, ErrSourceLost)
					}
					return
				}
				if !waitUntil(func() bool { return recordedKind(events, "ike.send.recovered") == 1 }) {
					t.Fatal("the request never went again")
				}
				if len(ended) != 0 {
					t.Errorf("the session ended with %v", <-ended)
				}
			})
		}
	})
}

// a second link takes the address a session keeps, which linux sends on from and tells nobody of, so the session goes on until the caller that saw the change ends it, well ahead of its peer's silence
func TestCallerEndsASessionWhoseAddressASecondLinkTakes(t *testing.T) {
	netnstest.RunIsolated(t, func(t *testing.T) {
		netlink, err := netnstest.OpenNetlink()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(netlink.Close)
		near := netip.MustParsePrefix("192.0.2.1/24")
		link := dummyLink(t, netlink, "link0", near)
		hub, err := transport.NewHub(0, transport.Runtime{Prepare: testPrepare()})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { hub.Close() })
		s, events := keptSession(t, hub, link, near.Addr(), "192.0.2.2:4500")
		ended := runSession(t, s)
		second := dummyLink(t, netlink, "link1", near)
		for _, l := range []*net.Interface{link, second} {
			if held, err := holds(l, near.Addr()); err != nil || !held {
				t.Fatalf("%s holds the address %v: %v", l.Name, held, err)
			}
		}
		s.Probe()
		if !waitUntil(func() bool { return recordedKind(events, "ike.probe") == 1 }) {
			t.Fatal("the session sent no request")
		}
		if len(ended) != 0 || recordedKind(events, "ike.send.failed") != 0 {
			t.Fatalf("the session recorded %q, want it to go on", events.recorded())
		}
		s.EndAtLostSource()
		if err := endedWithin(t, ended, "local"); !errors.Is(err, ErrSourceLost) {
			t.Errorf("the session ended with %v, want %v", err, ErrSourceLost)
		}
	})
}

// dummyLink makes a link with nobody behind it that holds addresses
func dummyLink(t *testing.T, netlink netnstest.Netlink, name string, addresses ...netip.Prefix) *net.Interface {
	t.Helper()
	dummy := netnstest.Attr(unix.IFLA_INFO_KIND, netnstest.CString("dummy"))
	if err := netlink.Request(unix.RTM_NEWLINK, unix.NLM_F_CREATE|unix.NLM_F_EXCL, slices.Concat(
		netnstest.IfInfo(0, 0), netnstest.Attr(unix.IFLA_IFNAME, netnstest.CString(name)), netnstest.Attr(unix.IFLA_LINKINFO, dummy))); err != nil {
		t.Fatal(err)
	}
	if err := netlink.AddAddresses(name, addresses...); err != nil {
		t.Fatal(err)
	}
	link, err := net.InterfaceByName(name)
	if err != nil {
		t.Fatal(err)
	}
	return link
}

// keptSession is a session on hub from near, which link holds, to far, where nobody answers
func keptSession(t *testing.T, hub *transport.Hub, link *net.Interface, near netip.Addr, far string) (*Session, *recorder) {
	t.Helper()
	mux, err := hub.NewMuxFrom(transport.Pair{Local: near, Interface: link.Index, Remote: netip.MustParseAddrPort(far)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { mux.Close() })
	sa, events := testContext(), &recorder{}
	sa.suite.DHGroup, sa.established = DH_CURVE25519, time.Now()
	if err := mux.RegisterIKE(sa.spiI); err != nil {
		t.Fatal(err)
	}
	s := newSession(mux, hub, sa, RekeyTiming{}, func() Suites { return classicalLists }, true, nil)
	s.dpdEvery, s.events = noDPD, events.record
	s.sourceHeld = func() bool {
		held, err := holds(link, near)
		if err != nil {
			t.Error(err)
		}
		return held
	}
	return s, events
}

// holds reports whether link has addr now
func holds(link *net.Interface, addr netip.Addr) (bool, error) {
	addrs, err := link.Addrs()
	return slices.ContainsFunc(addrs, func(held net.Addr) bool {
		prefix, err := netip.ParsePrefix(held.String())
		return err == nil && prefix.Addr() == addr
	}), err
}
