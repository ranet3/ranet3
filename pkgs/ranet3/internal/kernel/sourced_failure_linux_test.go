// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"errors"
	"net/netip"
	"slices"
	"testing"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/netlink"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/schema"
)

type sourcedAddressFailureConn struct{ netlinkConn }

func (c *sourcedAddressFailureConn) execute(kind, flags uint16, body []byte) ([]netlink.Message, error) {
	if kind == unix.RTM_GETADDR {
		return nil, unix.EIO
	}
	return c.netlinkConn.execute(kind, flags, body)
}

func TestSourcedDeliveryAddressReadFailureWithdrawsRunningPair(t *testing.T) {
	r, p := sourcedDeliveryPlatform(t)
	source := prefix("2001:db8:40::/48")
	r.table.Addresses = []schema.Prefix{schema.PrefixFrom(netip.PrefixFrom(source.Addr().Next(), 128))}
	r.addresses = r.table.Assigned(nil)
	r.table.ownAnnounced = []netip.Prefix{source}
	mesh := netstack.NewRouteTable()
	mesh.Set(source, r.table.Sourced.To[0].Prefix, &netstack.Peer{ID: "gateway"})
	r.src = mesh
	if err := r.reconcile(); err != nil {
		t.Fatal(err)
	}
	sourcedDeliveryLookup(t, r, source)
	base := p.conn
	p.conn = &sourcedAddressFailureConn{netlinkConn: base}
	defer func() { p.conn = base }()
	if err := r.reconcile(); !errors.Is(err, unix.EIO) {
		t.Fatalf("address read failure was not reported: %v", err)
	}
	rules, err := p.SourcedRules()
	if err != nil {
		t.Fatal(err)
	}
	peer := sourcedPeerRule(r.table.Sourced.To[0], source, r.table.Sourced.ID)
	if slices.ContainsFunc(rules, func(rule DumpedRule) bool { return sourcedExactShape(rule, peer, r.table.Proto) }) &&
		!sourcedShadowed(rules, peer, r.table.Proto) {
		t.Fatal("an unreadable pass retained unguarded positive admission")
	}
	status, ok := r.SourcedStatus()
	if !ok || status.State != "failing" || slices.ContainsFunc(status.Answers, func(answer SourcedAnswer) bool { return answer.Kind == "tunnel" }) {
		t.Fatal("an unreadable pass still reported tunnel selection")
	}
}

func TestSourcedOrdinaryRetainsSourceOnDefaultCountingRoutes(t *testing.T) {
	r, _, _ := sourcedMirrorHarness(t)
	r.capture = true
	r.table.Sourced = nil
	source, broad := prefix("2001:db8:40::/48"), prefix("8000::/1")
	mesh := netstack.NewRouteTable()
	mesh.Set(source, broad, &netstack.Peer{ID: "gateway"})
	routes := r.desired(mesh.Snapshot(), passNetwork{})
	if !slices.ContainsFunc(routes, func(route Route) bool { return route.Destination == broad && route.Source == source }) {
		t.Fatal("Form N changed source-specific default capture")
	}
}
