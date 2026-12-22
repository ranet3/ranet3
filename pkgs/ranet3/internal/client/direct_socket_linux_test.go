// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package client

import (
	"net"
	"net/netip"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/netnstest"
	"ranet3.com/pkgs/ranet3/transport"
)

// one whole attempt over the kernel's sockets between two hosts on one link, as the memory network has it in every other test
func TestDirectSessionOverSockets(t *testing.T) {
	netnstest.EnterEmpty(t)
	for family, name := range []string{"IPv6", "IPv4"} {
		t.Run(name, func(t *testing.T) {
			specs, hosts := nodeSpecs(2), []*netnstest.Thread{netnstest.StartThread(t), netnstest.StartThread(t)}
			for i, host := range hosts {
				specs[i].link = specs[i].link[family:][:1]
				if err := host.Do(func() error {
					netlink, err := netnstest.OpenNetlink()
					if err != nil {
						return err
					}
					defer netlink.Close()
					if i == 0 {
						if err := netlink.AddVeth("lan", "lan", 0, hosts[1].Path); err != nil {
							return err
						}
					}
					return netlink.AddAddresses("lan", netip.MustParsePrefix(specs[i].link[0]))
				}); err != nil {
					t.Fatal(err)
				}
			}
			m := newDirectMeshOn(t, nil, func(node int) (hub *transport.Hub, err error) {
				err = hosts[node].Do(func() error {
					hub, err = transport.NewHub(0, transport.Runtime{Prepare: testPrepare()})
					return err
				})
				return hub, err
			}, specs...)
			for i, n := range m.nodes {
				n.direct.interfaceOf = func(name string) (iface *net.Interface, err error) {
					err = hosts[i].Do(func() error { iface, err = net.InterfaceByName(name); return err })
					return iface, err
				}
			}
			m.starts(t)
			near, far := m.nodes[0], m.nodes[1]
			near.demands <- far.in6()
			waitFor(t, convergeBudget, "the direct session", func() bool { return near.directWith(far.id) != nil && far.directWith(near.id) != nil })
			at, other := paired(t, near, far)
			for end, live := range map[*directNode]*liveSession{near: at, far: other} {
				peer := map[*directNode]*directNode{near: far, far: near}[end]
				if mux := live.session.Mux().Endpoint(); mux.Local() != end.linked()[0].Addr() || mux.AddrPort() != peer.linked()[0] {
					t.Errorf("%s sends from %s to %s, want %s to %s", end.id, mux.Local(), mux.AddrPort(), end.linked()[0].Addr(), peer.linked()[0])
				}
			}
			waitFor(t, convergeBudget, "the end of the exchange", func() bool { return near.underWay() == 0 && far.underWay() == 0 })
			if err := at.session.DeleteIKE(); err != nil {
				t.Errorf("the Delete of the session drew no answer: %v", err)
			}
			_ = at.session.Mux().Close()
			waitFor(t, convergeBudget, "the end of the session", func() bool { return near.directWith(far.id) == nil && far.directWith(near.id) == nil })
		})
	}
}
