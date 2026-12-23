// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package client

import (
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/netnstest"
	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

const (
	discoveryDummy = "lan0"
	// linkSignalBudget outlasts a settle window and its read on a loaded machine
	linkSignalBudget = 5 * time.Second
)

// watchedDiscovery is a discovery that reads its links from the watch of the namespace t runs in, on one broadcast link made there
type watchedDiscovery struct {
	*discovery
	netlink netnstest.Netlink
	watch   *kernel.NetworkWatch
}

func newWatchedDiscovery(t *testing.T) *watchedDiscovery {
	t.Helper()
	netnstest.EnterEmpty(t)
	n, err := netnstest.OpenNetlink()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(n.Close)
	w := &watchedDiscovery{netlink: n}
	w.make(t)
	if w.watch, err = kernel.WatchNetwork(nil, "", nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = w.watch.Close() })
	c := &Client{events: events.New(), network: w.watch, privateKeys: []trustdoc.DeviceSigner{testSigner(discoveryKey(1))}, sessions: newSessionSet()}
	c.serving.Store(discoveryView(discoveryIndex(t, discoveryKey(2)), true))
	w.discovery = newDiscovery(c)
	c.discovery = w.discovery
	w.random = rand.New(rand.NewPCG(123, 456))
	w.transmit = func([]byte, int, netip.Addr, netip.AddrPort) error { return nil }
	w.sync(time.Now())
	if w.links[discoveryDummy] == nil {
		t.Fatalf("discovery holds no link on %s: %s", discoveryDummy, w.reason)
	}
	return w
}

// make adds the link, gives it the discovery address and brings it up
func (w *watchedDiscovery) make(t *testing.T) {
	t.Helper()
	body := slices.Concat(netnstest.IfInfo(0, 0), netnstest.Attr(unix.IFLA_IFNAME, netnstest.CString(discoveryDummy)),
		netnstest.Attr(unix.IFLA_LINKINFO, netnstest.Attr(unix.IFLA_INFO_KIND, netnstest.CString("dummy"))))
	if err := w.netlink.Request(unix.RTM_NEWLINK, unix.NLM_F_CREATE|unix.NLM_F_EXCL, body); err != nil {
		t.Fatal(err)
	}
	if err := w.netlink.AddAddresses(discoveryDummy, discoveryPrefix); err != nil {
		t.Fatal(err)
	}
}

func (w *watchedDiscovery) index(t *testing.T) int {
	t.Helper()
	iface, err := net.InterfaceByName(discoveryDummy)
	if err != nil {
		t.Fatal(err)
	}
	return iface.Index
}

// follow has discovery take each change the watch signals, as followNetwork wakes it, until it holds the link under index
func (w *watchedDiscovery) follow(t *testing.T, index int) {
	t.Helper()
	deadline := time.After(linkSignalBudget)
	for {
		if link := w.links[discoveryDummy]; link != nil && link.index == index {
			return
		}
		select {
		case <-w.watch.Changes():
			w.sync(time.Now())
		case <-deadline:
			if link := w.links[discoveryDummy]; link != nil {
				t.Fatalf("discovery holds %s under index %d, want index %d", discoveryDummy, link.index, index)
			}
			t.Fatalf("discovery holds no link on %s, want one under index %d", discoveryDummy, index)
		}
	}
}

// a link deleted and made again under its name and address is another link to the kernel, which delivers its datagrams under the new index
func TestDiscoveryFollowsLinkMadeAnew(t *testing.T) {
	w := newWatchedDiscovery(t)
	before := w.index(t)
	if err := netnstest.DelLink(discoveryDummy); err != nil {
		t.Fatal(err)
	}
	w.make(t)
	after := w.index(t)
	if after == before {
		t.Fatalf("the link kept index %d", before)
	}
	w.follow(t, after)
}

// a link that is down for a moment stays a discovery link or comes back, whatever wakes discovery meanwhile
func TestDiscoveryKeepsLinkThatFlaps(t *testing.T) {
	w := newWatchedDiscovery(t)
	index := w.index(t)
	flags := func(up uint32) {
		t.Helper()
		body := netnstest.IfInfo(index, unix.IFF_UP)
		copy(body[8:12], netnstest.U32(up))
		if err := w.netlink.Request(unix.RTM_NEWLINK, 0, body); err != nil {
			t.Fatal(err)
		}
	}
	flags(0)
	w.sync(time.Now())
	flags(unix.IFF_UP)
	w.follow(t, index)
}
