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
	// linkMoveTries bounds how often a test moves the link until the watch reads no state between
	linkMoveTries = 10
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

// watchedIndex is the index of the link in state, 0 where state has no such link
func watchedIndex(state kernel.NetworkState) int {
	for _, link := range state.IPv4.Links {
		if link.Name == discoveryDummy {
			return link.Index
		}
	}
	return 0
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
// the index alone tells the two apart where the watch reads both in one change
// on a machine that stalls it can read the host without the link first, a try that says nothing of the index and is made again
func TestDiscoveryFollowsLinkMadeAnew(t *testing.T) {
	w := newWatchedDiscovery(t)
	for range linkMoveTries {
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
		if _, last := w.watch.State(); watchedIndex(last.Before) == before && watchedIndex(last.After) == after {
			return
		}
	}
	t.Fatalf("the watch read a state between the two links in each of %d tries", linkMoveTries)
}

// a link that is down for a moment stays a discovery link while the watch still has it, whatever wakes discovery, since no signal would bring it back
// on a machine that stalls the watch can read the link down before discovery looks, a try that says nothing and is made again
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
	watched := func() bool {
		state, _ := w.watch.State()
		return watchedIndex(state) == index
	}
	for range linkMoveTries {
		flags(0)
		w.sync(time.Now())
		kept := watched()
		flags(unix.IFF_UP)
		if kept {
			if link := w.links[discoveryDummy]; link == nil || link.index != index {
				t.Fatalf("discovery let go of %s, which the watch still has under index %d", discoveryDummy, index)
			}
			return
		}
		waitFor(t, linkSignalBudget, "the watch reading the link up again", watched)
		w.sync(time.Now())
	}
	t.Fatalf("the watch read the link down in each of %d tries", linkMoveTries)
}
