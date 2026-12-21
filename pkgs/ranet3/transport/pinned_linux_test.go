// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package transport

import (
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// a mux of a pair sends from the pair's address where the kernel would choose another
// once linux refuses the address or the interface, every send answers ErrSourceRefused, and none leaves from another source
// IKE repeats a message it could not route, so the answer matches none of the errnos it does so after
// the refusals are those of an address gone, an interface gone and a source with no route to the peer
func TestMuxOfAPairNeverLeavesItsSource(t *testing.T) {
	for name, test := range map[string]struct {
		local, chosen, remote string
		refuse                func(*fakeKernel)
	}{
		"IPv4 address gone":   {"192.0.2.10", "192.0.2.2", "192.0.2.20:4500", func(k *fakeKernel) { k.release("192.0.2.10") }},
		"IPv6 address gone":   {"2001:db8::10", "2001:db8::2", "[2001:db8::20]:4500", func(k *fakeKernel) { k.release("2001:db8::10") }},
		"IPv4 interface gone": {"192.0.2.10", "192.0.2.2", "192.0.2.20:4500", func(k *fakeKernel) { k.unplug(2) }},
		"IPv6 interface gone": {"2001:db8::10", "2001:db8::2", "[2001:db8::20]:4500", func(k *fakeKernel) { k.unplug(2) }},
		"no route":            {"192.0.2.10", "192.0.2.2", "192.0.2.20:4500", func(k *fakeKernel) { k.pinnedErrno = unix.EHOSTUNREACH }},
	} {
		t.Run(name, func(t *testing.T) {
			kernel := newFakeKernel()
			kernel.hold(test.local, 2)
			kernel.hold(test.chosen, 3)
			events := &eventLog{}
			hub := kernelHub(kernel, events)
			local := netip.MustParseAddr(test.local)
			mux, err := hub.NewMuxFrom(Pair{Local: local, Interface: 2, Remote: netip.MustParseAddrPort(test.remote)})
			if err != nil {
				t.Fatal(err)
			}
			if source, index, _, _ := parseSendControl(mux.Endpoint().(*udpEndpoint).control); source != local || index != 2 || mux.Endpoint().Local() != local {
				t.Errorf("the sends name %s at interface %d and the endpoint %s, want %s at 2", source, index, mux.Endpoint().Local(), local)
			}
			if err := mux.SendIKE([]byte("first")); err != nil {
				t.Fatal(err)
			}
			if err := mux.SendESPBatch(numbered(8, 1400)); err != nil {
				t.Fatal(err)
			}
			test.refuse(kernel)
			for range 2 {
				for send, err := range map[string]error{
					"an IKE message": mux.SendIKE([]byte("later")),
					"an ESP batch":   mux.SendESPBatch(numbered(8, 1400)),
				} {
					if !errors.Is(err, ErrSourceRefused) {
						t.Errorf("%s answered %v, want %v", send, err, ErrSourceRefused)
					}
					for _, errno := range []unix.Errno{unix.EHOSTUNREACH, unix.ENETUNREACH, unix.ENOBUFS} {
						if errors.Is(err, errno) {
							t.Errorf("%s answered %v, which matches %s", send, err, unix.ErrnoName(errno))
						}
					}
				}
			}
			sent := kernel.datagrams()
			if len(sent) != 9 {
				t.Errorf("%d datagrams left, want the 9 before the refusal", len(sent))
			}
			if i := slices.IndexFunc(sent, func(d sentDatagram) bool { return d.from != local }); i >= 0 {
				t.Errorf("datagram %d left from %s, want %s", i, sent[i].from, local)
			}
			if got := events.recorded(); len(got) != 0 {
				t.Errorf("the hub recorded %q, want no fallback", got)
			}
		})
	}
}

// the octet that opens a firewall, the shared socket's messages and those of the socket connected to the peer all leave from the pair's address, which linux would not choose for the peer
// the near end holds two addresses of each family on the peer's prefix, as a host with a temporary IPv6 address does
// once the host loses the address a send answers ErrSourceRefused, and the far end reads nothing more
func TestKernelKeepsAPairOnItsSource(t *testing.T) {
	far, link, netlink := vethPair(t, 1, pairAddresses)
	events := &eventLog{}
	hub, err := NewHub(0, Runtime{Prepare: testPrepare(), Events: events.record})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = hub.Close() })
	for i, address := range farAddresses {
		peer := far.listeners[i]
		remote := netip.AddrPortFrom(address.Addr(), uint16(peer.LocalAddr().(*net.UDPAddr).Port))
		chosen, err := hub.bind.(*udpBind).routeSource([]string{"udp4", "udp6"}[i], remote)
		if err != nil {
			t.Fatal(err)
		}
		pinned := pairAddresses[2*i]
		if pinned.Addr() == chosen {
			pinned = pairAddresses[2*i+1]
		}
		pair := Pair{Local: pinned.Addr(), Interface: link.Index, Remote: remote}
		mux, err := hub.NewMuxFrom(pair)
		if err != nil {
			t.Fatal(err)
		}
		expected, err := hub.Expect(pair, readTag(1))
		if err != nil {
			t.Fatal(err)
		}
		want := netip.AddrPortFrom(pinned.Addr(), hub.port)
		for range 2 {
			if err := expected.Open(); err != nil {
				t.Fatal(err)
			}
			if from := readFrom(t, peer, []byte{natKeepaliveByte}); from != want {
				t.Errorf("the octet came from %s, want %s", from, want)
			}
		}
		if err := mux.SendIKE([]byte("shared")); err != nil {
			t.Fatal(err)
		}
		if from := readFrom(t, peer, withMarker([]byte("shared"))); from != want {
			t.Errorf("the shared socket sent from %s, want %s", from, want)
		}
		if openNow(mux).socket.Load() == nil {
			t.Fatalf("the pair from %s opened no socket", pinned)
		}
		if err := mux.SendIKE([]byte("connected")); err != nil {
			t.Fatal(err)
		}
		if from := readFrom(t, peer, withMarker([]byte("connected"))); from != want {
			t.Errorf("the connected socket sent from %s, want %s", from, want)
		}
		if err := netlink.unconfigure(link.Index, pinned); err != nil {
			t.Fatalf("remove %s: %v", pinned, err)
		}
		hub.NetworkChanged()
		for name, err := range map[string]error{"a message": mux.SendIKE([]byte("gone")), "the octet": expected.Open()} {
			if !errors.Is(err, ErrSourceRefused) {
				t.Errorf("%s after %s went answered %v, want %v", name, pinned, err, ErrSourceRefused)
			}
		}
		// linux delivers over a veth pair in order, so a datagram of the refused send would arrive ahead of this one
		if err := hub.SendIKETo([]byte("last"), dialed(remote.String())); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, readBufferSize)
		if err := peer.SetReadDeadline(time.Now().Add(arrivalBudget)); err != nil {
			t.Fatal(err)
		}
		n, from, err := peer.ReadFromUDPAddrPort(buf)
		if err != nil {
			t.Fatal(err)
		}
		if got := string(buf[:n]); got != string(withMarker([]byte("last"))) {
			t.Errorf("after %s went the far end read %q from %s", pinned, got, from)
		}
	}
	if got := events.recorded(); slices.ContainsFunc(got, func(line string) bool { return !strings.HasPrefix(line, "transport.pair.") }) {
		t.Errorf("the hub recorded %q, want no fallback", got)
	}
}
