// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package transport

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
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

// a request names the interface it came in on, also once another interface holds the address it reached
// the address moves from the veth to a dummy link, and the far end still sends to it over the veth, by the neighbor it learned ahead of the move
func TestRequestNamesTheInterfaceItCameInOn(t *testing.T) {
	far, link, netlink := vethPair(t, 1, pairAddresses)
	elsewhere, err := netlink.dummyLink("elsewhere")
	if err != nil {
		t.Fatal(err)
	}
	hub, err := NewHub(0, Runtime{Prepare: testPrepare()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = hub.Close() })
	for i, address := range farAddresses {
		peer, moved := far.listeners[i], pairAddresses[2*i+1]
		remote := netip.AddrPortFrom(address.Addr(), uint16(peer.LocalAddr().(*net.UDPAddr).Port))
		expected, err := hub.Expect(Pair{Local: moved.Addr(), Remote: remote}, readTag(1))
		if err != nil {
			t.Fatal(err)
		}
		at := netip.AddrPortFrom(moved.Addr(), hub.port)
		request := func(holder string) {
			t.Helper()
			if _, err := peer.WriteToUDPAddrPort(withMarker(taggedMessage(7, 1)), at); err != nil {
				t.Fatal(err)
			}
			if first := firstUnclaimed(t, expected.Unclaimed(), at); first.Interface != link.Index {
				t.Errorf("a request to %s, held by %s, names interface %d, want the veth's %d", at, holder, first.Interface, link.Index)
			}
		}
		request("the veth")
		if err := netlink.unconfigure(link.Index, moved); err != nil {
			t.Fatalf("remove %s from the veth: %v", moved, err)
		}
		if err := netlink.configure(elsewhere, []netip.Prefix{netip.PrefixFrom(moved.Addr(), moved.Addr().BitLen())}); err != nil {
			t.Fatalf("give %s to the dummy link: %v", moved, err)
		}
		awaitLocalRoute(t, moved.Addr())
		request("the dummy link")
	}
}

// awaitLocalRoute returns once linux takes a datagram to address, which a link of this namespace was just given, as the host's own
// linux answers the request for a new IPv6 address ahead of its local route, and a namespace that forwards nothing drops a datagram that comes in between
func awaitLocalRoute(t *testing.T, address netip.Addr) {
	t.Helper()
	if address.Is4() {
		return
	}
	host := fmt.Sprintf("%x 80 ", address.AsSlice())
	for deadline := time.Now().Add(arrivalBudget); ; time.Sleep(pollInterval) {
		routes, err := os.ReadFile("/proc/thread-self/net/ipv6_route")
		if err != nil {
			t.Fatal(err)
		}
		for line := range strings.Lines(string(routes)) {
			// a route's line ends with its flags and its link
			if fields := strings.Fields(line); len(fields) == 10 && strings.HasPrefix(line, host) {
				if flags, err := strconv.ParseUint(fields[8], 16, 32); err == nil && flags&unix.RTF_LOCAL != 0 {
					return
				}
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("linux has no local route of %s after %s", address, arrivalBudget)
		}
	}
}

// arrivals of a pair's peer, from each of its addresses to each of this host's, and where the pair's mux sends after it adopted one
// an address of the other family leaves the mux where it is, since the source it keeps reaches none there
var pairArrivals = []struct {
	name     string
	from, at int
	to       int
}{
	{"the peer at the pair's address", 0, 0, 0},
	{"the peer at another address of this host", 0, 1, 0},
	{"the peer from another port", 1, 0, 1},
	{"the peer from another port at another address of this host", 1, 1, 1},
	{"the peer from another address", 2, 0, 2},
	{"the peer from another address at another address of this host", 2, 1, 2},
	{"the peer from an address of the other family", 3, 2, 0},
}

// a mux of a pair follows its peer to another address and port and sends there from the pair's source alone, whichever address of this host the peer reached
// it answers a message at the address the message reached, as RFC 7296 section 2.11 has it: "MUST respond to the address and port from which the request was received"
// once the host loses the pair's address, a send and an answer to a message that reached it leave from no other
func TestMuxOfAPairKeepsItsSourceWhereverThePeerMoves(t *testing.T) {
	for family, places := range map[string]struct {
		here  [3]string
		peers [4]string
	}{
		"IPv4": {[3]string{"192.0.2.10", "192.0.2.11", "2001:db8::10"}, [4]string{"192.0.2.20:4500", "192.0.2.20:4600", "192.0.2.21:4500", "[2001:db8::20]:4500"}},
		"IPv6": {[3]string{"2001:db8::10", "2001:db8::11", "192.0.2.10"}, [4]string{"[2001:db8::20]:4500", "[2001:db8::20]:4600", "[2001:db8::21]:4500", "192.0.2.20:4500"}},
	} {
		for _, arrival := range pairArrivals {
			for _, index := range []int{0, 2} {
				t.Run(family+", "+arrival.name+map[bool]string{true: ", no interface named"}[index == 0], func(t *testing.T) {
					kernel := newFakeKernel()
					for _, address := range places.here {
						kernel.hold(address, 2)
					}
					hub := kernelHub(kernel, &eventLog{})
					local, reached := netip.MustParseAddr(places.here[0]), netip.MustParseAddr(places.here[arrival.at])
					mux, err := hub.NewMuxFrom(Pair{Local: local, Interface: index, Remote: netip.MustParseAddrPort(places.peers[0])})
					if err != nil {
						t.Fatal(err)
					}
					arrived := arrivedFrom(places.peers[arrival.from], places.here[arrival.at], 2)
					if moved := mux.AdoptEndpoint(arrived); moved != (arrival.to != 0) {
						t.Errorf("the adoption reported moved %v", moved)
					}
					if _, at, _, _ := parseSendControl(mux.Endpoint().(*udpEndpoint).control); at != index {
						t.Errorf("the sends name interface %d, want %d", at, index)
					}
					sends := func(what string, send func([]byte, Endpoint) error, to string, from netip.Addr) {
						t.Helper()
						before := len(kernel.datagrams())
						if err := send([]byte(what), arrived); err != nil {
							t.Fatalf("%s: %v", what, err)
						}
						sent := kernel.datagrams()[before:]
						if len(sent) != 1 || sent[0].to != netip.MustParseAddrPort(to) || sent[0].from != from {
							t.Errorf("%s left as %v, want one from %s to %s", what, sent, from, to)
						}
					}
					message := func(raw []byte, _ Endpoint) error { return mux.SendIKE(raw) }
					sends("a message", message, places.peers[arrival.to], local)
					sends("an answer", mux.SendIKETo, places.peers[arrival.from], reached)
					kernel.release(places.here[0])
					before := len(kernel.datagrams())
					if err := mux.SendIKE([]byte("gone")); !errors.Is(err, ErrSourceRefused) {
						t.Errorf("a message after %s went answered %v, want %v", local, err, ErrSourceRefused)
					}
					if err := mux.SendIKETo([]byte("gone"), arrived); reached == local && !errors.Is(err, ErrSourceRefused) {
						t.Errorf("an answer after %s went answered %v, want %v", local, err, ErrSourceRefused)
					}
					for _, sent := range kernel.datagrams()[before:] {
						if reached == local || sent.from != reached {
							t.Errorf("a datagram left from %s after %s went", sent.from, local)
						}
					}
				})
			}
		}
	}
}

// an answer of a pair's mux to a message that reached another address of this host leaves from there or not at all
// once the host lost that address, neither the pair's own nor the source the kernel would choose stands in for it
func TestAnswerOfAPairFallsBackToNoThirdSource(t *testing.T) {
	for family, places := range map[string]struct{ local, reached, chosen, peer, moved string }{
		"IPv4": {"192.0.2.10", "192.0.2.11", "192.0.2.12", "192.0.2.20:4500", "192.0.2.21:4500"},
		"IPv6": {"2001:db8::10", "2001:db8::11", "2001:db8::12", "[2001:db8::20]:4500", "[2001:db8::21]:4500"},
	} {
		for _, from := range []string{places.peer, places.moved} {
			t.Run(family+" from "+from, func(t *testing.T) {
				kernel := newFakeKernel()
				for _, address := range []string{places.local, places.reached, places.chosen} {
					kernel.hold(address, 2)
				}
				events := &eventLog{}
				mux, err := kernelHub(kernel, events).NewMuxFrom(Pair{Local: netip.MustParseAddr(places.local), Interface: 2, Remote: netip.MustParseAddrPort(places.peer)})
				if err != nil {
					t.Fatal(err)
				}
				arrived := arrivedFrom(from, places.reached, 2)
				kernel.release(places.reached)
				if err := mux.SendIKETo([]byte("answer"), arrived); !errors.Is(err, ErrSourceRefused) {
					t.Errorf("an answer from %s, which the host lost, answered %v, want %v", places.reached, err, ErrSourceRefused)
				}
				for _, sent := range kernel.datagrams() {
					t.Errorf("an answer to a message that reached %s left from %s", places.reached, sent.from)
				}
				if err := mux.SendIKE([]byte("next")); err != nil {
					t.Errorf("the mux's own send after the refused answer: %v", err)
				}
				if got := events.recorded(); len(got) != 0 {
					t.Errorf("the hub recorded %q, want no fallback", got)
				}
			})
		}
	}
}

// a link-local peer keeps its zone where the mux of a pair follows it
func TestMuxOfAPairFollowsALinkLocalPeer(t *testing.T) {
	kernel := newFakeKernel()
	kernel.hold("fe80::10", 2)
	mux, err := kernelHub(kernel, &eventLog{}).NewMuxFrom(Pair{Local: netip.MustParseAddr("fe80::10"), Interface: 2, Remote: netip.MustParseAddrPort("[fe80::20%2]:4500")})
	if err != nil {
		t.Fatal(err)
	}
	moved := arrivedFrom("[fe80::21%2]:4500", "fe80::10", 2)
	if !mux.AdoptEndpoint(moved) || !SamePeer(mux.Endpoint(), moved) {
		t.Errorf("the mux sends to %s, want %s", mux.Endpoint(), moved)
	}
}
