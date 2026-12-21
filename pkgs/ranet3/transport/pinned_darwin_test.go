// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package transport

import (
	"errors"
	"net"
	"net/netip"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"
)

// a mux of a pair sends from the pair's address where darwin would choose another, on the shared socket and on the one connected to the peer
// once the host loses the address every send answers ErrSourceRefused, the peer reads nothing more, and the hub records no fallback
// the test adds an address to lo0 and removes it
func TestDarwinKeepsAPairOnItsSource(t *testing.T) {
	requireHostNet(t, "an lo0 alias")
	lo, err := net.InterfaceByName("lo0")
	if err != nil {
		t.Fatal(err)
	}
	for _, family := range []struct {
		network, loopback, alias string
		add, remove              []string
	}{
		{"udp4", "127.0.0.1", "127.0.0.78", []string{"ifconfig", "lo0", "alias", "127.0.0.78", "up"}, []string{"ifconfig", "lo0", "-alias", "127.0.0.78"}},
		{"udp6", "::1", "2001:db8:78::1", []string{"ifconfig", "lo0", "inet6", "2001:db8:78::1", "prefixlen", "128", "alias"}, []string{"ifconfig", "lo0", "inet6", "2001:db8:78::1", "-alias"}},
	} {
		t.Run(family.network, func(t *testing.T) {
			events := &eventLog{}
			hub, err := NewHub(0, Runtime{Prepare: testPrepare(), Events: events.record})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = hub.Close() })
			alias := netip.MustParseAddr(family.alias)
			if loopbackHolds(t, alias) {
				t.Skipf("lo0 holds %s already, and the alias this test removes would be its owner's", alias)
			}
			hostCommand(t, family.add...)
			added := true
			t.Cleanup(func() {
				if added {
					_ = exec.Command(family.remove[0], family.remove[1:]...).Run()
				}
			})
			waitDAD(t, "lo0")
			peer := listenPeer(t, family.network, family.loopback)
			at := peer.LocalAddr().(*net.UDPAddr).AddrPort()
			pair := Pair{Local: alias, Interface: lo.Index, Remote: netip.AddrPortFrom(at.Addr().Unmap(), at.Port())}
			mux, err := hub.NewMuxFrom(pair)
			if err != nil {
				t.Fatal(err)
			}
			want := netip.AddrPortFrom(alias, hub.port)
			if err := mux.SendIKE([]byte("shared")); err != nil {
				t.Fatal(err)
			}
			if from := readFrom(t, peer, withMarker([]byte("shared"))); from != want {
				t.Errorf("the shared socket sent from %s, want %s", from, want)
			}
			if openNow(mux).socket.Load() == nil {
				t.Fatalf("the pair from %s opened no socket", alias)
			}
			if err := mux.SendIKE([]byte("connected")); err != nil {
				t.Fatal(err)
			}
			if from := readFrom(t, peer, withMarker([]byte("connected"))); from != want {
				t.Errorf("the connected socket sent from %s, want %s", from, want)
			}
			hub.dropPairs(pairNetworkClose)
			hostCommand(t, family.remove...)
			// an alias added again since would be another owner's
			added = false
			if err := mux.SendIKE([]byte("gone")); !errors.Is(err, ErrSourceRefused) {
				t.Errorf("a send after %s went answered %v, want %v", alias, err, ErrSourceRefused)
			}
			if err := peer.SetReadDeadline(time.Now().Add(arrivalBudget)); err != nil {
				t.Fatal(err)
			}
			if err := hub.SendIKETo([]byte("last"), &darwinEndpoint{addr: pair.Remote}); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, readBufferSize)
			n, from, err := peer.ReadFromUDPAddrPort(buf)
			if err != nil {
				t.Fatal(err)
			}
			if got := string(buf[:n]); got != string(withMarker([]byte("last"))) {
				t.Errorf("after %s went the peer read %q from %s", alias, got, from)
			}
			for _, line := range events.recorded() {
				if !strings.HasPrefix(line, "transport.pair.") {
					t.Errorf("the hub recorded %q, want no fallback", line)
				}
			}
		})
	}
}

// where two interfaces hold the address of a pair, each pair leaves by the interface it names and by no other, on the socket connected to the peer and for IPv6 on the shared one
// an IPv4 send on the shared socket cannot name one, so it is refused and leaves by neither
// both hold the peer's route scoped to them, and the selection names the one that the pair does not
func TestDarwinPairsOnAnAddressTwoInterfacesHoldLeaveByTheirOwn(t *testing.T) {
	requireHostNet(t, "test utuns")
	for _, family := range underlayFamilies {
		t.Run(family.name, func(t *testing.T) {
			u, x := newTestTUN(t, uplinkV4, uplinkV6), newTestTUN(t, secondV4, secondV6)
			shared := netip.MustParseAddr(uplinkAliasV4)
			if family.peer.Is6() {
				shared = netip.MustParseAddr("2001:db8:d::1")
			}
			for i, taker := range []*testTUN{u, x} {
				take := []string{"ifconfig", taker.name, "inet6", shared.String(), "prefixlen", "128", "alias"}
				if shared.Is4() {
					// each has a far end of its own, whose routes would otherwise be one
					take = []string{"ifconfig", taker.name, "inet", shared.String(), []string{"198.51.100.11", "198.51.100.12"}[i], "netmask", "255.255.255.255", "alias"}
				}
				hostCommand(t, take...)
				waitDAD(t, taker.name)
				taker.route(t, family.wide, true)
			}
			held, err := readHeldAddresses()
			if err != nil {
				t.Fatal(err)
			}
			if got := held[shared]; len(got) != 2 || !slices.Contains(got, u.index) || !slices.Contains(got, x.index) {
				t.Fatalf("the host lists %s on interfaces %d, want %d and %d", shared, got, u.index, x.index)
			}
			peer := netip.AddrPortFrom(family.peer, underlayPort)
			for _, on := range [][2]*testTUN{{u, x}, {x, u}} {
				named, other := on[0], on[1]
				mux, err := selectedHub(t, newTestSelection(other.index)).NewMuxFrom(Pair{Local: shared, Interface: named.index, Remote: peer})
				if err != nil {
					t.Fatal(err)
				}
				message := []byte("shared, " + named.name)
				sent := datagram{peer, withMarker(message)}
				drainAll(u, x)
				err = mux.SendIKE(message)
				if shared.Is4() {
					if !errors.Is(err, ErrSourceRefused) {
						t.Errorf("a send on the shared socket of the pair naming %s answered %v, want %v", named.name, err, ErrSourceRefused)
					}
					for _, out := range departuresOf(tunQuiet, []datagram{sent}, u, x) {
						t.Errorf("the refused send of the pair naming %s came out of %s", named.name, out.by.name)
					}
				} else if err != nil {
					t.Errorf("a send on the shared socket of the pair naming %s: %v", named.name, err)
				} else {
					leftOnce(t, departuresOf(arrivalBudget, []datagram{sent}, u, x), sent, named, shared)
				}
				if openNow(mux).socket.Load() == nil {
					t.Fatalf("the pair naming %s opened no socket", named.name)
				}
				message = []byte("connected, " + named.name)
				sent = datagram{peer, withMarker(message)}
				drainAll(u, x)
				if err := mux.SendIKE(message); err != nil {
					t.Fatalf("a send on the connected socket of the pair naming %s: %v", named.name, err)
				}
				leftOnce(t, departuresOf(arrivalBudget, []datagram{sent}, u, x), sent, named, shared)
			}
		})
	}
}
