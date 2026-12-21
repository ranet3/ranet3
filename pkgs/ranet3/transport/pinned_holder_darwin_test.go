// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package transport

import (
	"bytes"
	"cmp"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

// heldOn is a hub whose host holds at on the interfaces that holders answers in place of darwin, a pair's peer on loopback, and next, which wants a message to be the first the peer has not read
func heldOn(t *testing.T, network string, at netip.Addr, selection Selection, holders func() []int) (hub *Hub, remote netip.AddrPort, next func(message string)) {
	t.Helper()
	hub, err := NewHub(0, Runtime{Prepare: testPrepare(), Selection: selection})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = hub.Close() })
	hub.bind.(*darwinBind).readHeld = func() (map[netip.Addr][]int, error) { return map[netip.Addr][]int{at: holders()}, nil }
	peer := listenPeer(t, network, at.String())
	to := peer.LocalAddr().(*net.UDPAddr).AddrPort()
	return hub, netip.AddrPortFrom(to.Addr().Unmap(), to.Port()), func(message string) {
		t.Helper()
		if err := peer.SetReadDeadline(time.Now().Add(arrivalBudget)); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, readBufferSize)
		n, err := peer.Read(buf)
		if err != nil {
			t.Fatalf("%q never arrived: %v", message, err)
		}
		if want := withMarker([]byte(message)); !bytes.Equal(buf[:n], want) {
			t.Errorf("the peer read %q next, want %q", buf[:n], want)
		}
	}
}

// once another interface holds the address of a pair, a send of its mux answers ErrSourceRefused and the peer reads nothing, on the shared socket and in the hands of the socket connected to the peer, which is open until the hub hears of the change
// it sends again once the pair's interface holds the address again
func TestDarwinRefusesAPairOnceAnotherInterfaceHoldsItsAddress(t *testing.T) {
	lo, err := net.InterfaceByName("lo0")
	if err != nil {
		t.Fatal(err)
	}
	for _, family := range loopbackFamilies {
		t.Run(family.network, func(t *testing.T) {
			at, selection := netip.MustParseAddr(family.loopback), newTestSelection(lo.Index)
			var holder atomic.Int64
			holder.Store(int64(lo.Index))
			hub, remote, next := heldOn(t, family.network, at, selection, func() []int { return []int{int(holder.Load())} })
			mux, err := hub.NewMuxFrom(Pair{Local: at, Interface: lo.Index, Remote: remote})
			if err != nil {
				t.Fatal(err)
			}
			if err := mux.SendIKE([]byte("held")); err != nil {
				t.Fatal(err)
			}
			next("held")
			socket := openNow(mux).socket.Load()
			if socket == nil {
				t.Fatal("the pair opened no socket")
			}
			if err := mux.SendIKE([]byte("held, connected")); err != nil {
				t.Fatal(err)
			}
			next("held, connected")
			holder.Store(int64(lo.Index + 1))
			selection.move(lo.Index)
			if sent, kept, err := (*socket).transmit([][]byte{withMarker([]byte("moved, connected"))}, mux.Endpoint()); sent != 0 || !kept || !errors.Is(err, ErrSourceRefused) {
				t.Errorf("the connected socket sent %d from %s after another interface took it, kept %v, and answered %v, want none, kept, and %v", sent, at, kept, err, ErrSourceRefused)
			}
			hub.NetworkChanged()
			if err := mux.SendIKE([]byte("moved")); !errors.Is(err, ErrSourceRefused) {
				t.Errorf("a send from %s after another interface took it answered %v, want %v", at, err, ErrSourceRefused)
			}
			if err := hub.SendIKETo([]byte("last"), &darwinEndpoint{addr: remote}); err != nil {
				t.Fatal(err)
			}
			next("last")
			holder.Store(int64(lo.Index))
			selection.move(lo.Index)
			if err := mux.SendIKE([]byte("back")); err != nil {
				t.Fatalf("a send from %s once its interface held it again: %v", at, err)
			}
			next("back")
		})
	}
}

// where two interfaces hold the address of a pair, the pair goes by the one it names, whichever the host lists first
// a send on the shared socket names it for IPv6 and cannot for IPv4, where two pairs of the address would be one to darwin, so that one is refused
func TestDarwinPairGoesByTheInterfaceItNamesOfTwoThatHoldItsAddress(t *testing.T) {
	lo, err := net.InterfaceByName("lo0")
	if err != nil {
		t.Fatal(err)
	}
	other := lo.Index + 1
	for _, family := range loopbackFamilies {
		for _, holders := range [][]int{{lo.Index, other}, {other, lo.Index}} {
			t.Run(family.network+map[bool]string{true: ", lo0 listed first", false: ", lo0 listed second"}[holders[0] == lo.Index], func(t *testing.T) {
				at := netip.MustParseAddr(family.loopback)
				hub, remote, next := heldOn(t, family.network, at, newTestSelection(other), func() []int { return holders })
				mux, err := hub.NewMuxFrom(Pair{Local: at, Interface: lo.Index, Remote: remote})
				if err != nil {
					t.Fatal(err)
				}
				switch err := mux.SendIKE([]byte("shared")); {
				case at.Is4() && !errors.Is(err, ErrSourceRefused):
					t.Errorf("a send on the shared socket from %s, which two interfaces hold, answered %v, want %v", at, err, ErrSourceRefused)
				case at.Is6() && err != nil:
					t.Fatalf("a send on the shared socket from %s of lo0: %v", at, err)
				case at.Is6():
					next("shared")
				}
				socket := openNow(mux).socket.Load()
				if socket == nil {
					t.Fatal("the pair opened no socket")
				}
				if got := boundInterface(t, (*socket).(*darwinPair).socket); got != lo.Index {
					t.Errorf("the socket connected from %s is bound to interface %d, want lo0 %d", at, got, lo.Index)
				}
				if err := mux.SendIKE([]byte("connected")); err != nil {
					t.Fatalf("a send on the connected socket from %s of lo0: %v", at, err)
				}
				next("connected")
				bind := hub.bind.(*darwinBind)
				elsewhere := bind.keep(Pair{Local: at, Interface: other, Remote: remote}).(*darwinEndpoint)
				pin, err := bind.pinFor(elsewhere)
				if err != nil {
					t.Fatalf("a pair on the other interface that holds %s: %v", at, err)
				}
				if _, named, _, err := sentPin(pin.control); err != nil || at.Is6() && named != other || pin.index != other || bind.pairOf(elsewhere).index != other {
					t.Errorf("a pair of %s on interface %d is held on %d, named %d, %v, and connects on %d", at, other, pin.index, named, err, bind.pairOf(elsewhere).index)
				}
			})
		}
	}
}

// a socket connected for a pair is bound to the interface the pair names though the host's addresses could not be read when the hub took the pair and opened it
// a send that finds two interfaces holding the address by then leaves by the pair's own, and a pair on an interface the host lacks opens no socket
func TestDarwinConnectsAPairByItsInterfaceWhileTheHostsAddressesAreUnread(t *testing.T) {
	links, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	lo, err := net.InterfaceByName("lo0")
	if err != nil {
		t.Fatal(err)
	}
	other, absent := lo.Index+1, slices.MaxFunc(links, func(a, b net.Interface) int { return cmp.Compare(a.Index, b.Index) }).Index+1
	for _, family := range loopbackFamilies {
		for _, holders := range [][]int{{lo.Index, other}, {other, lo.Index}} {
			t.Run(family.network+map[bool]string{true: ", lo0 listed first", false: ", lo0 listed second"}[holders[0] == lo.Index], func(t *testing.T) {
				at := netip.MustParseAddr(family.loopback)
				hub, remote, next := heldOn(t, family.network, at, nil, func() []int { return holders })
				bind := hub.bind.(*darwinBind)
				read := bind.readHeld
				bind.readHeld = func() (map[netip.Addr][]int, error) { return nil, errors.New("unread") }
				lacking, err := hub.NewMuxFrom(Pair{Local: at, Interface: absent, Remote: remote})
				if err != nil {
					t.Fatal(err)
				}
				if socket := openNow(lacking).socket.Load(); socket != nil {
					t.Errorf("a pair on interface %d, which the host lacks, opened a socket bound to %d", absent, boundInterface(t, (*socket).(*darwinPair).socket))
				}
				mux, err := hub.NewMuxFrom(Pair{Local: at, Interface: lo.Index, Remote: remote})
				if err != nil {
					t.Fatal(err)
				}
				openNow(mux)
				socket := mux.pairFor(mux.Endpoint()).socket.Load()
				if socket == nil {
					t.Fatal("the pair opened no socket")
				}
				if got := boundInterface(t, (*socket).(*darwinPair).socket); got != lo.Index {
					t.Errorf("the socket connected from %s is bound to interface %d, want lo0 %d", at, got, lo.Index)
				}
				bind.readHeld = read
				if sent, kept, err := (*socket).transmit([][]byte{withMarker([]byte("read again"))}, mux.Endpoint()); sent != 1 || !kept || err != nil {
					t.Fatalf("the connected socket sent %d, kept %v: %v", sent, kept, err)
				}
				next("read again")
			})
		}
	}
}

// a send of a pair goes by the one lookup that allowed it, so where the address moves right after, the next send is the first to be refused
func TestDarwinSendOfAPairLooksItsInterfaceUpOnce(t *testing.T) {
	lo, err := net.InterfaceByName("lo0")
	if err != nil {
		t.Fatal(err)
	}
	for _, family := range loopbackFamilies {
		t.Run(family.network, func(t *testing.T) {
			at, reads := netip.MustParseAddr(family.loopback), 0
			hub, remote, next := heldOn(t, family.network, at, nil, func() []int {
				reads++
				return []int{lo.Index + 1 - reads%2}
			})
			bind := hub.bind.(*darwinBind)
			ep := bind.keep(Pair{Local: at, Interface: lo.Index, Remote: remote}).(*darwinEndpoint)
			for _, message := range []string{"first", "third"} {
				if err := bind.sendFrom(bind.socketFor(at), withMarker([]byte(message)), ep); err != nil {
					t.Fatalf("the %s send, from an address lo0 holds: %v", message, err)
				}
				next(message)
				if err := bind.sendFrom(bind.socketFor(at), withMarker([]byte("after the "+message)), ep); !errors.Is(err, ErrSourceRefused) {
					t.Errorf("the send after the %s, from an address lo0 lost, answered %v, want %v", message, err, ErrSourceRefused)
				}
			}
			if reads != 4 {
				t.Errorf("4 sends looked the host's addresses up %d times", reads)
			}
		})
	}
}

// an answer of a pair's mux to a message that reached another address of this host leaves from there or not at all, once the host lost that address too
func TestDarwinAnswerOfAPairFallsBackToNoThirdSource(t *testing.T) {
	for _, family := range loopbackFamilies {
		t.Run(family.network, func(t *testing.T) {
			hub, peer, dialed := pairHub(t, family.network, family.loopback)
			remote := peer.LocalAddr().(*net.UDPAddr).AddrPort()
			remote = netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
			mux, err := hub.NewMuxFrom(Pair{Local: netip.MustParseAddr(family.loopback), Remote: remote})
			if err != nil {
				t.Fatal(err)
			}
			if err := mux.SendIKETo([]byte("gone"), pinnedEndpoint(remote, family.gone, 0)); !errors.Is(err, ErrSourceRefused) {
				t.Errorf("an answer from %s, which no interface holds, answered %v, want %v", family.gone, err, ErrSourceRefused)
			}
			if err := dialed.SendIKE([]byte("dialed")); err != nil {
				t.Fatal(err)
			}
			readFrom(t, peer, withMarker([]byte("dialed")))
		})
	}
}

// an answer of a pair's mux goes by the interface its request came in on, and is refused once another one holds the address the request reached, though the host still has it
func TestDarwinAnswerOfAPairKeepsTheInterfaceItsRequestReached(t *testing.T) {
	lo, err := net.InterfaceByName("lo0")
	if err != nil {
		t.Fatal(err)
	}
	for _, family := range loopbackFamilies {
		t.Run(family.network, func(t *testing.T) {
			at, selection, holder := netip.MustParseAddr(family.loopback), newTestSelection(lo.Index), lo.Index
			hub, remote, next := heldOn(t, family.network, at, selection, func() []int { return []int{holder} })
			mux, err := hub.NewMuxFrom(Pair{Local: at, Interface: lo.Index, Remote: remote})
			if err != nil {
				t.Fatal(err)
			}
			request, err := (&darwinSocket{ipv6: at.Is6()}).replyEndpoint(remote, receivedControl(at.Is6(), at, lo.Index))
			if err != nil {
				t.Fatal(err)
			}
			if err := mux.SendIKETo([]byte("held"), request); err != nil {
				t.Fatal(err)
			}
			next("held")
			holder = lo.Index + 1
			selection.move(lo.Index)
			if err := mux.SendIKETo([]byte("moved"), request); !errors.Is(err, ErrSourceRefused) {
				t.Errorf("an answer from %s to a request that came in on lo0, once another interface held it, answered %v, want %v", at, err, ErrSourceRefused)
			}
			if err := hub.SendIKETo([]byte("last"), &darwinEndpoint{addr: remote}); err != nil {
				t.Fatal(err)
			}
			next("last")
		})
	}
}

// a mux of a pair keeps the interface it names toward every address of its peer
func TestDarwinPairKeepsItsInterfaceWhereverThePeerMoves(t *testing.T) {
	const named = 7
	for _, addresses := range [][3]string{{"192.0.2.10", "192.0.2.20:4500", "192.0.2.21:4500"}, {"2001:db8::10", "[2001:db8::20]:4500", "[2001:db8::21]:4500"}} {
		local, moved := netip.MustParseAddr(addresses[0]), netip.MustParseAddrPort(addresses[2])
		bind := &darwinBind{selection: newTestSelection(named), readHeld: func() (map[netip.Addr][]int, error) { return map[netip.Addr][]int{local: {named + 1}}, nil }}
		hub := &Hub{bind: bind}
		mux := &Mux{hub: hub, endpoint: bind.keep(Pair{Local: local, Interface: named, Remote: netip.MustParseAddrPort(addresses[1])})}
		if !mux.AdoptEndpoint(pinnedEndpoint(moved, local, named+1)) || mux.Endpoint().AddrPort() != moved {
			t.Fatalf("the mux sends to %s, want %s", mux.Endpoint(), moved)
		}
		if _, err := bind.pinFor(mux.Endpoint().(*darwinEndpoint)); !errors.Is(err, ErrSourceRefused) {
			t.Errorf("a send from %s, held by interface %d alone, to the moved peer of a pair on %d answered %v, want %v", local, named+1, named, err, ErrSourceRefused)
		}
	}
}
