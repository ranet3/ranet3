// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build darwin

package transport

import (
	"bytes"
	"errors"
	"net"
	"net/netip"
	"slices"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/underlay"
)

// scopedListener is a hub with no selection whose IPv4 listener something else than the hub scoped to lo0, and lo0's index
func scopedListener(t *testing.T) (loopbackShared, int) {
	t.Helper()
	loopback, err := net.InterfaceByName("lo0")
	if err != nil {
		t.Fatal(err)
	}
	l := overLoopback(t, "udp4", "127.0.0.1", nil)
	if err := underlay.Scope(l.socket.raw, false, loopback.Index); err != nil {
		t.Fatal(err)
	}
	return l, loopback.Index
}

// keeps asserts that the listener is still scoped to index and released no route
func (l loopbackShared) keeps(t *testing.T, index int, after string) {
	t.Helper()
	if got, released := boundInterface(t, l.socket), l.released.Load(); got != index || released != 0 {
		t.Errorf("after %s the listener is scoped to interface %d and released its route %d times, want %d and none", after, got, released, index)
	}
}

// sends from a pin and from the kernel's choice of source, in turn, leave the IPv4 listener of a hub with no selection on the interface it was scoped to
func TestDarwinListenerWithNoSelectionKeepsItsInterface(t *testing.T) {
	l, index := scopedListener(t)
	source := netip.MustParseAddr("127.0.0.1")
	unpinned, pinned := &darwinEndpoint{addr: l.to}, pinnedEndpoint(l.to, source, 0)
	for _, step := range []struct {
		name string
		ep   *darwinEndpoint
	}{
		{"a send with no pin", unpinned},
		{"an answer from a pin", pinned},
		{"a send with no pin behind the answer", unpinned},
	} {
		l.send(t, step.ep, step.name, source)
		l.keeps(t, index, step.name)
	}
}

// the check before a write and the one after a write another send's key overtook release the route of every shared socket but the IPv4 one of a hub with no selection
func TestDarwinOnlyAnIPv4ListenerWithNoSelectionKeepsItsInterface(t *testing.T) {
	loopback, err := net.InterfaceByName("lo0")
	if err != nil {
		t.Fatal(err)
	}
	for _, family := range loopbackFamilies {
		for _, hub := range []struct {
			name      string
			selection Selection
		}{
			{"no selection", nil},
			{"a selection naming lo0", newTestSelection(loopback.Index)},
		} {
			for _, check := range []struct {
				name string
				run  func(*darwinBind, *darwinSocket, int64) error
			}{
				{"before a write", (*darwinBind).beforeWrite},
				{"after a write", (*darwinBind).afterWrite},
			} {
				t.Run(family.network+", "+hub.name+", "+check.name, func(t *testing.T) {
					l := overLoopback(t, family.network, family.loopback, hub.selection)
					if err := underlay.Scope(l.socket.raw, l.socket.ipv6, loopback.Index); err != nil {
						t.Fatal(err)
					}
					if err := check.run(l.bind, l.socket, int64(loopback.Index)); err != nil {
						t.Fatal(err)
					}
					if hub.selection == nil && !l.socket.ipv6 {
						l.keeps(t, loopback.Index, "a change of key")
						return
					}
					if got, released := boundInterface(t, l.socket), l.released.Load(); got != 0 || released != 1 {
						t.Errorf("after a change of key the socket is scoped to interface %d and released its route %d times, want none and once", got, released)
					}
				})
			}
		}
	}
}

// a pin no interface holds falls back on the IPv4 listener of a hub with no selection, though the route an earlier send to the peer cached would carry it
func TestDarwinPinNoInterfaceHoldsFallsBackWithoutARelease(t *testing.T) {
	l, index := scopedListener(t)
	events := &eventLog{}
	l.bind.events = events.record
	source := netip.MustParseAddr("127.0.0.1")
	l.send(t, &darwinEndpoint{addr: l.to}, "the send that caches the route", source)
	pinned := pinnedEndpoint(l.to, underlayV4.gone, 0)
	for _, payload := range []string{"an answer from a pin no interface holds", "the answer after it"} {
		l.send(t, pinned, payload, source)
		l.keeps(t, index, payload)
	}
	want := []string{"transport.endpoint.unpinned endpoint=" + pinned.String() + " errno=EADDRNOTAVAIL"}
	if got := events.recorded(); !slices.Equal(got, want) {
		t.Errorf("the hub recorded %q, want %q", got, want)
	}
}

// a pin a read finds on no interface carries no send on the IPv4 listener of a hub with no selection, though the kernel would still take one from it
func TestDarwinPinFoundGoneCarriesNoSend(t *testing.T) {
	l, index := scopedListener(t)
	events := &eventLog{}
	l.bind.events = events.record
	l.bind.readHeld = func() (map[netip.Addr][]int, error) { return nil, nil }
	source := netip.MustParseAddr("127.0.0.1")
	pinned := pinnedEndpoint(l.to, source, 0)
	l.send(t, pinned, "an answer from a pin found gone", source)
	l.keeps(t, index, "the answer")
	want := []string{"transport.endpoint.unpinned endpoint=" + pinned.String() + " errno=EADDRNOTAVAIL"}
	if got := events.recorded(); !slices.Equal(got, want) {
		t.Errorf("the hub recorded %q, want %q", got, want)
	}
}

// an address found gone that is back before the next send carries that send, whether its pin may fall back or is kept and was refused meanwhile
// RFC 7296 section 2.11: "It MUST specify the address and port at which the request was received as the source address and port in the response."
func TestDarwinPinBackSinceItsLookCarriesItsSend(t *testing.T) {
	source := netip.MustParseAddr("127.0.0.1")
	for _, test := range []struct {
		name string
		kept bool
	}{
		{"a pin that may fall back", false},
		{"a kept pin", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			l, index := scopedListener(t)
			events := &eventLog{}
			l.bind.events = events.record
			reads, held := 0, map[netip.Addr][]int{}
			l.bind.readHeld = func() (map[netip.Addr][]int, error) {
				reads++
				return held, nil
			}
			pinned := pinnedEndpoint(l.to, source, 0)
			pinned.kept = test.kept
			if key := l.bind.pinned(pinned).key(); key != unheldPin || reads != 1 {
				t.Fatalf("the look keys the pin %d after %d reads, want %d after 1, so this proves nothing", key, reads, unheldPin)
			}
			if test.kept {
				if err := l.bind.Send([][]byte{[]byte("a send while the address is gone")}, pinned); !errors.Is(err, ErrSourceRefused) {
					t.Fatalf("a send from a kept pin no interface holds ended with %v, want %v", err, ErrSourceRefused)
				}
			}
			held[source] = []int{index}
			l.send(t, pinned, "an answer once the address is back", source)
			l.keeps(t, index, "the answer")
			if got := events.recorded(); len(got) != 0 || pinned.unpinned.Load() {
				t.Errorf("the answer left the pin %s, which the host holds again, and the hub recorded %q", source, got)
			}
			if pin := l.bind.pinned(pinned); pin.index != index {
				t.Errorf("behind the answer interface %d holds the pin, want %d", pin.index, index)
			}
		})
	}
}

// a pin no interface holds is looked up once on a hub with no selection, however many asks that send nothing follow
func TestDarwinPinNoInterfaceHoldsIsLookedUpOnce(t *testing.T) {
	reads := 0
	bind := &darwinBind{readHeld: func() (map[netip.Addr][]int, error) {
		reads++
		return nil, nil
	}}
	ep := pinnedEndpoint(netip.MustParseAddrPort("198.51.100.1:4500"), netip.MustParseAddr("192.0.2.7"), 0)
	for range 2 {
		if key := bind.pinned(ep).key(); key != unheldPin {
			t.Errorf("a pin no interface holds is keyed %d, want %d", key, unheldPin)
		}
	}
	if reads != 1 {
		t.Errorf("2 asks for a pin no interface holds read the host's addresses %d times, want once", reads)
	}
}

// a pin sends while the host's addresses cannot be read, which says nothing of whether the host holds it
func TestDarwinPinWhoseAddressesAreUnreadIsKept(t *testing.T) {
	l, index := scopedListener(t)
	reads := 0
	l.bind.readHeld = func() (map[netip.Addr][]int, error) {
		reads++
		return nil, errors.New("the dump failed")
	}
	source := netip.MustParseAddr("127.0.0.1")
	pinned := pinnedEndpoint(l.to, source, 0)
	for _, payload := range []string{"an answer", "the answer after it"} {
		l.send(t, pinned, payload, source)
		l.keeps(t, index, payload)
	}
	if pinned.unpinned.Load() {
		t.Errorf("the sends left the pin %s, which no read found gone", source)
	}
	if reads != 2 {
		t.Errorf("2 sends whose reads failed read the host's addresses %d times, want once each", reads)
	}
	if pin := l.bind.pinned(pinned); !bytes.Equal(pin.control, pinned.control) {
		t.Errorf("behind a failed read a send from the pin carries %x, want %x", pin.control, pinned.control)
	}
}
