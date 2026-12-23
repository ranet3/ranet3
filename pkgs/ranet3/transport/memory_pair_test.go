// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package transport

import (
	"bytes"
	"errors"
	"net/netip"
	"runtime"
	"testing"
	"time"
)

const memoryPairWait = 10 * time.Second

// openedPair is two hubs of one network, the first sending over a mux and an octet that keep to an address of its own
type openedPair struct {
	near, far *Hub
	mux       *Mux
	expected  *Expected
	listening <-chan Unclaimed
}

func openPair(t *testing.T, open func() (*Hub, error), local, remote netip.Addr) openedPair {
	t.Helper()
	var p openedPair
	for _, hub := range []**Hub{&p.near, &p.far} {
		opened, err := open()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = opened.Close() })
		*hub = opened
	}
	p.listening = p.far.Listen()
	pair := Pair{Local: local, Remote: netip.AddrPortFrom(remote, p.far.port)}
	var err error
	if p.mux, err = p.near.NewMuxFrom(pair); err != nil {
		t.Fatal(err)
	}
	if p.expected, err = p.near.Expect(pair, readTag(1)); err != nil {
		t.Fatal(err)
	}
	return p
}

// a hub of a memory network sends from the address of a pair as one of the kernel's sockets does, takes the answer there, and refuses an address its host does not hold
func TestMemoryNetworkKeepsAPairAsTheKernelDoes(t *testing.T) {
	loopback4, loopback6 := netip.MustParseAddr("127.0.0.1"), netip.IPv6Loopback()
	second := loopback4
	if runtime.GOOS == "linux" {
		// linux holds all of 127.0.0.0/8, and leaves from the first for this peer where nothing keeps it to another
		second = loopback4.Next()
	}
	for network, open := range map[string]func() (*Hub, error){
		"memory": NewMemoryNetwork().NewHub,
		"kernel": func() (*Hub, error) { return NewHub(0, Runtime{Prepare: testPrepare()}) },
	} {
		for _, addresses := range [][2]netip.Addr{{second, loopback4}, {loopback6, loopback6}} {
			t.Run(network+" "+addresses[0].String(), func(t *testing.T) {
				p := openPair(t, open, addresses[0], addresses[1])
				message := make([]byte, 28)
				message[7], message[17] = 1, 0x20
				if err := p.expected.Open(); err != nil {
					t.Fatal(err)
				}
				if err := p.mux.SendIKE(message); err != nil {
					t.Fatal(err)
				}
				var got Unclaimed
				select {
				case got = <-p.listening:
				case <-time.After(memoryPairWait):
					t.Fatal("the message did not arrive")
				}
				if want := netip.AddrPortFrom(addresses[0], p.near.port); got.Endpoint.AddrPort() != want || got.Endpoint.Local() != addresses[1] || !bytes.Equal(got.Raw, message) {
					t.Errorf("%x came from %s to %s, want the message from %s to %s", got.Raw, got.Endpoint, got.Endpoint.Local(), want, addresses[1])
				}
				if octets := p.far.Keepalives(); octets != 1 {
					t.Errorf("%d octets came ahead of it, want 1", octets)
				}
			})
		}
		for _, addresses := range [][2]netip.Addr{{netip.MustParseAddr("192.0.2.1"), loopback4}, {netip.MustParseAddr("2001:db8::1"), loopback6}} {
			t.Run(network+" "+addresses[0].String(), func(t *testing.T) {
				p := openPair(t, open, addresses[0], addresses[1])
				if err := p.mux.SendIKE(make([]byte, 28)); !errors.Is(err, ErrSourceRefused) {
					t.Errorf("a message from an address the host does not hold answered %v, want %v", err, ErrSourceRefused)
				}
				if err := p.expected.Open(); !errors.Is(err, ErrSourceRefused) {
					t.Errorf("the octet from there answered %v, want %v", err, ErrSourceRefused)
				}
			})
		}
	}
}

// a host sends from an address it is given until it loses it, and other sends of its hub go on
func TestMemoryHostLosesAnAddress(t *testing.T) {
	network := NewMemoryNetwork()
	link, other := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	p := openPair(t, network.NewHub, link, netip.MustParseAddr("192.0.2.9"))
	held := []netip.Addr{other, link}
	network.Hold(p.near, held...)
	// what becomes of the caller's slice says nothing of the host
	held[1] = netip.Addr{}
	batch := [][]byte{{1, 2, 3, 4, 5}}
	if err := p.mux.SendESPBatch(batch); err != nil {
		t.Fatal(err)
	}
	network.Hold(p.near, other)
	if err := p.mux.SendESPBatch(batch); !errors.Is(err, ErrSourceRefused) {
		t.Errorf("a send from an address the host lost answered %v, want %v", err, ErrSourceRefused)
	}
	free, err := p.near.NewMux(link.AsSlice(), int(p.far.port))
	if err != nil {
		t.Fatal(err)
	}
	if err := free.SendESPBatch(batch); err != nil {
		t.Errorf("a send that keeps to no address answered %v", err)
	}
	network.Hold(p.near, link)
	if err := p.mux.SendESPBatch(batch); err != nil {
		t.Errorf("a send from an address the host holds again answered %v", err)
	}
}
