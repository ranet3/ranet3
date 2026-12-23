// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package transport

import (
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// heldPairs connects sockets that stay open after their pair let go of them until release is closed, however soon they are empty
type heldPairs struct {
	pairConnector
	release chan struct{}
}

func (c *heldPairs) connectPair(k pairKey) (pairSocket, receiveFunc, error) {
	socket, receive, err := c.pairConnector.connectPair(k)
	return socket, func(pool *blockPool, bufs [][]byte, sizes []int, endpoints []Endpoint, records []receiveRecord, refused *refusals) (int, error) {
		n, err := receive(pool, bufs, sizes, endpoints, records, refused)
		if errors.Is(err, errPairEmptied) {
			<-c.release
		}
		return n, err
	}, err
}

// a pair that is busy while the socket it let go of is still open connects again once that closed, and none of its connects fails
// darwin refuses a second socket between the same two addresses and ports with EADDRINUSE, in_pcbconnect in bsd/netinet/in_pcb.c
func TestPairConnectsAgainOnceItsSocketLeft(t *testing.T) {
	for _, family := range []struct{ network, loopback string }{{"udp4", "127.0.0.1"}, {"udp6", "::1"}} {
		t.Run(family.network, func(t *testing.T) {
			hub, _, mux := pairHub(t, family.network, family.loopback)
			held := &heldPairs{hub.pairs.connector, make(chan struct{})}
			release := sync.OnceFunc(func() { close(held.release) })
			t.Cleanup(release)
			hub.pairs.connector = held
			p := openNow(mux)
			if p.socket.Load() == nil {
				t.Fatal("the pair opened no socket")
			}
			hub.NetworkChanged()
			hub.carry(p, pairThreshold)
			waitForOpen(t, hub, p)
			release()
			for deadline := time.Now().Add(arrivalBudget); p.socket.Load() == nil; time.Sleep(pairPoll) {
				if time.Now().After(deadline) {
					t.Fatalf("the busy pair stays without a socket, and %d of its connects failed", hub.PairConnectsFailed())
				}
				hub.carry(p, 1)
			}
			if failed := hub.PairConnectsFailed(); failed != 0 {
				t.Errorf("%d connects of the pair failed, want none", failed)
			}
		})
	}
}

// a busy pair starts no connect while a socket to its peer leaves, or where leaving sockets fill the cap, and starts one at its next bytes after that
func TestPairWaitsForALeavingSocket(t *testing.T) {
	for _, test := range []struct {
		name string
		// others is how many sockets to other peers leave beside
		others int
		own    bool
	}{{"to its own peer", 0, true}, {"in a full cap", pairCap, false}} {
		t.Run(test.name, func(t *testing.T) {
			hub, _, mux := pairHub(t, "udp4", "127.0.0.1")
			fake := fakePairs(hub)
			fake.full = true
			for i := range test.others {
				// the pair's own peer is on 127.0.0.1
				other, err := hub.NewMux(net.IPv4(127, 0, 0, 2), 1024+i)
				if err != nil {
					t.Fatal(err)
				}
				openNow(other)
			}
			if test.own {
				openNow(mux)
			}
			p, leaving := mux.pairFor(mux.Endpoint()), fake.connected()
			hub.NetworkChanged()
			hub.carry(p, pairThreshold)
			if opening(hub, p) || p.held.Load() || p.socket.Load() != nil || len(fake.connected()) != len(leaving) {
				t.Fatalf("beside %d leaving sockets the pair connects %v and is held off %v", len(leaving), opening(hub, p), p.held.Load())
			}
			// the key of one session names the address the route picks for another
			if other := (&pair{key: pairKey{local: fakeLocal, remote: p.key.remote}}); test.own && !waitsForLeaving(hub, other) {
				t.Error("a pair to the same peer with an address of its own connects beside the leaving socket")
			}
			leaving[0].fails <- errPairEmptied
			waitForSockets(t, hub, len(leaving)-1)
			hub.carry(p, 1)
			if !waitForSocket(p) {
				t.Fatal("the pair opened no socket once one that left had closed")
			}
		})
	}
}

// overtakenPairs has act run once a socket is connected and before the hub has it
type overtakenPairs struct {
	pairConnector
	act func()
}

func (c *overtakenPairs) connectPair(k pairKey) (pairSocket, receiveFunc, error) {
	socket, receive, err := c.pairConnector.connectPair(k)
	c.act()
	return socket, receive, err
}

// what the kernel queued in a socket before a change of the network overtook its connect arrives
func TestConnectAChangeOvertookIsReadEmpty(t *testing.T) {
	for _, family := range []struct{ network, loopback string }{{"udp4", "127.0.0.1"}, {"udp6", "::1"}} {
		t.Run(family.network, func(t *testing.T) {
			hub, peer, mux := pairHub(t, family.network, family.loopback)
			if err := mux.RegisterESP(pairTestSPI); err != nil {
				t.Fatal(err)
			}
			to, connector := net.UDPAddrFromAddrPort(hubAddr(peer, hub)), hub.pairs.connector
			hub.pairs.connector = &overtakenPairs{connector, func() {
				for i := range pairBurst {
					if _, err := peer.WriteToUDP(binary.BigEndian.AppendUint64(nil, pairTestSPI<<32|uint64(i)), to); err != nil {
						t.Error(err)
					}
				}
				delivered(t, peer)
				hub.NetworkChanged()
			}}
			if openNow(mux).socket.Load() != nil {
				t.Fatal("the pair kept the socket a change overtook")
			}
			reader := newESPReader(mux)
			for i := range pairBurst {
				if got, err := reader.next(time.Now().Add(arrivalBudget)); err != nil || binary.BigEndian.Uint32(got[4:]) != uint32(i) {
					t.Fatalf("datagram %d ahead of the change: %x, %v", i, got, err)
				}
			}
			hub.pairs.connector = connector
			if openNow(mux).socket.Load() == nil {
				t.Fatal("the pair whose connect the change overtook did not connect again")
			}
		})
	}
}

// a connect that fails while a change of the network overtakes it can have failed for an address the change took away, so its pair connects again at its next bytes and not after the next sweep
func TestFailedConnectAChangeOvertookIsTriedAgain(t *testing.T) {
	hub, _, mux := pairHub(t, "udp4", "127.0.0.1")
	fake := fakePairs(hub)
	fake.fails = unix.EADDRNOTAVAIL
	p := mux.pairFor(mux.Endpoint())
	gen, ok := hub.startPair(p)
	if !ok {
		t.Fatal("the pair started no open")
	}
	hub.NetworkChanged()
	hub.openPair(p, gen)
	if failed := hub.PairConnectsFailed(); failed != 1 || openSockets(hub) != 0 {
		t.Fatalf("the hub counts %d connects failed and %d sockets, want 1 and none", failed, openSockets(hub))
	}
	fake.fails = nil
	hub.carry(p, pairThreshold)
	if !waitForSocket(p) {
		t.Fatalf("the pair whose connect the change overtook did not connect again, held off %v", p.held.Load())
	}
}
