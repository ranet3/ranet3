// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package transport

import (
	"errors"
	"sync"
	"testing"
	"time"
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
