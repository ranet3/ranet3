// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package netstack

import (
	"bytes"
	"errors"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/transport"
)

const routeBarrierTimeout = 5 * time.Second
const routeWriteBound = 500 * time.Millisecond

func TestRetractedRouteRefusesSelectedPacketBeforeTransmit(t *testing.T) {
	for _, when := range []string{"stable", "before dispatch", "after dispatch"} {
		t.Run(when, func(t *testing.T) {
			m, _, _ := hookedLeaf(t)
			m.outboundJobs = make(chan *outboundBatch, 1)
			m.outboundFree = make(chan *outboundBatch, 1)
			m.outboundWorkerWG.Add(1)
			go m.outboundWorker()
			entered := make(chan struct{}, 1)
			release := make(chan struct{})
			released := false
			defer func() {
				if !released {
					close(release)
				}
			}()
			var sent atomic.Int64
			peer := NewPeer("selected", func(int) (BatchSealer, error) {
				return func(raw [][]byte, headers []byte, out [][]byte) ([][]byte, error) {
					if when == "after dispatch" {
						entered <- struct{}{}
						<-release
					}
					return cloning(raw, headers, out)
				}, nil
			}, func(packets [][]byte) error {
				sent.Add(int64(len(packets)))
				return nil
			}, nil)
			t.Cleanup(func() {
				m.Close()
				peer.Close()
			})
			dst := transitFar[6]
			m.Routes.Set(netip.Prefix{}, hostPrefix(dst), peer)
			b := newOutboundBatch(1)
			fill(b, udpPacket(transitOwn[6], dst, 100, false))
			m.classify(b)
			if len(b.peerOrder) != 1 || b.peerOrder[0] != peer {
				t.Fatalf("the packet did not select the live route: %v", b.peerOrder)
			}
			if when == "before dispatch" {
				m.Routes.Set(netip.Prefix{}, hostPrefix(dst), Unreachable)
			}
			m.dispatchOutbound(b)
			if when == "after dispatch" {
				select {
				case <-entered:
				case <-time.After(routeBarrierTimeout):
					t.Fatal("the worker did not reach the encryption barrier")
				}
				m.Routes.Set(netip.Prefix{}, hostPrefix(dst), Unreachable)
			}
			close(release)
			released = true
			m.Close()
			waitForBudget(t, peer)
			want := int64(0)
			if when == "stable" {
				want = 1
			}
			if got := sent.Load(); got != want {
				t.Errorf("the transport sent %d packets, want %d", got, want)
			}
			if got := peer.Dropped(); got != uint64(1-want) {
				t.Errorf("the peer dropped %d packets, want %d", got, 1-want)
			}
		})
	}
}

// a read dispatched while the table stands at the generation classify read keeps the peers classify gave its packets without a lookup of each
// so an entry planted in the table without moving its generation, which no writer of the table does, reaches no packet of the read
func TestDispatchKeepsClassifiedPeersWhileTheGenerationHolds(t *testing.T) {
	m, _, _ := hookedLeaf(t)
	m.outboundJobs = make(chan *outboundBatch, 1)
	m.outboundFree = make(chan *outboundBatch, 1)
	m.outboundWorkerWG.Add(1)
	go m.outboundWorker()
	var sent atomic.Int64
	peer := NewPeer("selected", func(int) (BatchSealer, error) { return cloning, nil }, func(packets [][]byte) error {
		sent.Add(int64(len(packets)))
		return nil
	}, nil)
	t.Cleanup(func() {
		m.Close()
		peer.Close()
	})
	dst := transitFar[6]
	m.Routes.Set(netip.Prefix{}, hostPrefix(dst), peer)
	b := newOutboundBatch(1)
	fill(b, udpPacket(transitOwn[6], dst, 100, false))
	m.classify(b)
	if len(b.peerOrder) != 1 || b.peerOrder[0] != peer {
		t.Fatalf("the packet did not select the live route: %v", b.peerOrder)
	}
	m.Routes.mu.Lock()
	m.Routes.table.Set(netip.Prefix{}, hostPrefix(dst), routeEntry{peer: Unreachable})
	m.Routes.mu.Unlock()
	m.dispatchOutbound(b)
	m.Close()
	waitForBudget(t, peer)
	if got := sent.Load(); got != 1 {
		t.Errorf("the transport sent %d packets, want the 1 classify routed", got)
	}
	if got := peer.Dropped(); got != 0 {
		t.Errorf("the peer dropped %d packets, want none", got)
	}
}

// a table write landing after classify looked up a read's packet and before the read ends moves the table past the generation the read carries
// so dispatch checks that packet again and refuses it, which a generation read only once the read's lookups were made would hide
func TestDispatchRefusesPacketRetractedDuringClassify(t *testing.T) {
	m, dev, _ := hookedLeaf(t)
	m.outboundJobs = make(chan *outboundBatch, 1)
	m.outboundFree = make(chan *outboundBatch, 1)
	m.outboundWorkerWG.Add(1)
	go m.outboundWorker()
	var sent atomic.Int64
	peer := NewPeer("selected", func(int) (BatchSealer, error) { return cloning, nil }, func(packets [][]byte) error {
		sent.Add(int64(len(packets)))
		return nil
	}, nil)
	peer.SetMTU(tracedMTU)
	t.Cleanup(func() {
		m.Close()
		peer.Close()
	})
	dst := transitFar[6]
	m.Routes.Set(netip.Prefix{}, hostPrefix(dst), peer)
	// the second packet is past the peer's MTU, and its answer to the host lands the write after the first packet's lookup
	changed := false
	dev.next = []func(){func() {
		m.Routes.Set(netip.Prefix{}, hostPrefix(dst), Unreachable)
		changed = true
	}}
	b := newOutboundBatch(2)
	fill(b, udpPacket(transitOwn[6], dst, 100, false), udpPacket(transitOwn[6], dst, tracedMTU+100, false))
	m.classify(b)
	if !changed {
		t.Fatal("the packet past the peer's MTU wrote nothing to the host")
	}
	if len(b.peerOrder) != 1 || b.peerOrder[0] != peer {
		t.Fatalf("the first packet did not select the live route: %v", b.peerOrder)
	}
	m.dispatchOutbound(b)
	m.Close()
	waitForBudget(t, peer)
	if got := sent.Load(); got != 0 {
		t.Errorf("the transport sent %d packets the table no longer routes to the peer, want 0", got)
	}
	if got := peer.Dropped(); got != 1 {
		t.Errorf("the peer dropped %d packets, want 1", got)
	}
}

// a partial send counts the prefix it confirms over the batches handed to the transport alone, in their order
// a batch refused for a changed route ahead of them or between them keeps its refusal and takes none of the prefix
func TestPartialSendPassesOverRefusedStaleBatch(t *testing.T) {
	cause := errors.New("later message failed")
	for _, test := range []struct {
		name string
		// stale is the batch whose route changed after its dispatch, and sent is how many leading packets the transport confirms
		stale, sent int
		want        []int
	}{
		{"stale ahead of the sent", 0, 1, []int{1, 2, 3}},
		{"stale between the sent", 1, 2, []int{0, 2, 3}},
	} {
		t.Run(test.name, func(t *testing.T) {
			var packets [][]byte
			for i := range 4 {
				if i == test.stale {
					packets = append(packets, udpPacket(transitOwn[6], transitFar[6], 100+i, false))
				} else {
					packets = append(packets, udpPacket(transitOwn[4], transitFar[4], 100+i, false))
				}
			}
			transmitted := make(chan []int, 1)
			p := &Peer{
				ID: "peer", queued: make(chan struct{}, 1), started: time.Now(),
				stop: make(chan struct{}), senderDone: make(chan struct{}),
				transmitBatchFn: func(sealed [][]byte) error {
					var order []int
					for _, packet := range sealed {
						order = append(order, slices.IndexFunc(packets, func(own []byte) bool { return bytes.Equal(own, packet) }))
					}
					transmitted <- order
					return &transport.SendFailure{Sent: test.sent, Err: cause}
				},
			}
			routes := NewRouteTable()
			routes.Set(netip.Prefix{}, hostPrefix(transitFar[4]), p)
			routes.Set(netip.Prefix{}, hostPrefix(transitFar[6]), p)
			dispatched := routes.generation.Load()
			routes.Set(netip.Prefix{}, hostPrefix(transitFar[6]), Unreachable)
			var results []chan error
			var last *peerBatch
			for i, packet := range packets {
				result := make(chan error, 1)
				b := &peerBatch{peer: p, done: make(chan struct{}, 1), held: 1, onResult: func(err error) { result <- err }}
				b.routes, b.generation = routes, routes.generation.Load()
				if i == test.stale {
					b.generation = dispatched
				}
				b.append(packet, 17)
				b.sealed = [][]byte{packet}
				b.state.Store(batchSealed)
				b.done <- struct{}{}
				p.dataBudget.used.Add(1)
				if last == nil {
					p.head = b
				} else {
					last.next = b
				}
				p.tail, last = b, b
				results = append(results, result)
			}
			go p.senderLoop()
			defer p.Close()
			select {
			case got := <-transmitted:
				if !slices.Equal(got, test.want) {
					t.Fatalf("the transport was handed batches %v, want %v", got, test.want)
				}
			case <-time.After(routeBarrierTimeout):
				t.Fatal("the ready packets were not transmitted")
			}
			confirmed := 0
			for i, result := range results {
				var err error
				select {
				case err = <-result:
				case <-time.After(routeBarrierTimeout):
					t.Fatalf("batch %d never completed", i)
				}
				switch {
				case i == test.stale:
					if !errors.Is(err, errRouteChanged) {
						t.Errorf("stale batch %d completed with %v, want the route change refusal", i, err)
					}
				case confirmed < test.sent:
					confirmed++
					if err != nil {
						t.Errorf("batch %d failed with %v, though the transport confirmed it", i, err)
					}
				case !errors.Is(err, cause):
					t.Errorf("batch %d completed with %v, want the transport's failure", i, err)
				}
			}
			if got := p.Dropped(); got != 1 {
				t.Errorf("the peer dropped %d packets, want the stale batch's 1", got)
			}
			if got, want := p.SendFailed(), uint64(3-test.sent); got != want {
				t.Errorf("the peer counted %d packets lost in the transport, want %d", got, want)
			}
			if got := p.dataBudget.used.Load(); got != 0 {
				t.Errorf("the sender kept %d of the data budget", got)
			}
		})
	}
}

func TestRetractedRouteKeepsOtherPeerShare(t *testing.T) {
	for _, when := range []string{"before dispatch", "after dispatch"} {
		t.Run(when, func(t *testing.T) {
			m, _, _ := hookedLeaf(t)
			m.outboundJobs = make(chan *outboundBatch, 1)
			m.outboundFree = make(chan *outboundBatch, 1)
			m.outboundWorkerWG.Add(1)
			go m.outboundWorker()
			entered := make(chan struct{})
			release := make(chan struct{})
			released := false
			defer func() {
				if !released {
					close(release)
				}
			}()
			var sent [2]atomic.Int64
			var peers [2]*Peer
			for i := range peers {
				peers[i] = NewPeer("selected", func(int) (BatchSealer, error) {
					return func(raw [][]byte, headers []byte, out [][]byte) ([][]byte, error) {
						if i == 0 && when == "after dispatch" {
							close(entered)
							<-release
						}
						return cloning(raw, headers, out)
					}, nil
				}, func(packets [][]byte) error {
					sent[i].Add(int64(len(packets)))
					return nil
				}, nil)
			}
			t.Cleanup(func() {
				m.Close()
				for _, peer := range peers {
					peer.Close()
				}
			})
			for i, peer := range peers {
				family := 4
				if i == 1 {
					family = 6
				}
				m.Routes.Set(netip.Prefix{}, hostPrefix(transitFar[family]), peer)
			}
			b := newOutboundBatch(2)
			fill(b, udpPacket(transitOwn[4], transitFar[4], 100, false),
				udpPacket(transitOwn[6], transitFar[6], 100, false))
			m.classify(b)
			if len(b.peerOrder) != 2 {
				t.Fatalf("the packets did not select two peers: %d", len(b.peerOrder))
			}
			if when == "before dispatch" {
				m.Routes.Set(netip.Prefix{}, hostPrefix(transitFar[4]), Unreachable)
			}
			m.dispatchOutbound(b)
			if when == "after dispatch" {
				select {
				case <-entered:
				case <-time.After(routeBarrierTimeout):
					t.Fatal("the worker did not reach the encryption barrier")
				}
				m.Routes.Set(netip.Prefix{}, hostPrefix(transitFar[4]), Unreachable)
			}
			close(release)
			released = true
			m.Close()
			for _, peer := range peers {
				waitForBudget(t, peer)
			}
			for i, want := range []int64{0, 1} {
				if got := sent[i].Load(); got != want {
					t.Errorf("peer %d sent %d packets, want %d", i, got, want)
				}
				if got := peers[i].Dropped(); got != uint64(1-want) {
					t.Errorf("peer %d dropped %d packets, want %d", i, got, 1-want)
				}
			}
		})
	}
}

func TestRouteWriteWhileTransportBlocked(t *testing.T) {
	m, _, _ := hookedLeaf(t)
	m.outboundJobs = make(chan *outboundBatch, 1)
	m.outboundFree = make(chan *outboundBatch, 1)
	m.outboundWorkerWG.Add(1)
	go m.outboundWorker()
	entered := make(chan struct{})
	release := make(chan struct{})
	completed := make(chan struct{})
	released := false
	defer func() {
		if !released {
			close(release)
		}
	}()
	var sent, otherSent atomic.Int64
	peer := NewPeer("selected", func(int) (BatchSealer, error) {
		return cloning, nil
	}, func(packets [][]byte) error {
		close(entered)
		<-release
		sent.Add(int64(len(packets)))
		close(completed)
		return nil
	}, nil)
	other := NewPeer("other", func(int) (BatchSealer, error) {
		return cloning, nil
	}, func(packets [][]byte) error {
		otherSent.Add(int64(len(packets)))
		return nil
	}, nil)
	t.Cleanup(func() {
		m.Close()
		peer.Close()
		other.Close()
	})
	dst := transitFar[6]
	m.Routes.Set(netip.Prefix{}, hostPrefix(dst), peer)
	m.Routes.Set(netip.Prefix{}, hostPrefix(transitFar[4]), other)
	b := newOutboundBatch(1)
	fill(b, udpPacket(transitOwn[6], dst, 100, false))
	m.classify(b)
	m.dispatchOutbound(b)
	select {
	case <-entered:
	case <-time.After(routeBarrierTimeout):
		t.Fatal("the send did not enter the transport")
	}
	written := make(chan struct{})
	go func() {
		m.Routes.Set(netip.Prefix{}, hostPrefix(dst), Unreachable)
		close(written)
	}()
	select {
	case <-written:
	case <-time.After(routeWriteBound):
		close(release)
		released = true
		t.Fatal("the route write waited for the blocked transport")
	}
	select {
	case <-completed:
		t.Error("the transport completed before the route write")
	default:
	}
	if _, verdict, _ := m.Routes.Resolve(transitOwn[6], dst); verdict != RouteHeld {
		t.Errorf("the route verdict after withdrawal is %v, want RouteHeld", verdict)
	}
	next := newOutboundBatch(1)
	fill(next, udpPacket(transitOwn[4], transitFar[4], 100, false))
	m.classify(next)
	m.dispatchOutbound(next)
	if err := sendOrDrop(other, []byte("control"), 41); err != nil {
		t.Fatal(err)
	}
	waitForBudget(t, other)
	if got := otherSent.Load(); got != 2 {
		t.Errorf("the other peer sent %d packets, want data and control", got)
	}
	if got := other.Dropped(); got != 0 {
		t.Errorf("the other peer dropped %d packets, want 0", got)
	}
	close(release)
	released = true
	m.Close()
	waitForBudget(t, peer)
	if got := sent.Load(); got != 1 {
		t.Errorf("the in-flight transport sent %d packets, want 1", got)
	}
}
