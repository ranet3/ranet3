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
const routeDrainSlack = 500 * time.Millisecond
const routeDrainProbe = 20 * time.Millisecond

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
	var sent atomic.Int64
	peer := NewPeer("selected", func(int) (BatchSealer, error) {
		return cloning, nil
	}, func(packets [][]byte) error {
		close(entered)
		<-release
		sent.Add(int64(len(packets)))
		close(completed)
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
	m.dispatchOutbound(b)
	select {
	case <-entered:
	case <-time.After(routeBarrierTimeout):
		close(release)
		t.Fatal("the send did not enter the transport")
	}
	attempted := make(chan struct{})
	written := make(chan struct{})
	go func() {
		close(attempted)
		m.Routes.Set(netip.Prefix{}, hostPrefix(dst), Unreachable)
		close(written)
	}()
	<-attempted
	select {
	case <-written:
		t.Error("the route published while the transport was blocked")
	case <-time.After(routeSlowDrainThreshold + routeDrainSlack):
	}
	if got := m.Routes.slowDrains.Load(); got != 1 {
		t.Errorf("the stalled route drain counted %d slow writes, want 1", got)
	}
	if _, verdict, _ := m.Routes.Resolve(transitOwn[6], dst); verdict != RoutePeer {
		t.Errorf("the route published while the transport was blocked: %v", verdict)
	}
	close(release)
	select {
	case <-written:
	case <-time.After(routeBarrierTimeout):
		t.Fatal("the route write did not finish after the transport")
	}
	select {
	case <-completed:
	default:
		t.Error("the route published before transport completion")
	}
	m.Close()
	waitForBudget(t, peer)
	if got := sent.Load(); got != 1 {
		t.Errorf("the transport sent %d packets, want 1 before publication", got)
	}
	if _, verdict, _ := m.Routes.Resolve(transitOwn[6], dst); verdict != RouteHeld {
		t.Errorf("the route verdict after withdrawal is %v, want RouteHeld", verdict)
	}
}

func TestRetractedRouteWaitsForAdmittedSend(t *testing.T) {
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
	peer := NewPeer("selected", func(int) (BatchSealer, error) {
		return cloning, nil
	}, func(packets [][]byte) error {
		close(entered)
		<-release
		close(completed)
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
	m.dispatchOutbound(b)
	select {
	case <-entered:
	case <-time.After(routeBarrierTimeout):
		t.Fatal("the send did not reach the pre-write barrier")
	}
	attempted := make(chan struct{})
	written := make(chan struct{})
	go func() {
		close(attempted)
		m.Routes.Set(netip.Prefix{}, hostPrefix(dst), Unreachable)
		close(written)
	}()
	<-attempted
	select {
	case <-written:
		t.Error("the route published while an admitted send waited to start its write")
	case <-time.After(routeDrainProbe):
	}
	close(release)
	released = true
	select {
	case <-written:
	case <-time.After(routeBarrierTimeout):
		t.Fatal("the route write did not finish after the send")
	}
	select {
	case <-completed:
	default:
		t.Error("the route published before the admitted send completed")
	}
	if _, verdict, _ := m.Routes.Resolve(transitOwn[6], dst); verdict != RouteHeld {
		t.Errorf("the route verdict after withdrawal is %v, want RouteHeld", verdict)
	}
}

func TestRouteWriteAfterTransportPanic(t *testing.T) {
	rt := NewRouteTable()
	rt.mu.RLock()
	rt.admitted.Add(1)
	rt.mu.RUnlock()
	entered := make(chan struct{})
	release := make(chan struct{})
	recovered := make(chan struct{})
	go func() {
		defer close(recovered)
		defer func() {
			if recover() == nil {
				t.Error("the transport did not panic")
			}
		}()
		rt.transmit(func([][]byte) error {
			close(entered)
			<-release
			panic("transport stopped")
		}, nil)
	}()
	<-entered
	written := make(chan struct{})
	go func() {
		rt.Set(netip.Prefix{}, hostPrefix(transitFar[6]), Unreachable)
		close(written)
	}()
	select {
	case <-written:
		t.Error("the route published while the transport was blocked")
	case <-time.After(routeDrainProbe):
	}
	close(release)
	select {
	case <-recovered:
	case <-time.After(routeBarrierTimeout):
		t.Fatal("the transport did not return from its panic")
	}
	select {
	case <-written:
	case <-time.After(routeBarrierTimeout):
		t.Fatal("the route writer kept the panicked transport admitted")
	}
	if got := rt.admitted.Load(); got != 0 {
		t.Errorf("the panicked transport left %d shares admitted, want 0", got)
	}
}
