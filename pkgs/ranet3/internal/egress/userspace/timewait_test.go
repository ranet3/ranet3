// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package userspace

import (
	"fmt"
	"net/netip"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/faketime"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

// leafFIN is the sequence number of the FIN a leaf closes a flow open opened
// with: its SYN's 1000, then 50 bytes from 1001
const leafFIN = 1051

// inTimeWait opens a flow from leaf to server, closes the stack's end first
// and then the leaf's, and reports the stack's endpoint once it waits in
// TIME_WAIT
func (h *stackHarness) inTimeWait(t *testing.T, endpoints <-chan tcpip.Endpoint, leaf, server netip.AddrPort, watcher ...*timeWait) *tcp.Endpoint {
	t.Helper()
	ep := h.open(t, endpoints, leaf, server)
	ep.Close()
	fin := h.waitSent(t, "the endpoint's FIN", func(p sent) bool {
		return p.protocol == protoTCP && p.flags&tcpFIN != 0 && netip.AddrPortFrom(p.dst, p.dstPort) == leaf
	})
	raw := tcpSegment(leaf, server, leafFIN, fin.seq+1, tcpACK|tcpFIN, nil)
	if len(watcher) != 0 {
		watcher[0].see(h.stack, raw)
	}
	h.inject(t, raw)
	waiting, ok := ep.(*tcp.Endpoint)
	if !ok {
		t.Fatalf("the stack's endpoint is a %T", ep)
	}
	deadline := time.Now().Add(stackWait)
	for waiting.EndpointState() != tcp.StateTimeWait {
		if time.Now().After(deadline) {
			t.Fatalf("the endpoint for %s is %s, not in TIME_WAIT, within %s", leaf, waiting.EndpointState(), stackWait)
		}
		time.Sleep(time.Millisecond)
	}
	return waiting
}

// A bare SYN on the four-tuple of an endpoint in TIME_WAIT aborts the
// endpoint where its sequence number comes after RCV.NXT, the leaf's FIN plus
// one, and leaves it waiting for a SYN at RCV.NXT or before it, a SYN with an
// ACK, and a four-tuple whose FIN was never seen
func TestTimeWaitIsAbortedOnlyForANewSynAfterItsFin(t *testing.T) {
	server := netip.AddrPortFrom(server4, 80)
	for i, c := range []struct {
		name    string
		seq     uint32
		flags   byte
		seen    bool
		aborted bool
	}{
		{"a SYN after the FIN", leafFIN + 2, tcpSYN, true, true},
		{"a SYN far after the FIN", leafFIN + 1<<30, tcpSYN, true, true},
		{"a SYN at RCV.NXT", leafFIN + 1, tcpSYN, true, false},
		{"a SYN at the FIN", leafFIN, tcpSYN, true, false},
		{"a SYN before the FIN", leafFIN - 1, tcpSYN, true, false},
		{"a SYN with an ACK", leafFIN + 2, tcpSYN | tcpACK, true, false},
		{"a FIN never seen", leafFIN + 2, tcpSYN, false, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newStackHarness(t)
			w := newTimeWait(4)
			if c.seen {
				h.link.timeWait = w
			}
			endpoints := h.forward()
			leaf := netip.AddrPortFrom(leaf4, uint16(41000+i))
			var ep *tcp.Endpoint
			if c.seen {
				ep = h.inTimeWait(t, endpoints, leaf, server, w)
			} else {
				ep = h.inTimeWait(t, endpoints, leaf, server)
			}
			aborted := w.see(h.stack, tcpSegment(leaf, server, c.seq, 0, c.flags, nil))
			if aborted != c.aborted {
				t.Errorf("aborted %t, want %t", aborted, c.aborted)
			}
			if waiting := ep.EndpointState() == tcp.StateTimeWait; waiting == c.aborted {
				t.Errorf("the endpoint is %s after the SYN, aborted %t", ep.EndpointState(), c.aborted)
			}
		})
	}
}

// The SYN that ends a TIME_WAIT goes on into the stack, which answers it: a
// leaf that sends it once has its SYN with ACK
func TestSynThatEndsATimeWaitIsAnswered(t *testing.T) {
	for _, family := range []struct {
		name         string
		leaf, server netip.Addr
	}{{"ipv4", leaf4, server4}, {"ipv6", leaf6, server6}} {
		t.Run(family.name, func(t *testing.T) {
			r := newRelayHarness(t, nil)
			h := &stackHarness{stack: r.x.stack, link: r.x.link}
			leaf, server := netip.AddrPortFrom(family.leaf, 41400), netip.AddrPortFrom(family.server, 80)
			h.inTimeWait(t, h.forward(), leaf, server, r.x.timeWait)
			h.waitSent(t, "ACK to the leaf's FIN", func(p sent) bool {
				return p.protocol == protoTCP && p.flags == tcpACK && p.ack == leafFIN+1 && netip.AddrPortFrom(p.dst, p.dstPort) == leaf
			})
			r.x.handle(r.lane, tcpSegment(leaf, server, leafFIN+2, 0, tcpSYN, nil))
			if reused := r.x.counts.reused.Load(); reused != 1 {
				t.Fatalf("the SYN ended %d endpoints in TIME_WAIT, want 1", reused)
			}
			h.waitSent(t, "SYN with ACK to the one SYN", func(p sent) bool {
				return p.protocol == protoTCP && p.flags == tcpSYN|tcpACK && p.ack == leafFIN+3 && netip.AddrPortFrom(p.dst, p.dstPort) == leaf
			})
		})
	}
}

// The relay dials the SYN that ends the TIME_WAIT of a connection it relayed
// as a new connection, and relays that one too: a leaf that sends it once has
// its SYN with ACK. The leaf's FIN and that SYN reach the stack as a lane hands
// them on, past its judgment, which refuses the loopback the server is on.
func TestRelayDialsTheSynThatEndsATimeWait(t *testing.T) {
	h := newRelayHarness(t, nil)
	allowLoopback(t, h.x.stack)
	leaf, server := netip.AddrPortFrom(leaf4, 41410), tcpServer(t, netip.MustParseAddr("127.0.0.1"), sendsAndCloses)
	c := h.open(t, leaf, server)
	fin := tcpSegment(leaf, server, c.seq, h.stackFIN(t, c), tcpACK|tcpFIN, nil)
	h.x.timeWait.see(h.x.stack, fin)
	h.x.link.deliver(fin)
	waitFor(t, "endpoint in TIME_WAIT", func() bool { return h.x.tcp.closed.waiting() == 1 })
	isn := c.seq + 2
	syn := tcpSegment(leaf, server, isn, 0, tcpSYN, nil)
	if !h.x.timeWait.see(h.x.stack, syn) {
		t.Fatal("the SYN ended no endpoint in TIME_WAIT")
	}
	h.x.link.deliver(syn)
	synAck := h.waitLaid(t, "SYN with ACK to the one SYN", func(raw []byte) bool {
		p, ok := parse(raw)
		return ok && p.protocol == protoTCP && p.flags == tcpSYN|tcpACK && p.ack == isn+1 && netip.AddrPortFrom(p.dst, p.dstPort) == leaf
	})
	p, _ := parse(synAck)
	second := &leafConn{leaf: leaf, server: server, seq: isn + 1, ack: p.seq + 1}
	h.x.link.deliver(tcpSegment(leaf, server, second.seq, second.ack, tcpACK, nil))
	h.closeAfter(t, second)
	h.waitConnections(t, 0)
}

func TestTimeWaitIgnoresALateResetOnTheSameTuple(t *testing.T) {
	h := newStackHarnessOn(t, faketime.NewManualClock())
	leaf, server := netip.AddrPortFrom(leaf4, 41500), netip.AddrPortFrom(server4, 80)
	// Delay the reset to an unmatched SYN until the next connection closes.
	h.inject(t, tcpSegment(leaf, server, leafFIN+1, 0, tcpSYN, nil))
	var reset *stack.PacketBuffer
	waitFor(t, "reset to the unmatched SYN", func() bool {
		reset = h.link.poll()
		return reset != nil
	})
	defer h.link.release(reset)
	if rst := header.TCP(reset.TransportHeader().Slice()); rst.Flags() != tcpRST|tcpACK || rst.AckNumber() != leafFIN+2 {
		t.Fatal("the reset did not acknowledge the unmatched SYN")
	}
	w := newTimeWait(1)
	h.link.timeWait = w
	ep := h.inTimeWait(t, h.forward(), leaf, server, w)
	w.acknowledge(reset)
	if !w.see(h.stack, tcpSegment(leaf, server, leafFIN+2, 0, tcpSYN, nil)) || inTimeWait(ep) {
		t.Fatal("a late reset replaced the closing ACK and prevented reuse")
	}
}

func TestTimeWaitKeepsTheClosingAckWhileStopped(t *testing.T) {
	h := newStackHarnessOn(t, faketime.NewManualClock())
	w := newTimeWait(1)
	h.link.timeWait = w
	dropped := 0
	h.link.dropStopped = func(n int) { dropped += n }
	leaf, server := netip.AddrPortFrom(leaf4, 41500), netip.AddrPortFrom(server4, 80)
	ep := h.open(t, h.forward(), leaf, server).(*tcp.Endpoint)
	w.see(h.stack, tcpSegment(leaf, server, leafFIN-100, 0, tcpACK|tcpFIN, nil))
	if err := ep.Shutdown(tcpip.ShutdownWrite); err != nil {
		t.Fatal(err)
	}
	fin := h.waitSent(t, "the endpoint's FIN", func(p sent) bool { return p.flags&tcpFIN != 0 })
	id := stack.TransportEndpointID{Local: server, Remote: leaf}
	w.mu.Lock()
	before := w.fins[id]
	w.mu.Unlock()
	if !before.acked || before.next != leafFIN {
		t.Fatal("missing the earlier cumulative ACK")
	}
	data := []byte("last bytes")
	closing := tcpSegment(leaf, server, leafFIN, fin.seq+1, tcpACK|tcpFIN, data)
	w.see(h.stack, closing)
	h.link.stop()
	h.inject(t, closing)
	waitFor(t, "TIME_WAIT", func() bool { return inTimeWait(ep) })
	h.link.resume()
	if dropped != 1 || len(h.link.queue) != 0 {
		t.Fatalf("stopped link dropped %d and queued %d, want only the closing ACK dropped", dropped, len(h.link.queue))
	}
	next := leafFIN + uint32(len(data)) + 1
	for _, seq := range []uint32{next - 1, next} {
		if w.see(h.stack, tcpSegment(leaf, server, seq, 0, tcpSYN, nil)) || !inTimeWait(ep) {
			t.Fatalf("SYN at %d retired TIME_WAIT with receive next %d", seq, next)
		}
	}
	if !w.see(h.stack, tcpSegment(leaf, server, next+1, 0, tcpSYN, nil)) || inTimeWait(ep) {
		t.Fatal("SYN past the closing ACK did not retire TIME_WAIT")
	}
}

func TestTimeWaitChecksStateBeforeReadingTheAck(t *testing.T) {
	h := newStackHarness(t)
	w := newTimeWait(1)
	leaf, server := netip.AddrPortFrom(leaf4, 41500), netip.AddrPortFrom(server4, 80)
	ep := h.open(t, h.forward(), leaf, server)
	defer ep.Close()
	w.see(h.stack, tcpSegment(leaf, server, leafFIN-100, 0, tcpACK|tcpFIN, nil))
	w.mu.Lock()
	defer w.mu.Unlock()
	done := make(chan struct{})
	go func() {
		w.see(h.stack, tcpSegment(leaf, server, leafFIN, 0, tcpSYN, nil))
		close(done)
	}()
	waitFor(t, "the SYN decision", func() bool {
		select {
		case <-done:
			return true
		default:
			if len(lockWaiters("(*timeWait).see(", "sync.Mutex.Lock")) != 0 {
				t.Fatal("the SYN looked up an ACK before the endpoint entered TIME_WAIT")
			}
			return false
		}
	})
}

func TestTimeWaitKeepsTheAcknowledgedFin(t *testing.T) {
	for _, c := range []struct{ before, between, after int }{
		{0, 0, 0}, {1, 0, 0}, {2, 0, 0}, {3, 0, 0}, {0, 1, 0},
		{0, 2, 0}, {0, 3, 0}, {0, 0, 1}, {0, 0, 3}, {1, 1, 1},
	} {
		t.Run(fmt.Sprintf("%d before FIN, %d before ACK, %d after", c.before, c.between, c.after), func(t *testing.T) {
			h := newStackHarness(t)
			w := newTimeWait(1)
			leaf, server := netip.AddrPortFrom(leaf4, 41500), netip.AddrPortFrom(server4, 80)
			ep := h.inTimeWait(t, h.forward(), leaf, server)
			stray := uint32(leafFIN - 100)
			strays := func(n int) {
				for range n {
					w.see(h.stack, tcpSegment(leaf, server, stray, 0, tcpACK|tcpFIN, nil))
					stray--
				}
			}
			strays(c.before)
			w.see(h.stack, tcpSegment(leaf, server, leafFIN, 0, tcpACK|tcpFIN, nil))
			strays(c.between)
			// The stack queues its ACK before entering TIME_WAIT.
			for pkt := h.link.poll(); pkt != nil; pkt = h.link.poll() {
				w.acknowledge(pkt)
				h.link.release(pkt)
			}
			strays(c.after)
			if w.see(h.stack, tcpSegment(leaf, server, leafFIN, 0, tcpSYN, nil)) {
				t.Fatal("an old SYN retired the endpoint")
			}
			if !w.see(h.stack, tcpSegment(leaf, server, leafFIN+2, 0, tcpSYN, nil)) || inTimeWait(ep) {
				t.Fatal("a stray FIN prevented reuse after the acknowledged FIN")
			}
		})
	}
}

// A FIN outside the stack's receive window cannot authorize an abort of its
// TIME_WAIT endpoint, even if a later SYN is after that unconsumed FIN.
func TestTimeWaitDoesNotTrustAnUnconsumedFin(t *testing.T) {
	h := newStackHarness(t)
	w := newTimeWait(4)
	endpoints := h.forward()
	leaf, server := netip.AddrPortFrom(leaf4, 41500), netip.AddrPortFrom(server4, 80)
	ep := h.inTimeWait(t, endpoints, leaf, server)
	h.waitSent(t, "ACK to the consumed FIN", func(p sent) bool {
		return p.protocol == protoTCP && p.flags == tcpACK &&
			netip.AddrPortFrom(p.src, p.srcPort) == server &&
			netip.AddrPortFrom(p.dst, p.dstPort) == leaf && p.ack == leafFIN+1
	})
	h.drain()
	h.mu.Lock()
	h.written = nil
	h.mu.Unlock()
	h.link.timeWait = w
	bogus := tcpSegment(leaf, server, leafFIN-100, 0, tcpACK|tcpFIN, nil)
	w.see(h.stack, bogus)
	h.inject(t, bogus)
	ack := h.waitSent(t, "ACK to the unconsumed FIN", func(p sent) bool {
		return p.protocol == protoTCP && p.flags == tcpACK &&
			netip.AddrPortFrom(p.src, p.srcPort) == server &&
			netip.AddrPortFrom(p.dst, p.dstPort) == leaf && p.ack == leafFIN+1
	})
	id, _, _, seq, ok := segment(bogus)
	if !ok || ack.ack == seq+1 {
		t.Fatal("the stack acknowledged the stray FIN")
	}
	w.mu.Lock()
	record := w.fins[id]
	w.mu.Unlock()
	if !record.acked || record.next != ack.ack {
		t.Fatalf("recorded ACK %d, want the stack's receive next %d", record.next, ack.ack)
	}
	if w.see(h.stack, tcpSegment(leaf, server, leafFIN-50, 0, tcpSYN, nil)) || ep.EndpointState() != tcp.StateTimeWait {
		t.Fatal("a SYN before the consumed FIN retired the endpoint on an unconsumed FIN")
	}
}

// The FINs recorded never number more than the limit, the oldest dropped
// first
func TestTimeWaitKeepsNoMoreFinsThanItsLimit(t *testing.T) {
	w := newTimeWait(2)
	for i := range 3 {
		w.record(stack.TransportEndpointID{Local: netip.AddrPortFrom(server4, 80), Remote: netip.AddrPortFrom(leaf4, uint16(42000+i))}, nil)
	}
	if len(w.fins) != 2 || len(w.order) != 2 {
		t.Fatalf("recorded %d FINs in an order of %d, want 2", len(w.fins), len(w.order))
	}
	first := stack.TransportEndpointID{Local: netip.AddrPortFrom(server4, 80), Remote: netip.AddrPortFrom(leaf4, 42000)}
	if _, kept := w.fins[first]; kept {
		t.Error("the oldest FIN outlived the limit")
	}
}

// A new endpoint makes its four-tuple's record the newest
func TestTimeWaitDropsTheOldestRecordAfterReuse(t *testing.T) {
	w := newTimeWait(2)
	tuple := func(port uint16) stack.TransportEndpointID {
		return stack.TransportEndpointID{Local: netip.AddrPortFrom(server4, 80), Remote: netip.AddrPortFrom(leaf4, port)}
	}
	reused, oldest := tuple(42000), tuple(42001)
	w.record(reused, new(tcp.Endpoint))
	w.record(oldest, new(tcp.Endpoint))
	ep := new(tcp.Endpoint)
	w.record(reused, ep)
	w.record(tuple(42002), new(tcp.Endpoint))
	if len(w.fins) != 2 || len(w.order) != 2 {
		t.Fatalf("recorded %d FINs in an order of %d, want 2", len(w.fins), len(w.order))
	}
	if _, kept := w.fins[oldest]; kept || w.fins[reused].endpoint != ep {
		t.Error("the record of the reused four-tuple gave way before the oldest")
	}
}

// The endpoints the exit closed never number more than Limits.TimeWait: one
// past it aborts the oldest still held, an endpoint the stack has freed
// leaves first, and each abort is counted
func TestClosedEndpointsAbortTheOldestPastTheLimit(t *testing.T) {
	h := newStackHarness(t)
	endpoints := h.forward()
	server := netip.AddrPortFrom(server4, 80)
	var waiting []*tcp.Endpoint
	for i := range 4 {
		waiting = append(waiting, h.inTimeWait(t, endpoints, netip.AddrPortFrom(leaf4, uint16(43000+i)), server))
	}
	c := closedEndpoints{limit: 2}
	for i, want := range []int{0, 0, 1} {
		if aborted := c.add(waiting[i]); aborted != want {
			t.Errorf("adding endpoint %d aborted %d, want %d", i, aborted, want)
		}
	}
	if state := waiting[0].EndpointState(); state == tcp.StateTimeWait {
		t.Errorf("the oldest endpoint is still %s past the limit", state)
	}
	if state := waiting[1].EndpointState(); state != tcp.StateTimeWait {
		t.Errorf("the second endpoint is %s within the limit", state)
	}
	waiting[1].Abort()
	if aborted := c.add(waiting[3]); aborted != 0 {
		t.Errorf("with a freed endpoint held, adding aborted %d, want none", aborted)
	}
	if state := waiting[2].EndpointState(); state != tcp.StateTimeWait {
		t.Errorf("an endpoint is %s though a freed one left in its place", state)
	}
	if len(c.queue) != 2 {
		t.Errorf("holding %d endpoints, want 2", len(c.queue))
	}
}
