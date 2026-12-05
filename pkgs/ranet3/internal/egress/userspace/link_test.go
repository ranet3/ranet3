// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package userspace

import (
	"encoding/binary"
	"math"
	"net/netip"
	"slices"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"

	"ranet3.com/pkgs/ranet3/internal/codel"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/netstack"
)

// The link holds no more bytes than its bound: a packet past it is dropped,
// counted and reported as a full device queue, and a released packet's bytes
// make room again
func TestLinkDropsWhatItsBoundHasNoRoomFor(t *testing.T) {
	const size = 1000
	l := newLink(2*size + size/2)
	defer l.Close()
	write := func() (int, tcpip.Error) {
		var list stack.PacketBufferList
		list.PushBack(stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(make([]byte, size))}))
		defer list.DecRef()
		return l.WritePackets(list)
	}
	for i := range 2 {
		if n, err := write(); n != 1 || err != nil {
			t.Fatalf("write %d within the bound took %d: %v", i, n, err)
		}
	}
	n, err := write()
	if _, full := err.(*tcpip.ErrNoBufferSpace); n != 0 || !full {
		t.Fatalf("a write past the bound took %d: %v, want none and a full queue", n, err)
	}
	if dropped := l.dropped.Load(); dropped != 1 {
		t.Errorf("dropped %d, want 1", dropped)
	}
	l.release(l.poll())
	if n, err := write(); n != 1 || err != nil {
		t.Errorf("a write once a packet was released took %d: %v", n, err)
	}
}

// A stopped consumer does not take a queued packet, even when the queue is ready.
func TestLinkNextChecksStopBeforePolling(t *testing.T) {
	l := newLink(testLimits().Link)
	defer l.Close()
	queuePacket(t, l, netip.Addr{}, netip.Addr{}, smallPacket, 1)
	stop := make(chan struct{})
	close(stop)
	if pkt := l.next(stop, nil); pkt != nil {
		l.release(pkt)
		t.Error("next returned a packet after stop")
	}
	if got := l.stop(); got != 1 {
		t.Errorf("stopped link dropped %d packets, want one", got)
	}
	if held := l.held.Load(); held != 0 {
		t.Errorf("stopped link held %d bytes", held)
	}
}

// A reset the stack writes while the exit is stopped is refused and counted
// instead of leaving after the exit resumes
func TestStoppedExitRefusesLateReset(t *testing.T) {
	mesh := newFakeMesh()
	h := newExitHarness(t, mesh, &fakePlatform{routes4: true, routes6: true})
	h.run(t)
	h.exit.SetEnabled(false)
	waitFor(t, "the exit stopped", func() bool {
		calls := h.readyCalls()
		return calls[len(calls)-1] == readyCall{}
	})
	reset := tcpSegment(netip.AddrPortFrom(server4, 80), netip.AddrPortFrom(leaf4, 40000), 1, 0, tcpRST, nil)
	var packets stack.PacketBufferList
	packets.PushBack(stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(reset)}))
	defer packets.DecRef()
	if n, err := h.exit.link.WritePackets(packets); n != 0 {
		t.Errorf("wrote %d resets after stop: %v", n, err)
	} else if _, closed := err.(*tcpip.ErrClosedForSend); !closed {
		t.Errorf("reset after stop returned %v, want closed for send", err)
	}
	if got := countOf(h.exit, false, reasonNotTaking); got != 1 {
		t.Errorf("counted %d resets refused after stop, want one", got)
	}
	h.exit.SetEnabled(true)
	waitFor(t, "the exit ready again", func() bool {
		calls := h.readyCalls()
		return calls[len(calls)-1] == (readyCall{true, true, true})
	})
	time.Sleep(stackSettle)
	if laid := mesh.laidPackets(); len(laid) != 0 {
		t.Errorf("sent %d stale packets after re-enable", len(laid))
	}
	if n, err := h.exit.link.WritePackets(packets); n != 1 || err != nil {
		t.Fatalf("write after re-enable took %d: %v", n, err)
	}
	waitFor(t, "new packet sent", func() bool { return len(mesh.laidPackets()) != 0 })
	if laid := mesh.laidPackets(); len(laid) != 1 || !slices.Equal(laid[0], reset) {
		t.Errorf("sent %d packets after re-enable, want only the new one", len(laid))
	}
}

// A stopped link that takes resets takes only the TCP resets the stack sends,
// counting the rest as refused, until stop, after which it refuses resets too
func TestStoppedLinkTakesOnlyResetsUntilStoppedAgain(t *testing.T) {
	l := newLink(testLimits().Link)
	defer l.Close()
	refused := 0
	l.dropStopped = func(n int) { refused += n }
	write := func(flags byte) (int, tcpip.Error) {
		raw := tcpSegment(netip.AddrPortFrom(server4, 80), netip.AddrPortFrom(leaf4, 40000), 1, 1, flags, nil)
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(raw)})
		pkt.NetworkHeader().Consume(header.IPv4MinimumSize)
		pkt.TransportHeader().Consume(header.TCPMinimumSize)
		var list stack.PacketBufferList
		list.PushBack(pkt)
		defer list.DecRef()
		return l.WritePackets(list)
	}
	l.stop()
	l.takeResets()
	if n, err := write(tcpACK); n != 0 {
		t.Errorf("took %d segments that are no reset while taking resets: %v", n, err)
	}
	if n, err := write(tcpRST | tcpACK); n != 1 || err != nil {
		t.Errorf("took %d resets while taking resets: %v", n, err)
	}
	if got := l.stop(); got != 1 {
		t.Errorf("stop dropped %d packets, want the reset it took", got)
	}
	if n, err := write(tcpRST | tcpACK); n != 0 {
		t.Errorf("took %d resets once stopped again: %v", n, err)
	}
	if refused != 2 {
		t.Errorf("counted %d writes refused, want the segment and the reset once stopped again", refused)
	}
}

// fakeClock sets l's clock to one the test moves, at zero to begin with
func fakeClock(l *link) *time.Duration {
	now := new(time.Duration)
	l.clock = func() time.Duration { return *now }
	return now
}

const (
	// smallPacket is the size of the packets the link's tests queue where
	// only their order and count matter
	smallPacket = 100
	// tagBytes is the tag at the start of a queued packet's payload
	tagBytes = 4
)

// queuePacket queues a TCP packet of size bytes from from to to, its network
// header set apart as the stack's are, or one of size bytes with no network
// header where from is the zero address, its payload beginning with tag. A
// size too small for the header and the tag is raised to hold them. It
// reports the size queued.
func queuePacket(tb testing.TB, l *link, from, to netip.Addr, size int, tag uint32) int {
	tb.Helper()
	headerLen := 0
	if from.IsValid() {
		headerLen = len(ipPacket(from, to, protoTCP, nil))
	}
	payload := make([]byte, max(size-headerLen, tagBytes))
	binary.BigEndian.PutUint32(payload, tag)
	raw := payload
	if from.IsValid() {
		raw = ipPacket(from, to, protoTCP, payload)
	}
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(raw)})
	pkt.NetworkHeader().Consume(headerLen)
	queued := pkt.Size()
	var list stack.PacketBufferList
	list.PushBack(pkt)
	defer list.DecRef()
	if n, err := l.WritePackets(list); n != 1 || err != nil {
		tb.Fatalf("queue packet %d of %d bytes to %v: took %d: %v", tag, queued, to, n, err)
	}
	return queued
}

// largestSessionMTU is the most a session's MTU can be: netstack.DefaultMTU,
// which a session starts at, or the largest configured link MTU, within which
// its path search sets every budget
func largestSessionMTU() int {
	return max(netstack.DefaultMTU, (config.Link{MTU: math.MaxUint16}).SessionMTU())
}

// tagOf is the tag queuePacket gave pkt, which it releases
func tagOf(l *link, pkt *stack.PacketBuffer) uint32 {
	at := len(pkt.NetworkHeader().Slice())
	b := pkt.ToBuffer()
	defer b.Release()
	l.release(pkt)
	return binary.BigEndian.Uint32(b.Flatten()[at:])
}

// A pump that falls 300 ms behind a queue fed as fast as it drains leaves a
// standing queue of 300 ms with no delay control, and none past the bound.
// The controlled delay drops at the head until the delay is back under the
// target, with no packet dropped at the tail.
func TestLinkHoldsItsDelayToTheTargetUnderASlowPump(t *testing.T) {
	l := newLink(1 << 30)
	defer l.Close()
	now := fakeClock(l)
	var most time.Duration
	for ms := range 8000 {
		*now = time.Duration(ms) * time.Millisecond
		queuePacket(t, l, netip.Addr{}, netip.Addr{}, smallPacket, uint32(ms))
		if ms < 300 {
			continue
		}
		pkt := l.poll()
		if pkt == nil {
			t.Fatalf("the queue was empty at %d ms", ms)
		}
		// each packet was queued at the millisecond its tag names
		sojourn := *now - time.Duration(tagOf(l, pkt))*time.Millisecond
		if ms >= 7500 {
			most = max(most, sojourn)
		}
	}
	if most > 2*codel.Target {
		t.Errorf("the packets taken in the last 500 ms waited up to %s, want no more than twice the target %s", most, codel.Target)
	}
	if l.delayed.Load() == 0 || l.dropped.Load() != 0 {
		t.Errorf("dropped %d at the head for the delay and %d at the tail, want some at the head and none at the tail", l.delayed.Load(), l.dropped.Load())
	}
}

// Once the delay has stayed above the target for an interval, the pump drops
// the packet at the head of the queue, the oldest, and takes the one behind
// it, and every packet queued after them is still there
func TestLinkDropsAtTheHeadNotTheTail(t *testing.T) {
	l := newLink(1 << 30)
	defer l.Close()
	now := fakeClock(l)
	for tag := range uint32(10) {
		queuePacket(t, l, netip.Addr{}, netip.Addr{}, smallPacket, tag)
	}
	*now = 200 * time.Millisecond
	if got := tagOf(l, l.poll()); got != 0 {
		t.Fatalf("took packet %d first, want 0, which starts the interval", got)
	}
	*now = 301 * time.Millisecond
	if got := tagOf(l, l.poll()); got != 2 {
		t.Errorf("took packet %d an interval later, want 2, the head 1 dropped", got)
	}
	var rest []uint32
	for pkt := l.poll(); pkt != nil; pkt = l.poll() {
		rest = append(rest, tagOf(l, pkt))
	}
	if want := []uint32{3, 4, 5, 6, 7, 8, 9}; !slices.Equal(rest, want) {
		t.Errorf("took %v after it, want the tail %v whole", rest, want)
	}
	if got := l.delayed.Load(); got != 1 {
		t.Errorf("counted %d dropped for the delay, want 1", got)
	}
}

// A packet whose delay has stayed above the target for an interval is kept
// while less than its leaf session's MTU stays queued behind it, by RFC 8289
// section 4.1, and dropped at the head once at least that does
func TestLinkKeepsAPacketWithLessThanItsSessionsMTUBehindIt(t *testing.T) {
	for _, c := range []struct {
		name string
		mtu  int
		want uint32
	}{
		{"a session MTU past the bytes behind", 1400, 1},
		{"a session MTU below the bytes behind", 50, 2},
	} {
		t.Run(c.name, func(t *testing.T) {
			l := newLink(1 << 30)
			defer l.Close()
			now := fakeClock(l)
			var asked []netip.Addr
			l.mtu = func(source, destination netip.Addr) int {
				asked = append(asked, source, destination)
				return c.mtu
			}
			for tag := range uint32(3) {
				queuePacket(t, l, server4, leaf4, smallPacket, tag)
			}
			*now = 200 * time.Millisecond
			if got := tagOf(l, l.poll()); got != 0 {
				t.Fatalf("took packet %d first, want 0, which starts the interval", got)
			}
			*now = 301 * time.Millisecond
			if got := tagOf(l, l.poll()); got != c.want {
				t.Errorf("took packet %d an interval later with %d bytes behind it, want %d", got, smallPacket, c.want)
			}
			if want := []netip.Addr{server4, leaf4}; len(asked) < 2 || !slices.Equal(asked[:2], want) {
				t.Errorf("asked the MTU of the sessions %v, want %v first", asked, want)
			}
		})
	}
}

// linkMTU is at least every session's MTU, which the controlled delay's
// lookup rests on
func TestLinkMTUHoldsEverySessionsMTU(t *testing.T) {
	if largest := largestSessionMTU(); largest > linkMTU {
		t.Errorf("a session's MTU reaches %d, past linkMTU %d", largest, linkMTU)
	}
}

// The dropping state ends once the pump finds the queue empty, so a packet
// queued after it waits a whole interval above the target before the next
// drop
func TestLinkLeavesTheDroppingStateOnceItsQueueEmpties(t *testing.T) {
	l := newLink(1 << 30)
	defer l.Close()
	now := fakeClock(l)
	for tag := range uint32(3) {
		queuePacket(t, l, netip.Addr{}, netip.Addr{}, smallPacket, tag)
	}
	*now = 200 * time.Millisecond
	tagOf(l, l.poll())
	*now = 301 * time.Millisecond
	tagOf(l, l.poll())
	if !l.delay.Dropping() {
		t.Fatal("the delay is not dropping an interval above the target")
	}
	if pkt := l.poll(); pkt != nil {
		t.Fatalf("took packet %d, want the queue empty", tagOf(l, pkt))
	}
	if l.delay.Dropping() {
		t.Error("the delay is still dropping with the queue empty")
	}
	queuePacket(t, l, netip.Addr{}, netip.Addr{}, smallPacket, 3)
	*now = 400 * time.Millisecond
	if got := tagOf(l, l.poll()); got != 3 {
		t.Errorf("took packet %d, want 3, kept while a new interval starts", got)
	}
}

// The packets dropped for the delay are counted apart from those past the
// bound, and the status reports them as their own reason, as it does the
// stack's ICMP and other packets but TCP
func TestLinkCountsItsDelayDropsApartFromItsBound(t *testing.T) {
	h := newRelayHarness(t, nil)
	defer closeWithin(t, h.x)
	h.x.link.delayed.Add(3)
	h.x.link.dropped.Add(2)
	h.x.link.icmp.Add(5)
	h.x.link.other.Add(7)
	dropped := h.x.Status().Flows.Dropped
	if dropped[reasonLinkCodel] != 3 || dropped[reasonLinkFull] != 2 {
		t.Errorf("the status counts %d as %q and %d as %q, want 3 and 2", dropped[reasonLinkCodel], reasonLinkCodel, dropped[reasonLinkFull], reasonLinkFull)
	}
	if dropped[reasonStackICMP] != 5 || dropped[reasonStackOther] != 7 {
		t.Errorf("the status counts %d as %q and %d as %q, want 5 and 7", dropped[reasonStackICMP], reasonStackICMP, dropped[reasonStackOther], reasonStackOther)
	}
}

// Run gives the link the session MTUs of the pump's lane, which the
// controlled delay keeps queued behind a packet it drops
func TestRunGivesTheLinkItsLanesSessionMTU(t *testing.T) {
	mesh := newFakeMesh()
	mesh.mtu = 1300
	h := newExitHarness(t, mesh, &fakePlatform{routes4: true, routes6: true})
	h.run(t)
	if h.exit.link.mtu == nil {
		t.Fatal("the link has no session MTU once Run started")
	}
	if got := h.exit.link.mtu(server4, leaf4); got != mesh.mtu {
		t.Errorf("the link reads a session MTU of %d, want the lane's %d", got, mesh.mtu)
	}
}
