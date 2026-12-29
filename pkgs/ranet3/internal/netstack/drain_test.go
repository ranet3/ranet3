// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package netstack

import (
	"errors"
	"fmt"
	"math"
	"net/netip"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/srv6"
	"ranet3.com/pkgs/wireguard/tun"
)

// socketQueue is a tun queue whose frames another end of a socket puts in, each one packet
type socketQueue struct {
	recordingDevice
	file  *os.File
	in    int
	reads atomic.Int64
	// taken is closed as the first frame is out of the queue, whose read returns once given is closed. Both are nil for a queue that holds up no read
	taken, given chan struct{}
}

func newSocketQueue(tb testing.TB) *socketQueue {
	tb.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err != nil {
		tb.Fatal(err)
	}
	if err := unix.SetNonblock(fds[0], true); err != nil {
		tb.Fatal(err)
	}
	q := &socketQueue{file: os.NewFile(uintptr(fds[0]), "queue"), in: fds[1]}
	q.writes = make(chan recordedWrite, 16)
	tb.Cleanup(func() { _ = unix.Close(fds[1]) })
	return q
}

func (q *socketQueue) File() *os.File { return q.file }
func (q *socketQueue) Close() error   { return q.file.Close() }

func (q *socketQueue) Read(slab []byte, packets []tun.ReadPacket) (int, error) {
	n, err := q.file.Read(slab[tun.ReadPacketSpacing:])
	if err != nil {
		return 0, err
	}
	q.reads.Add(1)
	if q.taken != nil {
		close(q.taken)
		<-q.given
		q.taken = nil
	}
	packets[0] = tun.ReadPacket{Offset: tun.ReadPacketSpacing, Size: n}
	return 1, nil
}

func (q *socketQueue) put(tb testing.TB, packet []byte) {
	tb.Helper()
	if _, err := unix.Write(q.in, packet); err != nil {
		tb.Fatal(err)
	}
}

// socketLanes is a tun of several socketQueues
type socketLanes struct{ *laneDevice }

func (d socketLanes) Close() error {
	for _, lane := range d.lanes {
		_ = lane.Close()
	}
	return nil
}

// drainMesh is a mesh whose tun has queues, with a default to the peer it returns, which it refuses
func drainMesh(tb testing.TB, queues ...*socketQueue) (*Mesh, *recordingPeer) {
	tb.Helper()
	lanes := make([]tun.Device, len(queues))
	for i, q := range queues {
		lanes[i] = q
	}
	m := &Mesh{Routes: NewRouteTable(), closed: make(chan struct{})}
	m.setDevice(socketLanes{lanesOf(lanes...)})
	m.startInboundWriters()
	chosen := &recordingPeer{}
	m.Routes.Set(netip.Prefix{}, netip.MustParsePrefix("::/0"), chosen.peer(tb, "the mesh's choice"))
	ownSources(m, drainPacket(0))
	m.SetSteering((*srv6.SteerTable)(nil).WithRefusal())
	m.startOutboundPipeline()
	tb.Cleanup(func() {
		for _, q := range queues {
			if q.given != nil {
				select {
				case <-q.given:
				default:
					close(q.given)
				}
			}
		}
		m.Close()
	})
	return m, chosen
}

func drainPacket(i int) []byte {
	return plainV6(segAddr("fd00::1"), segAddr("2001:db8::1"), fmt.Sprintf("datagram %d", i))
}

func isDone(done <-chan struct{}) bool {
	select {
	case <-done:
		return true
	default:
		return false
	}
}

func awaitDone(tb testing.TB, what string, done <-chan struct{}) {
	tb.Helper()
	select {
	case <-done:
	case <-time.After(deliveryTimeout):
		tb.Fatalf("waited %s for %s", deliveryTimeout, what)
	}
}

func drainOf(m *Mesh) <-chan struct{} {
	done, _ := m.Drain()
	return done
}

// testGauge gives each queue room for frames, has something wait ahead of them while held is set, and answers with fails, and to a wait for the
// cores with stuck, while that is not nil
type testGauge struct {
	frames       int
	held         atomic.Bool
	fails, stuck atomic.Pointer[error]
	asks         atomic.Int64
	// unsized is why the gauge cannot tell the room of a queue
	unsized error
}

func (g *testGauge) room() (int, error) {
	if g.unsized != nil {
		return math.MaxInt, g.unsized
	}
	return g.frames, nil
}

func (g *testGauge) waiting() (uint32, error) {
	g.asks.Add(1)
	if err := g.fails.Load(); err != nil {
		return 0, *err
	}
	if g.held.Load() {
		return 1, nil
	}
	return 0, nil
}

func (g *testGauge) outwaitCores() error {
	if err := g.stuck.Load(); err != nil {
		return *err
	}
	return nil
}

func (g *testGauge) close() {}

// A mesh with no reader has nothing on its way to a verdict.
func TestDrainEndsAtOnceWithoutReaders(t *testing.T) {
	if !isDone(drainOf(NewRoutesOnly())) {
		t.Error("a drain of a mesh without a device is not over as it returns")
	}
	if !isDone(drainOf(NewOnDevice(newSocketQueue(t)))) {
		t.Error("a drain of a mesh that reads nothing off its device is not over as it returns")
	}
}

// Every reader sleeps on an empty queue. The drain ends without a frame, and each reader reads on.
func TestDrainWakesSleepingReaders(t *testing.T) {
	queues := []*socketQueue{newSocketQueue(t), newSocketQueue(t), newSocketQueue(t)}
	m, chosen := drainMesh(t, queues...)
	for i := range 20 {
		awaitDone(t, fmt.Sprintf("drain %d of empty queues", i), drainOf(m))
	}
	m.SetSteering(nil)
	for i, q := range queues {
		q.put(t, drainPacket(i))
		waitUntil(t, fmt.Sprintf("what queue %d took behind the drains", i), func() bool { return len(chosen.packets(t)) == i+1 })
	}
}

// A frame that has left its queue, and whose read has not returned, still belongs to what the drain waits for, whichever queue it is.
func TestDrainWaitsForEachReadUnderWay(t *testing.T) {
	for stuck := range 3 {
		t.Run(fmt.Sprintf("queue %d", stuck), func(t *testing.T) {
			queues := []*socketQueue{newSocketQueue(t), newSocketQueue(t), newSocketQueue(t)}
			queues[stuck].taken, queues[stuck].given = make(chan struct{}), make(chan struct{})
			taken := queues[stuck].taken
			m, chosen := drainMesh(t, queues...)
			queues[stuck].put(t, drainPacket(0))
			awaitDone(t, "the frame to leave its queue", taken)
			done := drainOf(m)
			time.Sleep(20 * time.Millisecond)
			if isDone(done) {
				t.Fatal("the drain is over with a frame between its queue and its verdict")
			}
			close(queues[stuck].given)
			awaitDone(t, "the drain behind the read", done)
			m.SetSteering(nil)
			if sent := chosen.packets(t); len(sent) != 0 {
				t.Errorf("%d datagrams from ahead of the drain left by the mesh's choice, want none", len(sent))
			}
			if got := m.TransitCounters().ExitDeclined; got != 1 {
				t.Errorf("%d datagrams were refused, want the one from ahead of the drain", got)
			}
		})
	}
}

// The last frame is out of its queue and the mesh still judges it, which an empty queue does not end the drain for.
func TestDrainWaitsForTheLastVerdict(t *testing.T) {
	q := newSocketQueue(t)
	q.writes = make(chan recordedWrite)
	m := &Mesh{Routes: NewRouteTable(), closed: make(chan struct{})}
	m.setDevice(q)
	own := segAddr("fd00::1")
	m.Routes.Set(netip.Prefix{}, hostPrefix(own), Local)
	m.SetTunAddresses([]netip.Addr{own})
	for range 2 {
		// the mesh writes it back as part of its verdict
		q.put(t, plainV6(own, own, "to the host itself"))
	}
	m.startOutboundPipeline()
	t.Cleanup(func() { closeWriting(m, q.writes) })
	waitUntil(t, "the first frame to leave the queue", func() bool { return q.reads.Load() == 1 })
	done := drainOf(m)
	<-q.writes
	waitUntil(t, "the last frame to leave the queue", func() bool { return q.reads.Load() == 2 })
	time.Sleep(20 * time.Millisecond)
	if !queueEmpty(q) || isDone(done) {
		t.Errorf("with the last frame in its verdict the queue is empty %t and the drain over %t, want only the first", queueEmpty(q), isDone(done))
	}
	<-q.writes
	awaitDone(t, "the drain behind the last verdict", done)
}

// Every queue is empty while something still waits for its turn ahead of them, which gets its verdict within the drain.
func TestDrainWaitsForWhatIsAheadOfTheQueues(t *testing.T) {
	q := newSocketQueue(t)
	m, chosen := drainMesh(t, q)
	gauge := &testGauge{frames: 500}
	gauge.held.Store(true)
	m.gauge = gauge
	left, done := drainOf(m), drainOf(m)
	time.Sleep(20 * time.Millisecond)
	if isDone(done) {
		t.Fatal("the drain is over with a packet ahead of the queues")
	}
	q.put(t, drainPacket(0))
	gauge.held.Store(false)
	awaitDone(t, "the drain behind what was ahead of the queues", done)
	m.SetSteering(nil)
	if sent := chosen.packets(t); len(sent) != 0 {
		t.Errorf("%d datagrams from ahead of the drain left by the mesh's choice, want none", len(sent))
	}
	if isDone(left) {
		t.Error("a drain is over that another took the place of")
	}

	gauge.held.Store(true)
	done = drainOf(m)
	m.Close()
	time.Sleep(5 * drainPoll)
	if isDone(done) {
		t.Error("a drain is over that the mesh's end cut short")
	}
}

// A count that cannot be read, or a wait for the cores that fails ahead of it or behind it, holds a drain open and is told of. The next one that
// succeeds lets it end.
func TestDrainOutlastsAnErrorOfTheGauge(t *testing.T) {
	for _, tc := range []struct {
		name string
		// at is the answer that fails, from the first ask or once a count has been read
		at     func(g *testGauge) *atomic.Pointer[error]
		behind bool
	}{
		{"the count", func(g *testGauge) *atomic.Pointer[error] { return &g.fails }, false},
		{"the wait ahead of the count", func(g *testGauge) *atomic.Pointer[error] { return &g.stuck }, false},
		{"the wait behind the count", func(g *testGauge) *atomic.Pointer[error] { return &g.stuck }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, _ := drainMesh(t, newSocketQueue(t))
			gauge, fails := &testGauge{frames: 500}, errors.New("the kernel does not say")
			gauge.held.Store(tc.behind)
			if !tc.behind {
				tc.at(gauge).Store(&fails)
			}
			m.gauge = gauge
			done, fault := m.Drain()
			if tc.behind {
				waitUntil(t, "a count", func() bool { return gauge.asks.Load() > 0 })
				tc.at(gauge).Store(&fails)
				gauge.held.Store(false)
			}
			waitUntil(t, "the fault to be told of", func() bool { return errors.Is(fault(), fails) })
			time.Sleep(20 * time.Millisecond)
			if isDone(done) {
				t.Fatal("the drain is over with nothing known of what is ahead of the queues")
			}
			tc.at(gauge).Store(nil)
			awaitDone(t, "the drain once the gauge answers", done)
			if err := fault(); err != nil {
				t.Errorf("the drain is over and still tells of %v", err)
			}
		})
	}
}

// A queue length that cannot be read has the drain last until the queue runs empty, however many frames that takes, and is told of meanwhile.
func TestDrainTellsOfAQueueLengthItCannotRead(t *testing.T) {
	q := newSocketQueue(t)
	q.writes = make(chan recordedWrite)
	m := &Mesh{Routes: NewRouteTable(), closed: make(chan struct{})}
	m.setDevice(q)
	fails := errors.New("the kernel does not say")
	m.gauge = &testGauge{unsized: fails}
	own := segAddr("fd00::1")
	m.Routes.Set(netip.Prefix{}, hostPrefix(own), Local)
	m.SetTunAddresses([]netip.Addr{own})
	for range 3 {
		q.put(t, plainV6(own, own, "to the host itself"))
	}
	m.startOutboundPipeline()
	t.Cleanup(func() { closeWriting(m, q.writes) })
	waitUntil(t, "the first frame to leave the queue", func() bool { return q.reads.Load() == 1 })
	done, fault := m.Drain()
	waitUntil(t, "the fault to be told of", func() bool { return errors.Is(fault(), fails) })
	<-q.writes
	<-q.writes
	waitUntil(t, "the last frame to leave the queue", func() bool { return q.reads.Load() == 3 })
	if isDone(done) {
		t.Error("the drain is over ahead of the last verdict")
	}
	<-q.writes
	awaitDone(t, "the drain behind the empty queue", done)
}

// The gauge is asked less often the longer a drain lasts, and no more once the drain is given up.
func TestDrainAsksTheGaugeEverMoreSlowly(t *testing.T) {
	m, _ := drainMesh(t, newSocketQueue(t))
	gauge := &testGauge{frames: 500}
	gauge.held.Store(true)
	m.gauge = gauge
	done := drainOf(m)
	time.Sleep(400 * time.Millisecond)
	// some 40, where one each millisecond would be several hundred
	if asks := gauge.asks.Load(); asks < 5 || asks > 80 {
		t.Errorf("the gauge was asked %d times in 400 ms", asks)
	}
	m.EndDrain()
	time.Sleep(2 * drainPollMax)
	asks := gauge.asks.Load()
	time.Sleep(3 * drainPollMax)
	if more := gauge.asks.Load() - asks; more != 0 || isDone(done) {
		t.Errorf("a drain that was given up asked %d more times and is over %t", more, isDone(done))
	}
	gauge.held.Store(false)
	awaitDone(t, "the drain behind it", drainOf(m))
}

// closeWriting closes m and takes what it still writes, which a failed test can have left it at.
func closeWriting(m *Mesh, writes <-chan recordedWrite) {
	closed := make(chan struct{})
	go func() { defer close(closed); m.Close() }()
	for {
		select {
		case <-writes:
		case <-closed:
			return
		}
	}
}

// A queue that is never empty ends the drain with as many frames as it has room for, each counted behind its verdict.
func TestDrainEndsAfterOneQueueLength(t *testing.T) {
	const room = 5
	full := newSocketQueue(t)
	full.writes = make(chan recordedWrite)
	// nobody takes this one out, so the queue always holds something
	full.put(t, drainPacket(0))
	dev := &countedQueue{socketQueue: full, asked: make(chan struct{}), frames: make(chan []byte), over: make(chan struct{})}
	m := &Mesh{Routes: NewRouteTable(), closed: make(chan struct{})}
	m.setDevice(dev)
	m.gauge = &testGauge{frames: room}
	own := segAddr("fd00::1")
	m.Routes.Set(netip.Prefix{}, hostPrefix(own), Local)
	m.SetTunAddresses([]netip.Addr{own})
	m.startOutboundPipeline()
	t.Cleanup(func() { close(dev.over); closeWriting(m, full.writes) })

	// the mesh writes a datagram to an address of the tun's back as part of its verdict, so one frame is judged once its write is taken
	frame := plainV6(own, own, "to the host itself")
	give := func() { <-dev.asked; dev.frames <- frame }
	judge := func(frames int) {
		for range frames {
			give()
			<-full.writes
		}
	}
	begin := func() <-chan struct{} {
		// a read under way as the drain is called counts for none of it
		<-dev.asked
		done := drainOf(m)
		waitUntil(t, "the drain to begin", m.draining.Load().begun.Load)
		dev.frames <- frame
		<-full.writes
		return done
	}
	open := func(done <-chan struct{}, why string) {
		t.Helper()
		time.Sleep(20 * time.Millisecond)
		if isDone(done) {
			t.Fatalf("the drain is over %s", why)
		}
	}

	first := begin()
	judge(room - 1)
	open(first, "a frame short of what the queue has room for")
	give()
	open(first, "ahead of the last frame's verdict")
	<-full.writes
	awaitDone(t, "the drain after one queue length", first)

	second := begin()
	judge(2)
	third := begin()
	judge(room - 1)
	open(third, "with frames counted from ahead of its call")
	judge(1)
	awaitDone(t, "the drain that took another's place", third)
	if isDone(second) {
		t.Error("a drain is over that another took the place of")
	}
}

// countedQueue says when it is read and hands out the frames of a test, and looks to a drain like the socketQueue under it
type countedQueue struct {
	*socketQueue
	asked  chan struct{}
	frames chan []byte
	over   chan struct{}
}

func (q *countedQueue) Read(slab []byte, packets []tun.ReadPacket) (int, error) {
	select {
	case q.asked <- struct{}{}:
	case <-q.over:
		return 0, os.ErrClosed
	}
	select {
	case frame := <-q.frames:
		return layOut(slab, packets, [][]byte{frame}), nil
	case <-q.over:
		return 0, os.ErrClosed
	}
}

// A queue that cannot be asked holds a drain open until a queue length has passed.
func TestQueueThatCannotBeAskedIsNotEmpty(t *testing.T) {
	if queueEmpty(&recordingDevice{}) {
		t.Error("a queue without a file counts as empty")
	}
	q := newSocketQueue(t)
	if !queueEmpty(q) {
		t.Error("an empty queue does not count as empty")
	}
	q.put(t, drainPacket(0))
	if queueEmpty(q) {
		t.Error("a queue with a frame counts as empty")
	}
	if err := q.Close(); err != nil {
		t.Fatal(err)
	}
	if queueEmpty(q) {
		t.Error("a closed queue counts as empty")
	}
}
