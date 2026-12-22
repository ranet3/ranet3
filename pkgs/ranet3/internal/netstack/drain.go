// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package netstack

import (
	"math"
	"os"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
	"ranet3.com/pkgs/wireguard/tun"
)

// tunGauge asks the kernel what waits for the readers of a tun. A mesh without
// one has readers that wait for an empty queue alone.
type tunGauge interface {
	// room is at least the frames one queue holds, with why it cannot tell where
	// it gives more than any holds.
	room() (int, error)
	// waiting is how many packets wait ahead of the queues.
	waiting() (uint32, error)
	// outwaitCores returns once each packet a core was moving at the call has got
	// to where waiting counts it, into a queue or lost, or with why it cannot wait.
	outwaitCores() error
	close()
}

// drainPoll and drainPollMax bound the pause between two looks at the packets
// ahead of the queues, an 8th of the time the drain has taken. Each look takes
// the kernel's lock on its links.
const (
	drainPoll    = time.Millisecond
	drainPollMax = 100 * time.Millisecond
)

// drain is one wait for the packets in the tun, which each reader passes once.
type drain struct {
	// begun is set once every packet the drain is for is in a queue, which then
	// holds no more than frames.
	begun  atomic.Bool
	frames int
	due    atomic.Int32
	done   chan struct{}
	// fault holds the error of the last look at the link or its queues
	fault atomic.Pointer[error]
}

// none takes a count it cannot read for some.
func (d *drain) none(waiting uint32, err error) bool {
	d.fault.Store(&err)
	return err == nil && waiting == 0
}

func (d *drain) lastFault() error {
	if fault := d.fault.Load(); fault != nil {
		return *fault
	}
	return nil
}

// Drain returns a channel that closes once every packet the kernel had handed
// the tun by the call has met its verdict. A call made before the channel closes
// takes its place, as EndDrain ends it, and the channel can then stay open.
// fault gives the error that holds the drain up, nil without one.
//
// A packet can wait for its turn ahead of the tun's queues, where the link
// orders them its own way, so the drain begins once none waits there. A queue is
// first in, first out, and a read takes one frame of it. So a reader has met
// what its queue held once it found the queue empty or took as many frames as
// the queue has room for. A marked packet would speak for one queue only, which
// the kernel picks by a hash of the packet's flow, and could pass others on its
// way there.
func (m *Mesh) Drain() (done <-chan struct{}, fault func() error) {
	d := &drain{done: make(chan struct{})}
	if m.readers == 0 {
		close(d.done)
		return d.done, d.lastFault
	}
	d.due.Store(int32(m.readers))
	m.draining.Store(d)
	if m.gauge == nil {
		m.beginDrain(d, math.MaxInt)
		return d.done, d.lastFault
	}
	outwaited := func() bool { return d.none(0, m.gauge.outwaitCores()) }
	counted := func() bool { return d.none(m.gauge.waiting()) }
	go func() {
		start := time.Now()
		for _, passed := range []func() bool{outwaited, counted, outwaited} {
			for !passed() {
				select {
				case <-time.After(min(max(time.Since(start)/8, drainPoll), drainPollMax)):
				case <-m.closed:
					return
				}
				if m.draining.Load() != d {
					return
				}
			}
		}
		frames, err := m.gauge.room()
		// The drain then lasts until each reader finds its queue empty.
		d.fault.Store(&err)
		m.beginDrain(d, max(frames, 1))
	}()
	return d.done, d.lastFault
}

// EndDrain gives up the drain under way, if any.
func (m *Mesh) EndDrain() { m.draining.Store(nil) }

// beginDrain has the readers pass d from here on.
func (m *Mesh) beginDrain(d *drain, frames int) {
	d.frames = frames
	d.begun.Store(true)
	for _, queue := range m.queues {
		if file := queue.File(); file != nil {
			// A reader asleep on an empty queue wakes and takes no frame for it.
			_ = file.SetReadDeadline(time.Unix(1, 0))
		}
	}
}

// drainer is one reader's part in the mesh's drains.
type drainer struct {
	at   *drain
	left int
}

// meet is called between a verdict and the next read.
func (r *drainer) meet(d *drain, queue tun.Queue) {
	if d != r.at {
		if !d.begun.Load() {
			return
		}
		r.at, r.left = d, d.frames
	}
	if r.left > 0 && queueEmpty(queue) {
		r.took(r.left)
	}
}

// took is called behind the verdict on what frames held.
func (r *drainer) took(frames int) {
	if r.left == 0 {
		return
	}
	if r.left -= frames; r.left == 0 && r.at.due.Add(-1) == 0 {
		close(r.at.done)
	}
}

// queueEmpty takes a queue it cannot ask for one that holds something.
func queueEmpty(queue tun.Queue) (empty bool) {
	file := queue.File()
	if file == nil {
		return false
	}
	conn, err := file.SyscallConn()
	if err != nil {
		return false
	}
	err = conn.Control(func(fd uintptr) {
		ready, err := 0, error(unix.EINTR)
		for err == unix.EINTR {
			ready, err = unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, 0)
		}
		empty = err == nil && ready == 0
	})
	return err == nil && empty
}

// endWake lets a reader Drain woke read again. The reader looks for the drain
// behind it, so the wake of a later one is not lost.
func endWake(file *os.File) { _ = file.SetReadDeadline(time.Time{}) }
