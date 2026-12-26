// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const (
	startDelay = 500 * time.Millisecond
	readWait   = 200 * time.Millisecond
)

func TestHeader(t *testing.T) {
	var b [headerSize]byte
	header(b[:], 0x01020304, 0x05060708, 0x090a0b0c0d0e0f10)
	for i, v := range b {
		if v != byte(i+1) {
			t.Fatalf("byte %d is %d", i, v)
		}
	}
}

func TestDelivery(t *testing.T) {
	c := newCounter(9, 2, 70)
	c.last = time.Unix(0, 0)
	end := time.Unix(0, 16)
	var packet [headerSize]byte
	for i, seq := range []uint64{0, 64, 64, 1, 63, 65} {
		header(packet[:], 9, 2, seq)
		c.record(packet[:], end, time.Unix(0, int64(i*i)))
	}
	got, err := c.finish(67, end)
	want := counts{Sent: 67, Unique: 5, Lost: 62, Repeated: 1, Reordered: 2, Late: 2, Gap: 8 * time.Nanosecond}
	if err != nil || got != want {
		t.Fatalf("got %+v, %v, want %+v", got, err, want)
	}
	if _, err := c.finish(65, end); err == nil {
		t.Fatal("accepted an unsent sequence")
	}
}

func TestWindow(t *testing.T) {
	c := newCounter(9, 2, 3)
	var packet [headerSize]byte
	end := time.Unix(1, 0)
	c.last = end.Add(-time.Second)
	header(packet[:], 8, 2, 0)
	c.record(packet[:], end, end.Add(-time.Millisecond))
	header(packet[:], 9, 2, 0)
	c.record(packet[:], end, end.Add(20*time.Millisecond))
	header(packet[:], 9, 2, 1)
	c.record(packet[:], end, end.Add(drain))
	got, err := c.finish(2, end)
	if err != nil || got != (counts{Sent: 2, Unique: 1, Late: 1, Lost: 1, Foreign: 1, Gap: time.Second}) {
		t.Fatalf("got %+v, %v", got, err)
	}
}

func TestFlowGap(t *testing.T) {
	start := time.Unix(1, 0)
	end := start.Add(time.Second)
	for _, tc := range []struct {
		arrivals []int
		gap      time.Duration
	}{
		{[]int{100, 200, 300, 400, 500}, 500 * time.Millisecond},
		{[]int{600, 800}, 600 * time.Millisecond},
		{[]int{100, 1200}, 900 * time.Millisecond},
		{nil, time.Second},
	} {
		c := newCounter(9, 2, 10)
		c.last = start
		var packet [headerSize]byte
		for i, ms := range tc.arrivals {
			header(packet[:], 9, 2, uint64(i))
			c.record(packet[:], end, start.Add(time.Duration(ms)*time.Millisecond))
		}
		got, err := c.finish(10, end)
		if err != nil || got.Gap != tc.gap {
			t.Errorf("arrivals %v ms: gap %v, %v, want %v", tc.arrivals, got.Gap, err, tc.gap)
		}
	}
}

func TestPairCoverage(t *testing.T) {
	l := load{Segments: maxSegments, Pairs: make([]pair, maxPairs)}
	var seen [maxPairs]int
	for flow := range flows {
		for batch := range maxPairs / flows {
			seen[l.pairIndex(uint64(batch*l.Segments), flow)]++
		}
	}
	for i, n := range seen {
		if n != 1 {
			t.Fatalf("pair %d used %d times", i, n)
		}
	}
}

func TestForeignPacket(t *testing.T) {
	// the counter of 70 packets has room for 128
	for _, id := range [][3]uint32{{9, 1, 0}, {9, 2, 70}, {9, 2, 128}} {
		c := newCounter(9, 2, 70)
		var packet [headerSize]byte
		header(packet[:], id[0], id[1], uint64(id[2]))
		c.record(packet[:], time.Time{}, time.Time{})
		if _, err := c.finish(70, time.Time{}); err == nil || c.Unique != 0 {
			t.Errorf("accepted %v", id)
		}
	}
}

func TestDistribution(t *testing.T) {
	for n := uint64(1); n <= 1024; n++ {
		var sum uint64
		for i := range flows {
			sum += share(n, i)
		}
		if sum != n {
			t.Fatalf("requested %d packets, got %d", n, sum)
		}
	}
}

func TestControlCount(t *testing.T) {
	a := netip.IPv6Loopback()
	l := load{Pairs: []pair{{From: a, To: a}}}
	if err := json.Unmarshal([]byte(`{"packets":8328,"seconds":10,"size":64,"segments":1}`), &l); err != nil {
		t.Fatal(err)
	}
	if err := l.validate(); err != nil {
		t.Fatalf("refused the exact count for a fractional packet rate: %v", err)
	}
	if got := l.offset(4164); got != 5*time.Second {
		t.Fatalf("halfway through a fractional rate at %v", got)
	}
	l.Seconds, l.Packets = maxSeconds, maxSeconds*maxRate
	if got := l.offset(uint64(l.Packets - 1)); got != maxSeconds*time.Second-time.Second/maxRate {
		t.Fatalf("last write at %v", got)
	}
}

// end is one end of a trial as the harness drives it, past the digest it answers first
type end struct {
	in   *json.Encoder
	out  *json.Decoder
	done chan error
}

func startEnd(t *testing.T, run func(*json.Decoder, *json.Encoder) error) end {
	t.Helper()
	input, in, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	out, output, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	e := end{json.NewEncoder(in), json.NewDecoder(out), make(chan error, 1)}
	go func() {
		err := run(json.NewDecoder(input), json.NewEncoder(output))
		e.done <- errors.Join(err, input.Close(), output.Close())
	}()
	t.Cleanup(func() {
		if err := errors.Join(in.Close(), out.Close()); err != nil {
			t.Error(err)
		}
	})
	var digest string
	if err := e.out.Decode(&digest); err != nil {
		t.Fatal(err, <-e.done)
	}
	return e
}

// inject writes datagrams of its own to the socket of flow
func inject(t *testing.T, flow int, run uint32, length, count int) {
	t.Helper()
	conn, err := net.DialUDP("udp6", nil, &net.UDPAddr{IP: net.IPv6loopback, Port: firstPort + flow})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	b := make([]byte, max(length, headerSize))
	header(b, run, uint32(flow), 0)
	for range count {
		if _, err := conn.Write(b[:length]); err != nil {
			t.Fatal(err)
		}
	}
}

// boundThreads returns the threads of this process that are bound to one CPU, each with its CPU
func boundThreads(t *testing.T) map[int]int {
	t.Helper()
	threads, err := os.ReadDir("/proc/self/task")
	if err != nil {
		t.Fatal(err)
	}
	bound := map[int]int{}
	for _, thread := range threads {
		id, err := strconv.Atoi(thread.Name())
		if err != nil {
			t.Fatal(err)
		}
		var set unix.CPUSet
		if err := unix.SchedGetaffinity(id, &set); err != nil && !errors.Is(err, unix.ESRCH) {
			t.Fatal(err)
		}
		if set.Count() != 1 {
			continue
		}
		cpu := 0
		for !set.IsSet(cpu) {
			cpu++
		}
		bound[id] = cpu
	}
	return bound
}

func TestSenderCPUs(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(2))
	a := netip.IPv6Loopback()
	l := load{Run: 9, Packets: 64, Seconds: 1, Size: 64, Segments: 1, Pairs: []pair{{From: a, To: a}}}
	refused := make(chan error)
	go func() {
		// the goroutine ends with its lock, and the narrowed thread with it
		runtime.LockOSThread()
		cpus, err := senderCPUs(1)
		if err == nil {
			var one unix.CPUSet
			one.Set(cpus[0])
			err = unix.SchedSetaffinity(0, &one)
		}
		if err != nil {
			t.Error(err)
		}
		if again, err := senderCPUs(1); err != nil || !slices.Equal(again, cpus) {
			t.Errorf("one thread on %v: got %v, %v", cpus, again, err)
		}
		refused <- l.send(json.NewDecoder(strings.NewReader("")), json.NewEncoder(io.Discard))
	}()
	const want = "2 sender threads need a CPU each, 1 available"
	if err := <-refused; err == nil || err.Error() != want {
		t.Errorf("sent with %v, want %s", err, want)
	}
}

func TestLoopback(t *testing.T) {
	// the kernel gives a socket at most twice the buffer it asks for, so these never fit
	const length = 60000
	const foreign = 2*bufferSize/length + 1
	// fewer workers than flows, as the harness runs them
	const workers = 2
	if runtime.NumCPU() < workers {
		t.Skip("each worker needs a CPU")
	}
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(workers))
	cpus, err := senderCPUs(workers)
	if err != nil {
		t.Fatal(err)
	}
	a := netip.IPv6Loopback()
	for _, l := range []load{
		{Packets: 4001, Size: 1400, Segments: maxSegments},
		{Packets: maxRate, Size: 64, Segments: 1, Overload: true},
	} {
		l.Run, l.Seconds, l.Pairs = 9, 1, []pair{{From: a, To: a}}
		t.Run(fmt.Sprintf("%d/%d", l.Size, l.Segments), func(t *testing.T) {
			receiver, sender := startEnd(t, l.receive), startEnd(t, l.send)
			// they wait in the first socket until the receiver knows its start
			inject(t, 0, l.Run+1, length, foreign)
			before := boundThreads(t)
			start := time.Now().Add(startDelay).UnixNano()
			var tx result
			var rx arrivals
			if err := errors.Join(receiver.in.Encode(start), sender.in.Encode(start)); err != nil {
				t.Fatal(err)
			}
			// each worker is a thread of its own, and all of them are bound at the same time
			var senders map[int]int
			for len(senders) < workers && time.Now().UnixNano() < start {
				time.Sleep(time.Millisecond)
				senders = boundThreads(t)
				maps.DeleteFunc(senders, func(id, _ int) bool {
					_, old := before[id]
					return old
				})
			}
			if got := slices.Sorted(maps.Values(senders)); !slices.Equal(got, cpus) {
				t.Errorf("threads %v send, want one on each of CPUs %v", senders, cpus)
			}
			if err := errors.Join(sender.out.Decode(&tx), <-sender.done,
				receiver.in.Encode(tx.Sent), receiver.out.Decode(&rx), <-receiver.done); err != nil {
				t.Fatal(err)
			}
			// the runtime never ends the main thread, and the others go shortly after their workers
			for deadline := time.Now().Add(startDelay); ; time.Sleep(time.Millisecond) {
				left := boundThreads(t)
				if delete(left, os.Getpid()); len(left) == 0 {
					break
				}
				if time.Now().After(deadline) {
					t.Errorf("threads %v outlive their workers", left)
					break
				}
			}
			var sent, unique, lost uint64
			for i, flow := range rx.Flows {
				if flow.Sent != tx.Sent[i] || flow.Repeated != 0 || i > 0 && flow.Foreign != 0 || flow.Unique > 0 && flow.Pairs != 1 {
					t.Errorf("flow %d sent %d, received %+v", i, tx.Sent[i], flow)
				}
				sent, unique, lost = sent+flow.Sent, unique+flow.Unique, lost+flow.Lost
			}
			// a worker that starts late sends nothing
			if unique == 0 && tx.MaxLag <= maxLag || tx.Start != start || rx.Start != start || tx.Digest != rx.Digest {
				t.Errorf("%d packets arrived, started at %d and %d, want %d", unique, tx.Start, rx.Start, start)
			}
			if l.Overload {
				if sent >= maxRate || tx.InWindow != sent {
					t.Errorf("sent %d packets, %d of them in the window", sent, tx.InWindow)
				}
				return
			}
			if tx.MaxLag <= maxLag && sent != uint64(l.Packets) {
				t.Errorf("sent %d of %d packets with lag %v", sent, l.Packets, tx.MaxLag)
			}
			if dropped := foreign - rx.Flows[0].Foreign; dropped == 0 || rx.After-rx.Before != lost+dropped {
				t.Errorf("the sockets dropped %d datagrams, want %d of the trial and %d foreign ones", rx.After-rx.Before, lost, dropped)
			}
		})
	}
}

func TestReceiveRefusal(t *testing.T) {
	a := netip.IPv6Loopback()
	l := load{Run: 9, Packets: 64, Seconds: 1, Size: 64, Segments: 1, Pairs: []pair{{From: a, To: a}, {From: netip.MustParseAddr("2001:db8::1"), To: a}}}
	receiver := startEnd(t, l.receive)
	// one without a whole header, one of another pair, a long one, and a long one of another run
	for i, tc := range []struct {
		run    uint32
		length int
	}{{8, headerSize - 1}, {9, headerSize}, {9, headerSize + 1}, {8, headerSize + 1}} {
		inject(t, i, tc.run, tc.length, 1)
	}
	if err := receiver.in.Encode(time.Now().Add(startDelay).UnixNano()); err != nil {
		t.Fatal(err)
	}
	const want = "unexpected datagram length\nunexpected pair\nunexpected datagram length"
	if err := <-receiver.done; err == nil || err.Error() != want {
		t.Errorf("ended in %v, want %s", err, want)
	}
}

func TestSocketDrops(t *testing.T) {
	const packets = 64
	conn, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetReadBuffer(1); err != nil {
		t.Fatal(err)
	}
	sender, err := net.DialUDP("udp6", nil, conn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	before, err := socketDrops([]*net.UDPConn{conn, sender})
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 1024)
	for range packets {
		if _, err := sender.Write(buf); err != nil {
			t.Fatal(err)
		}
	}
	var received uint64
	for {
		if err := conn.SetReadDeadline(time.Now().Add(readWait)); err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Read(buf); errors.Is(err, os.ErrDeadlineExceeded) {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		received++
	}
	after, err := socketDrops([]*net.UDPConn{conn, sender})
	if err != nil || received == packets || after-before != packets-received {
		t.Errorf("read %d of %d packets, and the socket dropped %d, %v", received, packets, after-before, err)
	}
}

func TestSendSchedule(t *testing.T) {
	end := time.Unix(1, 0)
	due := end.Add(-time.Millisecond)
	var s schedule
	if !s.admit(due, due, end, 32) || s.inWindow != 32 {
		t.Fatalf("first write counted %d packets", s.inWindow)
	}
	if !s.admit(due, end, end, 1) || !s.admit(due, due.Add(10*time.Millisecond), end, 1) {
		t.Error("refused a write due in the window within the lag bound")
	}
	if s.inWindow != 32 || s.lag != 10*time.Millisecond {
		t.Errorf("in-window count %d, largest lag %v", s.inWindow, s.lag)
	}
	if !s.admit(due, due.Add(time.Microsecond), end, 1) || s.lag != 10*time.Millisecond {
		t.Errorf("lost the largest lag, got %v", s.lag)
	}
	if s.admit(due, due.Add(10*time.Millisecond+1), end, 1) || s.lag != 10*time.Millisecond+1 {
		t.Errorf("late write did not stop the sender at lag %v", s.lag)
	}
	var r result
	r.account([]schedule{s, {inWindow: 2, lag: time.Microsecond}})
	if r.MaxLag != 10*time.Millisecond+1 || r.InWindow != 35 {
		t.Fatalf("reported lag %v and in-window count %d", r.MaxLag, r.InWindow)
	}
}

func TestOverloadSchedule(t *testing.T) {
	start := time.Unix(1, 0)
	end := start.Add(time.Second)
	s := schedule{overload: true}
	for now := start; now.Before(end); now = now.Add(maxLag) {
		if !s.admit(start, now, end, 1) {
			t.Fatalf("stopped %v behind the schedule without a pause", now.Sub(start))
		}
	}
	if s.inWindow != 100 || s.admit(start, end, end, 1) || s.lag != maxLag {
		t.Fatalf("counted %d writes and lag %v up to the end of the window", s.inWindow, s.lag)
	}
	for _, tc := range []struct{ last, now time.Time }{
		{start, start.Add(maxLag + 1)},
		{end.Add(-maxLag), end.Add(1)},
	} {
		s := schedule{overload: true}
		if !s.admit(tc.last, tc.last, end, 1) || s.admit(start, tc.now, end, 1) || s.lag != maxLag+1 {
			t.Errorf("pause from %v to %v reported as lag %v", tc.last.Sub(start), tc.now.Sub(start), s.lag)
		}
	}
	s = schedule{overload: true}
	if s.admit(start, start.Add(maxLag+1), end, 1) {
		t.Error("the first write came late")
	}
	// one write every 7.8125 ms, and the last one is left unsent
	const step = time.Second / 128
	for _, tc := range []struct{ last, now, lag time.Duration }{
		{time.Second - 2*step, time.Second + 375*time.Microsecond, 2*step + 375*time.Microsecond},
		{time.Second - step, time.Second, step},
	} {
		s := schedule{overload: true, last: start}
		if last := start.Add(tc.last); !s.admit(last, last, end, 1) {
			t.Fatalf("refused the write due at %v", tc.last)
		}
		if s.admit(end.Add(-step), start.Add(tc.now), end, 1) || s.lag != tc.lag {
			t.Errorf("silence from %v to %v reported as lag %v", tc.last, tc.now, s.lag)
		}
	}
	// a slow schedule asks for the silence itself
	s = schedule{overload: true, last: start}
	for due := start; due.Before(end); due = due.Add(4 * step) {
		if !s.admit(due, due, end, 1) || s.lag != 0 {
			t.Fatalf("on time at %v with lag %v", due.Sub(start), s.lag)
		}
	}
}
