// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build !race

// Under the race detector the flood is often too slow for b's hub to refuse, so the witness's premise is unreliable there.

package client

import (
	"log/slog"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/netnstest"
	"ranet3.com/pkgs/ranet3/internal/netstack"
)

// floodFor is how long a floods b
const floodFor = 10 * time.Second

// a's neighbor at b stays up through a flood of their session's data that b's hub cannot hold
// a floods b through the session with datagrams of the session's budget, coalesced into whole receive buffers at b, past what b's hub holds for the session
// b's hub refuses buffers of the flood, while each of a's Hellos fits the room the session has left
// b hears a's Hellos through the flood and never times a out
func TestLabNeighborStaysUpThroughAFloodItsHubRefuses(t *testing.T) {
	if !netnstest.TUNTakesUDPOffload(t) {
		t.Skip("kernel does not support UDP segmentation offload on a tun, so the flood reaches b a datagram a read, each charged its copy, and never past what b's hub holds for the session")
	}
	specs := []labSpec{
		{announce: []string{lineA[4].String() + "/32"}, hosts: []netip.Prefix{netip.PrefixFrom(lineA[4], 32)}, dial: []int{1}},
		{announce: []string{lineB[4].String() + "/32"}, hosts: []netip.Prefix{netip.PrefixFrom(lineB[4], 32)}},
	}
	nodes := startLab(t, specs, lineLinks[:1])
	a, b := nodes[0], nodes[1]
	run(t, a.loopbackNode, b.loopbackNode)
	labRoutes(t, a, lineB[4])
	labRoutes(t, b, lineA[4])
	labSession(t, a, lineB[4], netstack.DefaultMTU)
	_ = labListen(t, b)
	payload := netstack.DefaultMTU - 28
	segments := min(64, 65000/payload)
	var fd int
	if err := a.ns.Do(func() (err error) {
		if fd, err = unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0); err != nil {
			return err
		}
		if err := unix.SetsockoptInt(fd, unix.IPPROTO_UDP, unix.UDP_SEGMENT, payload); err != nil {
			return err
		}
		return unix.Connect(fd, &unix.SockaddrInet4{Port: lineListen, Addr: lineB[4].As4()})
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	timedOut := func(kind, _ string, _ []slog.Attr) bool { return kind == "babel.neighbor.timeout" }
	refusedBefore := b.client.hub.Dropped().BorrowLimit
	started := time.Now()
	var stop atomic.Bool
	var sent, failed atomic.Uint64
	var wg sync.WaitGroup
	wg.Go(func() {
		buf := make([]byte, payload*segments)
		for !stop.Load() {
			if _, err := unix.Write(fd, buf); err == nil {
				sent.Add(uint64(segments))
			} else {
				failed.Add(1)
			}
		}
	})
	time.Sleep(floodFor)
	stop.Store(true)
	wg.Wait()
	refused := b.client.hub.Dropped().BorrowLimit - refusedBefore
	timeouts := len(b.events.Recorded(timedOut, time.Since(started)))
	t.Logf("a sent %d datagrams of %d bytes in %s with %d writes failed, b's hub refused %d past the session's borrow limit and timed a out %d times", sent.Load(), payload, floodFor, failed.Load(), refused, timeouts)
	if refused == 0 {
		t.Fatalf("b's hub refused none of the %d datagrams a sent in %s, want the flood past what it holds for the session", sent.Load(), floodFor)
	}
	if timeouts != 0 {
		t.Errorf("b timed a out %d times in a flood of %s its hub refused %d datagrams of, want a's Hellos heard through it", timeouts, floodFor, refused)
	}
}
