// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build !race

// Under the race detector the flood is often too slow for b's hub to refuse, so the witness's premise is unreliable there.

package client

import (
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/netnstest"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/schema"
)

const (
	// floodWait is how long a datagram of a's may wait behind the data b holds for the session and still be told from a lost one
	// so the test asks of its host that b writes out the most it holds for one session within floodWait
	floodWait = 2 * time.Second
	// floodHello is each node's Hello interval, so that a hold, three and a half of them, outlasts one interval and floodWait, and ends at three Hellos lost in a row
	floodHello = floodWait * 2 / 5
	// floodProbeTimeout is how long a waits for a probe's answer, as long as the hold
	floodProbeTimeout = floodHello + floodWait
	// floodConfirm is how long after each answer a probes its budget again
	floodConfirm = 50 * time.Millisecond
	// floodFor is how long a floods b, some fifty Hellos
	floodFor = 50 * floodHello
	// floodLost is the most probes a may lose in the flood, a limit set between what sound code and code without the sender's rule lost in recorded floods, with little margin on a loaded host
	floodLost = 7
)

// a's neighbor at b stays up and a's budget stands through a flood of their session's data that b's hub cannot hold
// a floods b through the session with datagrams of the session's budget, coalesced into whole receive buffers at b, past what b's hub holds for the session
// b's hub refuses buffers of the flood, while each of a's Hellos, probes and companions fits the room the session has left
// b hears a's Hellos through the flood and never times a out, and a, whose probes have the size of the flood's datagrams, has most of them answered, so it never reads the refusals as a path that carries less
func TestLabNeighborStaysUpThroughAFloodItsHubRefuses(t *testing.T) {
	if !netnstest.TUNTakesUDPOffload(t) {
		t.Skip("kernel does not support UDP segmentation offload on a tun, so the flood reaches b a datagram a read, each charged its copy, and never past what b's hub holds for the session")
	}
	hello := func(cfg *config.Config) { cfg.Cap.Babel.Hello = schema.Duration(floodHello) }
	specs := []labSpec{
		{announce: []string{lineA[4].String() + "/32"}, hosts: []netip.Prefix{netip.PrefixFrom(lineA[4], 32)}, dial: []int{1}, change: hello},
		{announce: []string{lineB[4].String() + "/32"}, hosts: []netip.Prefix{netip.PrefixFrom(lineB[4], 32)}, change: hello},
	}
	nodes := startLab(t, specs, lineLinks[:1])
	a, b := nodes[0], nodes[1]
	a.client.probeTimeout, a.client.confirmEvery = floodProbeTimeout, floodConfirm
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
	moved := func(kind, _ string, _ []slog.Attr) bool { return kind == "pmtu.changed" }
	refusedBefore, ackedBefore, lostBefore := b.client.hub.Dropped().BorrowLimit, a.client.probes.acked.Load(), a.client.probes.lost.Load()
	droppedBefore := hubSocketDrops(t, b)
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
	// a has one probe out at a time, so one more answer than at the flood's end settles the fate of every probe a sent in it
	// a probes its budget again only once it sent data since the last time, so each look sends a datagram
	answered := a.client.probes.acked.Load()
	waitFor(t, convergeBudget, "b to answer a probe of a's after the flood", func() bool {
		_, _ = unix.Write(fd, []byte{0})
		return a.client.probes.acked.Load() > answered
	})
	refused := b.client.hub.Dropped().BorrowLimit - refusedBefore
	timeouts := len(b.events.Recorded(timedOut, time.Since(started)))
	moves := a.events.Recorded(moved, time.Since(started))
	lost := a.client.probes.lost.Load() - lostBefore
	t.Logf("b answered %d of a's probes through the flood and %d were lost, and linux dropped %d datagrams or messages of several at b's hub sockets", answered-ackedBefore, lost, hubSocketDrops(t, b)-droppedBefore)
	t.Logf("a sent %d datagrams of %d bytes in %s with %d writes failed, b's hub refused %d past the session's borrow limit and timed a out %d times", sent.Load(), payload, floodFor, failed.Load(), refused, timeouts)
	if refused == 0 {
		t.Fatalf("b's hub refused none of the %d datagrams a sent in %s, want the flood past what it holds for the session", sent.Load(), floodFor)
	}
	if timeouts != 0 {
		t.Errorf("b timed a out %d times in a flood of %s its hub refused %d datagrams of, want a's Hellos heard through it", timeouts, floodFor, refused)
	}
	if answered == ackedBefore {
		t.Errorf("b answered none of a's probes in a flood of %s", floodFor)
	}
	// a full socket of b's may lose any datagram, so a few probes lost are no failure
	// a budget that stands proves too little, since one lost with its companion counts nothing against the size
	if lost > floodLost || len(moves) != 0 {
		t.Errorf("a lost %d probes and moved its budget %d times in a flood of %s b's hub refused %d datagrams of, want %d lost at most and the budget to stand: %v", lost, len(moves), floodFor, refused, floodLost, moves)
	}
}

// hubSocketDrops counts the drops of linux at the receive buffers of node's hub sockets, from /proc/net/udp and udp6 for its port, with a message of several datagrams as one
// the namespace's counters add the drops at the flood's own listener, which reads nothing
func hubSocketDrops(t *testing.T, node *labNode) int {
	t.Helper()
	total, port := 0, fmt.Sprintf(":%04X", labMeshPort)
	if err := node.ns.Do(func() error {
		for _, path := range []string{"/proc/thread-self/net/udp", "/proc/thread-self/net/udp6"} {
			text, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			for line := range strings.Lines(string(text)) {
				if fields := strings.Fields(line); len(fields) > 1 && strings.HasSuffix(fields[1], port) {
					drops, err := strconv.Atoi(fields[len(fields)-1])
					if err != nil {
						return err
					}
					total += drops
				}
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("read the drops of %s's hub sockets: %v", node.name, err)
	}
	return total
}
