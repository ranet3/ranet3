// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package transport

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/logtest"
)

// failedRead is a receiver whose read answers err at once
func failedRead(err error) receiveFunc {
	return func(*blockPool, [][]byte, []int, []Endpoint, []receiveRecord, *refusals) (int, error) { return 0, err }
}

// lost reports whether hub says a failed read ended it
func lost(hub *Hub) bool {
	select {
	case <-hub.Failed():
		return true
	default:
		return false
	}
}

// failureHub is a hub on loopback with a peer and a mux to it, whose error lines go to the log it answers
func failureHub(t *testing.T) (*Hub, *Mux, *eventLog, *strings.Builder) {
	t.Helper()
	var logged strings.Builder
	logtest.SetDefault(t, slog.New(slog.NewTextHandler(&logged, &slog.HandlerOptions{Level: slog.LevelError})))
	hub, _, mux, events := recordingPairHub(t)
	return hub, mux, events, &logged
}

// a read of a shared socket that fails ends the hub, and says so in one error line and one event that name the cause, however many of its sockets fail
// each mux ends with the cause and no new one opens
func TestFailedReadOfASharedSocketReportsTheHubLost(t *testing.T) {
	hub, mux, events, logged := failureHub(t)
	if lost(hub) {
		t.Fatal("an open hub says a read ended it")
	}
	for _, errno := range []unix.Errno{unix.EIO, unix.EPERM} {
		hub.receiveLoop(socketShared, failedRead(errno), hub.readFailed)
		if !lost(hub) {
			t.Fatalf("the read that failed with %v did not report the hub lost", errno)
		}
	}
	cause := fmt.Sprintf("transport: read: %v", unix.EIO)
	if got := logged.String(); strings.Count(got, "\n") != 1 || !strings.Contains(got, fmt.Sprintf("msg=\"transport socket failed\" port=%d err=%q", hub.port, cause)) {
		t.Errorf("the hub logged %q, want one line with its port and %q", got, cause)
	}
	if got, want := events.recorded(), []string{fmt.Sprintf("transport.socket.failed port=%d err=%s", hub.port, cause)}; !slices.Equal(got, want) {
		t.Errorf("the hub recorded %q, want %q", got, want)
	}
	if _, err := newESPReader(mux).next(time.Now().Add(arrivalBudget)); !errors.Is(err, unix.EIO) {
		t.Errorf("the mux ended with %v, want %v", err, unix.EIO)
	}
	if _, err := hub.NewMux(net.IPv4(127, 0, 0, 1), 4500); err == nil {
		t.Error("the lost hub opened a mux")
	}
}

// Close ends the hub before it closes the sockets, so the reads that fail for it report no loss
func TestClosedHubIsNotLost(t *testing.T) {
	hub, _, events, logged := failureHub(t)
	if err := hub.Close(); err != nil {
		t.Fatal(err)
	}
	hub.receiveLoop(socketShared, failedRead(net.ErrClosed), hub.readFailed)
	if lost(hub) || logged.Len() != 0 || len(events.recorded()) != 0 {
		t.Errorf("the closed hub says it is lost %t, logged %q and recorded %q", lost(hub), logged, events.recorded())
	}
}

// pairedBind is a bind with no socket that could connect sockets to one peer, a key of fragmentOwners of its own
type pairedBind struct {
	closedBind
	pairConnector
}

// a read that fails as the hub starts finds its pair table and its bind's owner in place, so the failure takes both with it
// the many receivers give the first to fail the time the hub's start takes to start the rest
func TestHubFailedAsItStartsOwnsNothing(t *testing.T) {
	logtest.SetDefault(t, slog.New(slog.DiscardHandler))
	receivers := make([]receiveFunc, 1000)
	for i := range receivers {
		receivers[i] = failedRead(unix.EIO)
	}
	for start := range 20 {
		bind := &pairedBind{}
		hub := startHub(bind, receivers, 0, Runtime{})
		select {
		case <-hub.Done():
		case <-time.After(arrivalBudget):
			t.Fatalf("the hub of start %d is open although its reads failed", start)
		}
		if _, owned := fragmentOwners.Load(bind); owned {
			t.Fatalf("the hub of start %d still owns its bind after a failed read ended it", start)
		}
	}
}

// the hub refuses nothing before its failure is told, and what opens while it is being told, a mux and a socket connected to one peer, ends with the same failure
func TestWhatOpensAsTheHubFailsEndsWithIt(t *testing.T) {
	logtest.SetDefault(t, slog.New(slog.DiscardHandler))
	var hub *Hub
	var mux *Mux
	var refused error
	hub, err := NewHub(0, Runtime{Prepare: testPrepare(), Events: func(kind string, _ ...slog.Attr) {
		if kind != "transport.socket.failed" {
			return
		}
		if mux, refused = hub.NewMux(net.IPv4(127, 0, 0, 1), 4500); refused == nil {
			openNow(mux)
		}
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = hub.Close() })
	fake := fakePairs(hub)
	hub.receiveLoop(socketShared, failedRead(unix.EIO), hub.readFailed)
	if refused != nil || mux == nil {
		t.Fatalf("a dial before the failure was told got the mux %v and %v, want one", mux, refused)
	}
	if _, err := newESPReader(mux).next(time.Now().Add(arrivalBudget)); !errors.Is(err, unix.EIO) {
		t.Errorf("the mux opened as the hub failed ended with %v, want %v", err, unix.EIO)
	}
	if sockets := fake.connected(); len(sockets) != 1 || !sockets[0].isClosed() || hub.PairSockets() != 0 {
		t.Errorf("the hub that failed connected %d sockets to the peer and holds %d, want 1 that it closed", len(sockets), hub.PairSockets())
	}
}

// a socket connected to one peer whose read fails goes back to the shared socket, and one the hub closes itself ends alone
// so neither the failure nor the read that ends with the close reports the hub lost, and the hub goes on
func TestHubOutlivesASocketConnectedToOnePeer(t *testing.T) {
	hub, mux, _, logged := failureHub(t)
	fake := fakePairs(hub)
	// loops are the receive loops that run, each the one goroutine openPair starts
	loops := func() []string {
		_, stacks := transportGoroutines()
		return slices.DeleteFunc(stacks, func(stack string) bool {
			return !strings.Contains(stack, "created by ranet3.com/pkgs/ranet3/transport.(*Hub).openPair ")
		})
	}
	for i, end := range []func(*fakePairSocket){
		func(socket *fakePairSocket) { socket.fails <- unix.EIO },
		func(*fakePairSocket) { hub.NetworkChanged() },
	} {
		openNow(mux)
		if len(loops()) == 0 {
			t.Fatalf("no receive loop runs for socket %d", i)
		}
		end(fake.connected()[i])
		// a loop has told the hub of its last read once it returned
		for deadline := time.Now().Add(arrivalBudget); len(loops()) != 0; time.Sleep(pairPoll) {
			if time.Now().After(deadline) {
				t.Fatalf("the receive loop of socket %d still runs:\n%s", i, strings.Join(loops(), "\n\n"))
			}
		}
	}
	if got := hub.PairFallbacks(); got != 1 {
		t.Errorf("the hub counts %d fallbacks, want the failed socket's alone", got)
	}
	if lost(hub) || logged.Len() != 0 {
		t.Errorf("the hub says it is lost %t and logged %q", lost(hub), logged)
	}
	if _, err := hub.NewMux(net.IPv4(127, 0, 0, 1), 4500); err != nil {
		t.Errorf("the hub opened no mux: %v", err)
	}
}
