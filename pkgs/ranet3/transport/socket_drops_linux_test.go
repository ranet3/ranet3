// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package transport

import (
	"encoding/binary"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/logtest"
)

// countedSocket is a socket whose count of drops a test sets
type countedSocket struct {
	syscall.RawConn
	count uint32
	// refuses is the error its reading fails with, where it is not nil
	refuses error
	closed  bool
}

// countedTally is a tally that reads countedSockets, and fails the test for a reading without its lock or of a socket that left
func countedTally(t *testing.T) *dropTally {
	tally := &dropTally{open: make(map[*udpSocket]*dropReading)}
	tally.read = func(raw syscall.RawConn) (uint32, error) {
		if tally.mu.TryLock() {
			tally.mu.Unlock()
			t.Error("a socket was read without the tally's lock")
		}
		socket := raw.(*countedSocket)
		if socket.closed {
			t.Error("a closed socket was read")
		}
		return socket.count, socket.refuses
	}
	return tally
}

// opened is a socket that tally follows in total
func opened(tally *dropTally, total *uint64) (*udpSocket, *countedSocket) {
	raw := &countedSocket{}
	socket := &udpSocket{raw: raw}
	tally.follow(socket, total)
	return socket, raw
}

// a socket's close adds what it dropped since the last scrape, or all of it where no scrape came first
// so whichever of the two reads a drop, the total holds it once, and a scrape after the close reads the socket no more
func TestDropsOfASocketThatClosesCountOnce(t *testing.T) {
	for _, test := range []struct {
		name    string
		scraped uint32
	}{{"a scrape before the close", 5}, {"no scrape before the close", 0}} {
		t.Run(test.name, func(t *testing.T) {
			tally := countedTally(t)
			socket, raw := opened(tally, &tally.total.Pair)
			if test.scraped != 0 {
				raw.count = test.scraped
				if got := tally.sum().Pair; got != uint64(test.scraped) {
					t.Fatalf("the scrape before the close counts %d drops, want %d", got, test.scraped)
				}
			}
			raw.count = 7
			tally.leave(socket)
			raw.closed = true
			tally.leave(socket)
			for range 2 {
				if got := tally.sum(); got != (SocketDrops{Pair: 7}) {
					t.Errorf("a scrape after the close counts %+v, want the closed socket's 7", got)
				}
			}
		})
	}
}

// scrapes that run while sockets close never see the total go back, and end at what the sockets dropped together
func TestDropsNeverGoBackWhileSocketsClose(t *testing.T) {
	const sockets, each = 200, 3
	tally := countedTally(t)
	all := make([]*udpSocket, sockets)
	for i := range all {
		socket, raw := opened(tally, &tally.total.Pair)
		raw.count, all[i] = each, socket
	}
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		for _, socket := range all {
			tally.leave(socket)
		}
	}()
	var last uint64
	for done := false; !done; {
		select {
		case <-closed:
			done = true
		default:
		}
		got := tally.sum().Pair
		if got < last {
			t.Fatalf("the total went from %d back to %d", last, got)
		}
		last = got
	}
	if last != sockets*each {
		t.Errorf("%d sockets that dropped %d each count %d drops", sockets, each, last)
	}
}

// linux counts in 32 bits, and a count that wrapped between two readings goes on from where it was
func TestDropsCountAcrossAWrap(t *testing.T) {
	tally := countedTally(t)
	_, raw := opened(tally, &tally.total.Shared)
	for _, step := range []struct {
		count uint32
		want  uint64
	}{{1<<32 - 6, 1<<32 - 6}, {14, 1<<32 + 14}, {14, 1<<32 + 14}, {0, 1 << 33}} {
		raw.count = step.count
		if got := tally.sum().Shared; got != step.want {
			t.Errorf("a count of %d reads as %d drops in all, want %d", step.count, got, step.want)
		}
	}
}

// an SO_MEMINFO reply that ends before the drop count is a reading that failed, never a count of 0, and one that holds the count reads it
func TestShortMeminfoIsNoReading(t *testing.T) {
	var meminfo [unix.SK_MEMINFO_VARS]uint32
	meminfo[unix.SK_MEMINFO_DROPS] = 9
	for size := uint32(0); size <= uint32(len(meminfo))*4; size += 4 {
		count, err := meminfoDrops(&meminfo, size)
		if holds := size > unix.SK_MEMINFO_DROPS*4; holds && (err != nil || count != 9) || !holds && err == nil {
			t.Errorf("a reply of %d bytes reads %d drops and %v, want 9 where it holds the count and an error where it does not", size, count, err)
		}
	}
}

// a socket that cannot be read adds nothing to its total, in which another still counts, until a reading of it succeeds, which adds its whole difference once
// the readings that failed are logged once
func TestDropsStayWhereASocketCannotBeRead(t *testing.T) {
	var logged strings.Builder
	logtest.SetDefault(t, slog.New(slog.NewTextHandler(&logged, nil)))
	tally := countedTally(t)
	_, refusing := opened(tally, &tally.total.Shared)
	_, beside := opened(tally, &tally.total.Shared)
	closing, also := opened(tally, &tally.total.Pair)
	refusing.count, beside.count, also.count = 5, 1, 2
	if got := tally.sum(); got != (SocketDrops{Shared: 6, Pair: 2}) {
		t.Fatalf("the sockets count %+v, want 6 and 2", got)
	}
	refusing.count, refusing.refuses = 9, unix.EACCES
	for also.count = 3; also.count < 5; also.count++ {
		beside.count = 10 * also.count
		if got, want := tally.sum(), (SocketDrops{Shared: 5 + uint64(beside.count), Pair: uint64(also.count)}); got != want {
			t.Errorf("with one socket refused the sockets count %+v, want %+v", got, want)
		}
	}
	also.refuses = unix.EACCES
	tally.leave(closing)
	if got := logged.String(); strings.Count(got, "\n") != 1 || !strings.Contains(got, "level=WARN") || !strings.Contains(got, `err="permission denied"`) {
		t.Errorf("the refused readings logged %q, want one warning that names the error", got)
	}
	refusing.refuses = nil
	for range 2 {
		if got := tally.sum(); got != (SocketDrops{Shared: 9 + 40, Pair: 4}) {
			t.Errorf("once read again the sockets count %+v, want 49 and 4", got)
		}
	}
}

// dropBurst is how many datagrams a test sends a socket that nothing reads, far past what the smallest receive buffer holds and under what linux queues for its receive work
const dropBurst = 200

// dropProbe sends to a socket whose receive buffer linux made as small as it goes
type dropProbe struct {
	t       *testing.T
	socket  *udpSocket
	receive receiveFunc
	send    func()
	pool    blockPool
	bufs    [espSendBatch][]byte
	sizes   [espSendBatch]int
}

// take reads until the socket stays empty for pairPoll, or until it has read most datagrams, and answers how many it read
func (p *dropProbe) take(most int) int {
	p.t.Helper()
	got := 0
	for got < most {
		if err := p.socket.conn.SetReadDeadline(time.Now().Add(pairPoll)); err != nil {
			p.t.Fatal(err)
		}
		n, err := p.receive(&p.pool, p.bufs[:], p.sizes[:], make([]Endpoint, espSendBatch), make([]receiveRecord, espSendBatch), new(refusals))
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return got
		}
		if err != nil {
			p.t.Fatal(err)
		}
		got += n
	}
	return got
}

// dropped is linux's count of the socket's drops
func (p *dropProbe) dropped() int {
	p.t.Helper()
	count, err := socketDropped(p.socket.raw)
	if err != nil {
		p.t.Fatal(err)
	}
	return int(count)
}

// burst sends dropBurst datagrams to the empty socket, reads those it kept, and answers how many it dropped
// linux may deliver a datagram after its send returned, so nothing is read until one was dropped, and the burst is over once each was kept or dropped
func (p *dropProbe) burst() uint64 {
	p.t.Helper()
	before, kept := p.dropped(), 0
	for range dropBurst {
		p.send()
	}
	deadline := time.Now().Add(arrivalBudget)
	for ; p.dropped() == before; time.Sleep(pairPoll) {
		if time.Now().After(deadline) {
			p.t.Fatalf("the socket dropped none of %d datagrams within %s", dropBurst, arrivalBudget)
		}
	}
	for kept+p.dropped()-before < dropBurst {
		if time.Now().After(deadline) {
			p.t.Fatalf("the socket kept %d and dropped %d of %d datagrams within %s", kept, p.dropped()-before, dropBurst, arrivalBudget)
		}
		kept += p.take(dropBurst - kept)
	}
	return uint64(dropBurst - kept)
}

// the sockets every peer shares and one connected to a peer count what linux dropped at them, over loopback in each family, which root runs in a network namespace of this binary's own
// a scrape holds the drops at once, with no datagram after them
// a connected socket that closes leaves its drops in the total whether or not a scrape came first, and the next one's count starts at 0
// no closed socket can be read, and the closed bind goes on answering what it counted
func TestKernelDropsAreCounted(t *testing.T) {
	for family, loopback := range []string{"127.0.0.1", "::1"} {
		t.Run(loopback, func(t *testing.T) {
			bound, receivers, port, err := openPacketBind(0, testPrepare(), nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = bound.Close() })
			bind := bound.(*udpBind)
			if bind.v4 == nil || bind.v6 == nil {
				t.Skip("the host lacks a family")
			}
			peer := listenPeer(t, []string{"udp4", "udp6"}[family], loopback)
			to := net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr(loopback), port))
			probe := func(socket *udpSocket, receive receiveFunc) *dropProbe {
				var setErr error
				if err := socket.raw.Control(func(fd uintptr) { setErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF, 1) }); err != nil || setErr != nil {
					t.Fatal(err, setErr)
				}
				return &dropProbe{t: t, socket: socket, receive: receive, send: func() {
					if _, err := peer.WriteToUDP(binary.BigEndian.AppendUint32(nil, pairTestSPI), to); err != nil {
						t.Fatal(err)
					}
				}}
			}

			var want SocketDrops
			counted := func(when string) {
				t.Helper()
				if got := bind.socketDrops(); got != want {
					t.Errorf("%s the bind counts %+v, want %+v", when, got, want)
				}
			}
			counted("before any drop")
			shared := probe([]*udpSocket{bind.v4, bind.v6}[family], receivers[family])
			for range 2 {
				want.Shared += shared.burst()
				counted("after a burst at the shared socket")
			}
			for _, scraped := range []bool{true, false} {
				socket, _, err := bind.connectPair(pairKey{remote: peer.LocalAddr().(*net.UDPAddr).AddrPort()})
				if err != nil {
					t.Fatal(err)
				}
				pair := socket.(*udpPair).socket
				// the pair's own reader has the socket leave its peer at a deadline, and what linux delivers later goes to the listener
				want.Pair += probe(pair, pair.receiver(pairReadMessages)).burst()
				if scraped {
					counted("after a burst at a connected socket")
				}
				if err := socket.Close(); err != nil {
					t.Fatal(err)
				}
				counted("after the connected socket closed")
				if _, err := socketDropped(pair.raw); !errors.Is(err, net.ErrClosed) {
					t.Errorf("the closed socket's count reads as %v, want %v", err, net.ErrClosed)
				}
			}
			want.Shared += shared.burst()
			if err := bind.Close(); err != nil {
				t.Fatal(err)
			}
			counted("after the bind closed")
		})
	}
}
