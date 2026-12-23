// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package transport

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// pairChanges is how many changes of the network a test has, each right behind a burst of pairBurst datagrams
const (
	pairChanges = 200
	pairBurst   = 16
)

// pairFloods is how many changes a test has where the datagrams never end, pairQueue how many are sent ahead of each and pairRefill how many after each read
const (
	pairFloods = 20
	pairQueue  = 64
	pairRefill = 8
)

// delivered waits until what peer sent has reached the queues it goes to
// darwin's loopback hands datagrams on behind the send, one after another, so one from peer to itself comes last
func delivered(t *testing.T, peer *net.UDPConn) {
	t.Helper()
	marker := []byte("everything before is delivered")
	if _, err := peer.WriteToUDP(marker, peer.LocalAddr().(*net.UDPAddr)); err != nil {
		t.Fatal(err)
	}
	readFrom(t, peer, marker)
}

// waitForSockets waits until hub counts no more than count sockets connected to one peer
func waitForSockets(t *testing.T, hub *Hub, count int) {
	t.Helper()
	for deadline := time.Now().Add(arrivalBudget); hub.PairSockets() > count; time.Sleep(pairPoll) {
		if time.Now().After(deadline) {
			t.Fatalf("the hub still counts %d sockets connected to one peer, want %d", hub.PairSockets(), count)
		}
	}
}

// waitForNoSocket waits until every socket hub connected to one peer is closed
func waitForNoSocket(t *testing.T, hub *Hub) { t.Helper(); waitForSockets(t, hub, 0) }

// what the kernel queued in a connected socket ahead of a change of the network arrives, once and in its order, and is counted as any other datagram
// on one processor the change always comes ahead of the socket's reader
func TestNetworkChangeKeepsWhatIsQueued(t *testing.T) {
	for _, processors := range []int{1, runtime.GOMAXPROCS(0)} {
		for _, family := range []struct{ network, loopback string }{{"udp4", "127.0.0.1"}, {"udp6", "::1"}} {
			t.Run(family.network+" on "+strconv.Itoa(processors), func(t *testing.T) {
				defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(processors))
				hub, peer, mux := pairHub(t, family.network, family.loopback)
				if err := mux.RegisterESP(pairTestSPI); err != nil {
					t.Fatal(err)
				}
				to, reader := net.UDPAddrFromAddrPort(hubAddr(peer, hub)), newESPReader(mux)
				for change := range pairChanges {
					if openNow(mux).socket.Load() == nil {
						t.Fatal("the pair opened no socket")
					}
					burst := [][]byte{{natKeepaliveByte}, binary.BigEndian.AppendUint64(nil, (pairTestSPI+1)<<32)}
					for i := range pairBurst {
						burst = append(burst, binary.BigEndian.AppendUint64(nil, pairTestSPI<<32|uint64(change*pairBurst+i)))
					}
					for _, datagram := range burst {
						if _, err := peer.WriteToUDP(datagram, to); err != nil {
							t.Fatal(err)
						}
					}
					delivered(t, peer)
					hub.NetworkChanged()
					for i, want := range burst[2:] {
						if got, err := reader.next(time.Now().Add(arrivalBudget)); err != nil || !bytes.Equal(got, want) {
							t.Fatalf("change %d, datagram %d of the burst ahead of it: %x, %v, want %x", change, i, got, err, want)
						}
					}
				}
				waitForNoSocket(t, hub)
				if keepalives, refused := hub.Keepalives(), hub.Refused(); keepalives != pairChanges || refused != pairChanges {
					t.Errorf("the hub counts %d NAT keepalives and %d refused datagrams, want %d each", keepalives, refused, pairChanges)
				}
			})
		}
	}
}

// a socket that a pair let go of with something still queued in it holds up neither a change of the network nor the close of the hub, which closes it at once
func TestHubClosesASocketStillLeaving(t *testing.T) {
	hub, _, mux, events := recordingPairHub(t)
	fake := fakePairs(hub)
	fake.full = true
	p := openNow(mux)
	hub.NetworkChanged()
	socket := fake.connected()[0]
	if socket.isClosed() || p.socket.Load() != nil || hub.PairSockets() != 1 {
		t.Fatalf("a socket that is not empty is closed %v and still sent on %v, and the hub counts %d", socket.isClosed(), p.socket.Load() != nil, hub.PairSockets())
	}
	if err := hub.Close(); err != nil {
		t.Fatal(err)
	}
	if !socket.isClosed() || hub.PairSockets() != 0 || hub.PairFallbacks() != 0 {
		t.Fatalf("the closed hub closed the socket %v, counts %d open and %d failed", socket.isClosed(), hub.PairSockets(), hub.PairFallbacks())
	}
	if got := events.recorded(); len(got) != 2 || !strings.HasSuffix(got[1], "reason="+pairNetworkClose) {
		t.Errorf("the hub recorded %q, want the socket connected and closed for the network", got)
	}
}

// answeredPairs connects sockets whose every read has their peer send pairRefill more, which is more than a read takes
type answeredPairs struct {
	pairConnector
	refill func()
}

func (c *answeredPairs) connectPair(k pairKey) (pairSocket, receiveFunc, error) {
	socket, receive, err := c.pairConnector.connectPair(k)
	return socket, func(pool *blockPool, bufs [][]byte, sizes []int, endpoints []Endpoint, records []receiveRecord, refused *refusals) (int, error) {
		n, err := receive(pool, bufs, sizes, endpoints, records, refused)
		if n > 0 {
			c.refill()
		}
		return n, err
	}, err
}

// a peer that sends more for all that is read keeps no socket open past a change of the network
// on linux both its connect to its own address and the bound on its reading see to that, and on darwin the bound alone
func TestNetworkChangeClosesTheSocketOfAPeerThatKeepsSending(t *testing.T) {
	hub, peer, mux := pairHub(t, "udp4", "127.0.0.1")
	if err := mux.RegisterESP(pairTestSPI); err != nil {
		t.Fatal(err)
	}
	to, datagram := net.UDPAddrFromAddrPort(hubAddr(peer, hub)), binary.BigEndian.AppendUint64(nil, pairTestSPI<<32)
	send := func(count int) {
		for range count {
			if _, err := peer.WriteToUDP(datagram, to); err != nil {
				t.Error(err)
			}
		}
	}
	hub.pairs.connector = &answeredPairs{hub.pairs.connector, func() { send(pairRefill) }}
	for range pairFloods {
		if openNow(mux).socket.Load() == nil {
			t.Fatal("the pair opened no socket")
		}
		send(pairQueue)
		hub.NetworkChanged()
		waitForNoSocket(t, hub)
	}
}

// connectedReader is the reader of a socket connected to one peer, with a datagram in its queue where queued is set
func connectedReader(t *testing.T, queued bool) *pairReader {
	t.Helper()
	far := listenPeer(t, "udp4", "127.0.0.1")
	conn, err := net.DialUDP("udp4", nil, far.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	raw, err := conn.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	if queued {
		if _, err := far.WriteTo([]byte("queued"), conn.LocalAddr()); err != nil {
			t.Fatal(err)
		}
		for deadline := time.Now().Add(arrivalBudget); !readable(raw); time.Sleep(pairPoll) {
			if time.Now().After(deadline) {
				t.Fatal("the datagram never came")
			}
		}
	}
	return &pairReader{conn, raw}
}

// a queue that never gets empty is read no longer than pairEmptying
func TestEmptyingEndsWhereTheQueueStaysFull(t *testing.T) {
	reader := connectedReader(t, true)
	// a read that takes nothing out of the queue fails as any other once its deadline is over
	receive := reader.receiver(func(*blockPool, [][]byte, []int, []Endpoint, []receiveRecord, *refusals) (int, error) {
		return 1, reader.raw.Read(func(uintptr) bool { return true })
	})
	reader.empty()
	var err error
	start, reads := time.Now(), 0
	for ; err == nil; reads++ {
		_, err = receive(new(blockPool), make([][]byte, 1), make([]int, 1), make([]Endpoint, 1), make([]receiveRecord, 1), new(refusals))
	}
	if took := time.Since(start); !errors.Is(err, errPairEmptied) || took < pairEmptying || took > pairEmptying+arrivalBudget || !readable(reader.raw) {
		t.Fatalf("%d reads in %s ended with %v, want errPairEmptied after %s and a queue that is not empty", reads, took, err, pairEmptying)
	}
}

// a socket with nothing queued ends without another read, and a read that fails while it is emptied ends it with that failure
func TestEmptyingEndsAtAnEmptyQueueOrAFailedRead(t *testing.T) {
	for _, test := range []struct {
		name   string
		queued bool
		want   error
		// left is how many of the two reads are not made
		left int
	}{{"nothing queued", false, errPairEmptied, 1}, {"a datagram queued", true, unix.EIO, 0}} {
		t.Run(test.name, func(t *testing.T) {
			reads := []error{os.ErrDeadlineExceeded, unix.EIO}
			receive := connectedReader(t, test.queued).receiver(func(*blockPool, [][]byte, []int, []Endpoint, []receiveRecord, *refusals) (int, error) {
				err := reads[0]
				reads = reads[1:]
				return 0, err
			})
			if _, err := receive(new(blockPool), make([][]byte, 1), make([]int, 1), make([]Endpoint, 1), make([]receiveRecord, 1), new(refusals)); !errors.Is(err, test.want) || len(reads) != test.left {
				t.Fatalf("the reads ended with %v and %d of them left, want %v and %d", err, len(reads), test.want, test.left)
			}
		})
	}
}
