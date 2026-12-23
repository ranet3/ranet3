// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package transport

import (
	"encoding/binary"
	"errors"
	"net"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// peerPort is the port socket is connected to
func peerPort(t *testing.T, socket *udpSocket) int {
	t.Helper()
	var peer unix.Sockaddr
	var err error
	if control := socket.raw.Control(func(fd uintptr) { peer, err = unix.Getpeername(int(fd)) }); control != nil || err != nil {
		t.Fatal(control, err)
	}
	switch at := peer.(type) {
	case *unix.SockaddrInet4:
		return at.Port
	case *unix.SockaddrInet6:
		return at.Port
	}
	t.Fatalf("the socket is connected to %T", peer)
	return 0
}

// a socket its pair let go of takes nothing more from its peer while it is still open, and sends nothing more
// it leaves the peer only once the send under way is over, since that would go to its own address instead
func TestSocketItsPairLeftLeavesItsPeer(t *testing.T) {
	for _, family := range []struct{ network, loopback string }{{"udp4", "127.0.0.1"}, {"udp6", "::1"}} {
		t.Run(family.network, func(t *testing.T) {
			hub, peer, mux := pairHub(t, family.network, family.loopback)
			if err := mux.RegisterESP(pairTestSPI); err != nil {
				t.Fatal(err)
			}
			pair, receive, err := hub.pairs.connector.connectPair(hub.pairs.connector.pairOf(mux.Endpoint()))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = pair.Close() }()
			socket, port := pair.(*udpPair).socket, peer.LocalAddr().(*net.UDPAddr).Port
			sending, sent, emptied := make(chan struct{}), make(chan struct{}), make(chan error, 1)
			go func() {
				_ = socket.raw.Write(func(uintptr) bool { close(sending); <-sent; return true })
			}()
			<-sending
			pair.empty()
			go func() {
				_, err := receive(new(blockPool), make([][]byte, 1), make([]int, 1), make([]Endpoint, 1), make([]receiveRecord, 1), new(refusals))
				emptied <- err
			}()
			time.Sleep(pairQuiet)
			if got := peerPort(t, socket); got != port {
				t.Errorf("under a send the socket is connected to port %d, want the peer's %d", got, port)
			}
			close(sent)
			if err := <-emptied; !errors.Is(err, errPairEmptied) {
				t.Fatalf("the reads of an empty socket ended with %v", err)
			}
			if got := peerPort(t, socket); got != hub.LocalAddr().(*net.UDPAddr).Port {
				t.Errorf("the socket is connected to port %d, want its own", got)
			}
			if n, kept, err := pair.transmit([][]byte{[]byte("late")}, mux.Endpoint()); n != 0 || kept || !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Errorf("a late send had %d datagrams leave, kept the pair %v and ended with %v", n, kept, err)
			}
			if _, err := peer.WriteToUDP(binary.BigEndian.AppendUint64(nil, pairTestSPI<<32), net.UDPAddrFromAddrPort(hubAddr(peer, hub))); err != nil {
				t.Fatal(err)
			}
			if _, err := newESPReader(mux).next(time.Now().Add(arrivalBudget)); err != nil {
				t.Errorf("what the peer sent since did not reach the shared socket: %v", err)
			}
		})
	}
}

// what a peer sends right behind a change of the network arrives once, on the leaving socket or on the shared one
func TestPeerIsHeardWhileASocketLeaves(t *testing.T) {
	hub, peer, mux := pairHub(t, "udp4", "127.0.0.1")
	if err := mux.RegisterESP(pairTestSPI); err != nil {
		t.Fatal(err)
	}
	to, reader := net.UDPAddrFromAddrPort(hubAddr(peer, hub)), newESPReader(mux)
	for change := range pairChanges {
		if openNow(mux).socket.Load() == nil {
			t.Fatal("the pair opened no socket")
		}
		hub.NetworkChanged()
		missing := make(map[uint32]bool)
		for i := range pairBurst {
			number := uint32(change*pairBurst + i)
			missing[number] = true
			if _, err := peer.WriteToUDP(binary.BigEndian.AppendUint64(nil, pairTestSPI<<32|uint64(number)), to); err != nil {
				t.Fatal(err)
			}
		}
		for range pairBurst {
			datagram, err := reader.next(time.Now().Add(arrivalBudget))
			if err != nil {
				t.Fatalf("change %d: %v with %d datagrams missing", change, err, len(missing))
			}
			if number := binary.BigEndian.Uint32(datagram[4:]); !missing[number] {
				t.Fatalf("change %d: datagram %d came twice or was never sent", change, number)
			} else {
				delete(missing, number)
			}
		}
	}
}
