// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"context"
	"fmt"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"ranet3.com/pkgs/ranet3/internal/bubble"
	"ranet3.com/pkgs/ranet3/transport"
)

// narrowPlace is where the peer is after its move, behind a path that drops each IP datagram of more than width octets
type narrowPlace struct {
	conn  *transport.MemoryConn
	width int

	mu sync.Mutex
	// dropped counts the datagrams of requests the path dropped, and largest is the largest of them
	dropped, largest int
	// chunks are the fragments of the session's request that came, by its Total Fragments
	chunks map[uint16]map[uint16]bool
	// whole is when the request came whole, zero where it has not
	whole time.Time
	// checks are the session's INFORMATIONAL requests as they came
	checks []*Message
	raw    [][]byte
}

func (p *narrowPlace) reads() {
	buf := make([]byte, 65536)
	edge := around(p.conn.LocalAddr().(*net.UDPAddr).AddrPort())
	for {
		n, _, err := p.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		raw := append([]byte(nil), buf[NonESPMarkerLen:n]...)
		m, err := DecodeMessage(raw)
		if err != nil || m.Header.IsResponse() {
			continue
		}
		p.mu.Lock()
		switch size := len(raw) + edge; {
		case size > p.width:
			p.dropped, p.largest = p.dropped+1, max(p.largest, size)
		case m.Header.ExchangeType == INFORMATIONAL:
			p.checks, p.raw = append(p.checks, m), append(p.raw, raw)
		case fragment(m):
			number, total := fragmentNumbers(m)
			if p.chunks[total] == nil {
				p.chunks[total] = make(map[uint16]bool)
			}
			p.chunks[total][number] = true
			if len(p.chunks[total]) == int(total) && p.whole.IsZero() {
				p.whole = time.Now()
			}
		case p.whole.IsZero():
			p.whole = time.Now()
		}
		p.mu.Unlock()
	}
}

// a peer leaves for a narrow path while the session waits for its answer to the IKE_FOLLOWUP_KE of an ML-KEM-768 rekey, and sends a fresh request from there every 10 seconds as an idle peer does
// the request comes whole at its third send, 6 seconds after the first, and the session follows once the peer answered it
// RFC 7383 section 2.5.1: "For messages to be sent over IPv4, it is RECOMMENDED that a value of 576 bytes as a maximum IP datagram size be used."
// the widths under 1280 of the paths to IPv6 are of no real link, and show that a cut for the IPv4 address fits them too
func TestFollowupReachesAPeerThatMovedToANarrowPath(t *testing.T) {
	loopback := net.IPv4(127, 0, 0, 1)
	for _, test := range []struct {
		name       string
		home, away net.IP
		widths     []int
	}{
		{"IPv4 to IPv4", loopback, loopback, []int{576, 1000, 1259, 1260}},
		{"IPv6 to IPv4", net.IPv6loopback, loopback, []int{576, 1000, 1259, 1260}},
		{"IPv4 to IPv6", loopback, net.IPv6loopback, []int{1000, 1259, 1260, 1280}},
	} {
		for _, width := range test.widths {
			t.Run(fmt.Sprintf("%s over %d octets", test.name, width), bubble.Run(func(t *testing.T) { testFollowupReachesAPeerThatMoved(t, test.home, test.away, width) }))
		}
	}
}

func testFollowupReachesAPeerThatMoved(t *testing.T, from, to net.IP, width int) {
	network := testNetwork(t)
	home, err := network.ListenUDP(from)
	if err != nil {
		t.Fatal(err)
	}
	defer home.Close()
	conn, err := network.ListenUDP(to)
	if err != nil {
		t.Fatal(err)
	}
	mux, err := network.Dial(from, home.LocalAddr().(*net.UDPAddr).Port)
	if err != nil {
		t.Fatal(err)
	}
	began := time.Now()
	sa := &ikeContext{suite: classicalSuite, spiI: collisionOldSPIi, spiR: collisionOldSPIr, nextLocalMID: 2, established: began,
		skD: drawnOctets(t, 32), skei: drawnOctets(t, 20), sker: drawnOctets(t, 20)}
	if err := mux.RegisterIKE(sa.spiI); err != nil {
		t.Fatal(err)
	}
	// the host reads the MTU of its own link and learns nothing of the narrow one behind it
	s := newSession(mux, &transport.Hub{}, sa, RekeyTiming{}, func() Suites { return Suites{} }, true, pathMTUOf(1500))
	s.dpdEvery, s.nat = noDPD, NATNone

	away := &narrowPlace{conn: conn, width: width, chunks: make(map[uint16]map[uint16]bool)}
	var running sync.WaitGroup
	running.Go(away.reads)
	ctx, cancel := context.WithCancel(context.Background())
	ended := make(chan error, 1)
	go func() { ended <- s.Run(ctx) }()
	running.Go(func() {
		_, _ = s.request(IKE_FOLLOWUP_KE, []RawPayload{{Type: PayloadKE, Body: EncodeKE(ML_KEM_768, make([]byte, 1184))}, linkPayload(make([]byte, 8))})
	})
	over := false
	defer func() {
		cancel()
		if !over {
			<-ended
		}
		conn.Close()
		running.Wait()
	}()
	tell := func(header Header, inner []RawPayload) {
		t.Helper()
		header.SPIInitiator, header.SPIResponder = sa.spiI, sa.spiR
		raw, err := EncryptMessage(sa.suite, sa.peerEncryptionKey(), header, nil, inner)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := conn.WriteToUDP(withNonESPMarker(raw), &net.UDPAddr{IP: to, Port: mux.LocalAddr().(*net.UDPAddr).Port}); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
	}

	time.Sleep(time.Second)
	answered, looked := false, 0
	for mid := uint32(0); mid < 100; mid++ {
		tell(Header{ExchangeType: INFORMATIONAL, MessageID: mid}, nil)
		for range 100 {
			time.Sleep(100 * time.Millisecond)
			synctest.Wait()
			away.mu.Lock()
			whole, checks, raws := away.whole, away.checks[looked:], away.raw[looked:]
			looked = len(away.checks)
			away.mu.Unlock()
			if !whole.IsZero() && !answered {
				answered = true
				if after := whole.Sub(began); after != 6*time.Second {
					t.Errorf("the request came whole %v after its first send, past %d datagrams the path dropped, want 6s", after, away.dropped)
				}
				tell(Header{ExchangeType: IKE_FOLLOWUP_KE, Flags: FlagResponse, MessageID: 2}, notifyAnswer(N_STATE_NOT_FOUND))
			}
			for i, check := range checks {
				inner, err := DecryptMessage(sa.suite, sa.localEncryptionKey(), raws[i], check)
				if err != nil {
					t.Fatal(err)
				}
				tell(Header{ExchangeType: INFORMATIONAL, Flags: FlagResponse, MessageID: check.Header.MessageID}, inner)
			}
			select {
			case err := <-ended:
				over = true
				t.Fatalf("the session ended %v after the first send of its request with %v, and sent its data to %s until then, past %d datagrams of up to %d octets the path dropped",
					time.Since(began).Round(time.Second), err, mux.Endpoint(), away.dropped, away.largest)
			default:
			}
			if answered && mux.Endpoint().AddrPort() == conn.LocalAddr().(*net.UDPAddr).AddrPort() {
				return
			}
		}
	}
	t.Fatal("the request neither came whole nor failed")
}
