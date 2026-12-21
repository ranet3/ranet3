// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"encoding/binary"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/transport"
)

// pinnedPeer is the peer of a session that answered it over kernel sockets, whose datagrams keep the local address each arrived at where the network in memory keeps none
// linux holds all of 127.0.0.0/8, so the session has a local address for each octet at sends to
type pinnedPeer struct {
	t      *testing.T
	hub    *transport.Hub
	s      *Session
	sa     *ikeContext
	home   *net.UDPConn
	events *recorder
}

// newPinnedPeer is the peer at home, whose session sends from 127.0.0.3 and runs
func newPinnedPeer(t *testing.T) *pinnedPeer {
	t.Helper()
	hub, err := transport.NewHub(0, transport.Runtime{Prepare: testPrepare()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { hub.Close() })
	p := &pinnedPeer{t: t, hub: hub, sa: testContext(), events: &recorder{}}
	p.home = p.listen(1)
	// the lists hold the SA's group, so Run forces no rekey
	p.sa.suite.DHGroup = DH_CURVE25519
	unclaimed := hub.Listen()
	opening := make([]byte, HeaderLen)
	binary.BigEndian.PutUint64(opening, p.sa.spiI)
	p.send(p.home, 3, opening)
	select {
	case first := <-unclaimed:
		mux, err := hub.NewMuxTo(first.Endpoint)
		if err != nil {
			t.Fatal(err)
		}
		if err := mux.RegisterIKE(p.sa.spiI); err != nil {
			t.Fatal(err)
		}
		p.s = newSession(mux, hub, p.sa, RekeyTiming{}, func() Suites { return classicalLists }, true, nil)
	case <-time.After(answerBudget):
		t.Fatal("the opening datagram never arrived")
	}
	p.sa.established = time.Now()
	p.s.announced, p.s.dpdEvery, p.s.events = true, noDPD, p.events.record
	runSession(t, p.s)
	return p
}

// listen is a socket of the peer's at 127.0.0.octet
func (p *pinnedPeer) listen(octet byte) *net.UDPConn {
	p.t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, octet)})
	if err != nil {
		p.t.Fatal(err)
	}
	p.t.Cleanup(func() { conn.Close() })
	return conn
}

// send sends raw to the session's local address 127.0.0.octet
func (p *pinnedPeer) send(from *net.UDPConn, octet byte, raw []byte) {
	p.t.Helper()
	to := &net.UDPAddr{IP: net.IPv4(127, 0, 0, octet), Port: p.hub.LocalAddr().(*net.UDPAddr).Port}
	if _, err := from.WriteToUDP(withNonESPMarker(raw), to); err != nil {
		p.t.Fatal(err)
	}
}

func (p *pinnedPeer) seal(flags uint8, mid uint32, inner []RawPayload) []byte {
	p.t.Helper()
	raw, err := EncryptMessage(p.sa.suite, p.sa.sker, Header{SPIInitiator: p.sa.spiI, SPIResponder: p.sa.spiR, ExchangeType: INFORMATIONAL, Flags: flags, MessageID: mid}, nil, inner)
	if err != nil {
		p.t.Fatal(err)
	}
	return raw
}

// next is the session's next IKE message at conn, and the last octet of the address it came from
func (p *pinnedPeer) next(conn *net.UDPConn) (header Header, inner []RawPayload, octet byte) {
	p.t.Helper()
	if err := conn.SetReadDeadline(time.Now().Add(answerBudget)); err != nil {
		p.t.Fatal(err)
	}
	buf := make([]byte, 2048)
	for {
		n, from, err := conn.ReadFromUDP(buf)
		if err != nil {
			p.t.Fatalf("%s read no IKE message: %v", conn.LocalAddr(), err)
		}
		if n < NonESPMarkerLen || !slices.Equal(buf[:NonESPMarkerLen], make([]byte, NonESPMarkerLen)) {
			continue
		}
		raw := slices.Clone(buf[NonESPMarkerLen:n])
		message, err := DecodeMessage(raw)
		if err != nil {
			p.t.Fatal(err)
		}
		if inner, err = DecryptMessage(p.sa.suite, p.sa.skei, raw, message); err != nil {
			p.t.Fatal(err)
		}
		return message.Header, inner, from.IP.To4()[3]
	}
}

// request sends the peer's request at mid to the session's local address 127.0.0.octet, whose answer must come from there
func (p *pinnedPeer) request(from *net.UDPConn, octet byte, mid uint32) {
	p.t.Helper()
	p.send(from, octet, p.seal(0, mid, nil))
	if header, _, at := p.next(from); !header.IsResponse() || header.MessageID != mid || at != octet {
		p.t.Fatalf("the request at Message ID %d to 127.0.0.%d drew %+v from 127.0.0.%d", mid, octet, header, at)
	}
}

// holds fails the test unless the session's next liveness check goes to conn from 127.0.0.octet, and is no check of an address
func (p *pinnedPeer) holds(conn *net.UDPConn, octet byte) {
	p.t.Helper()
	p.s.Probe()
	header, inner, at := p.next(conn)
	if header.IsResponse() || len(inner) != 0 || at != octet {
		p.t.Fatalf("%s read %+v with %v from 127.0.0.%d, want an empty liveness check from 127.0.0.%d", conn.LocalAddr(), header, inner, at, octet)
	}
	p.send(conn, octet, p.seal(FlagResponse, header.MessageID, nil))
	want := netip.AddrFrom4([4]byte{127, 0, 0, octet})
	if got := p.s.Mux().Endpoint(); got.Local() != want || got.AddrPort() != addrOf(conn.LocalAddr().(*net.UDPAddr)) {
		p.t.Errorf("the session sends to %s from %s, want %s from %s", got, got.Local(), conn.LocalAddr(), want)
	}
}

// the address a check went to moves the session whichever of this host's addresses the answer reached, and the session goes on from the one the peer's request reached
// a request that tells of the answer comes after it, so the session took both
func TestAnswerToACheckMovesWhicheverLocalAddressItReached(t *testing.T) {
	p := newPinnedPeer(t)
	away := p.listen(2)
	p.request(away, 3, 0)
	check, inner, at := p.next(away)
	if check.IsResponse() || at != 3 {
		t.Fatalf("the new address read %+v from 127.0.0.%d, want the check from 127.0.0.3", check, at)
	}
	p.send(away, 4, p.seal(FlagResponse, check.MessageID, copiedCookies(inner)))
	p.request(away, 3, 1)
	p.holds(away, 3)
	name := away.LocalAddr().String()
	if got, want := endpointEvents(p.events.recorded(), func(addr string) string { return addr }), []string{"check " + name + " sent", "moved " + name + " check"}; !slices.Equal(got, want) {
		t.Errorf("the session recorded %q, want %q", got, want)
	}
}

// a request from the address the session sends to that reached another of this host's names no new address of the peer's, so the session answers and sends from there at once and checks nothing
func TestRequestThatReachesAnotherLocalAddressMovesThePinUnchecked(t *testing.T) {
	p := newPinnedPeer(t)
	p.request(p.home, 4, 0)
	p.holds(p.home, 4)
	if got, want := endpointEvents(p.events.recorded(), func(addr string) string { return addr }), []string{"moved " + p.home.LocalAddr().String() + " request"}; !slices.Equal(got, want) {
		t.Errorf("the session recorded %q, want %q", got, want)
	}
}

// an answer from the address the session sends to that reached another of this host's moves the session's own source there, as such a request does
func TestAnswerThatReachesAnotherLocalAddressMovesThePin(t *testing.T) {
	p := newPinnedPeer(t)
	p.s.Probe()
	probe, _, at := p.next(p.home)
	if probe.IsResponse() || at != 3 {
		t.Fatalf("the peer read %+v from 127.0.0.%d, want a liveness check from 127.0.0.3", probe, at)
	}
	p.send(p.home, 4, p.seal(FlagResponse, probe.MessageID, nil))
	if !waitUntil(func() bool { return len(p.events.recordedAnswers()) != 0 }) {
		t.Fatal("the session took no answer")
	}
	p.holds(p.home, 4)
	if got, want := endpointEvents(p.events.recorded(), func(addr string) string { return addr }), []string{"moved " + p.home.LocalAddr().String() + " response"}; !slices.Equal(got, want) {
		t.Errorf("the session recorded %q, want %q", got, want)
	}
}

// data goes on to the stored address on the socket connected to it while a check of another is out
func TestCheckLeavesTheConnectedSocketOfTheStoredAddressOpen(t *testing.T) {
	const socketOpens = 10 * time.Second
	p := newPinnedPeer(t)
	mux := p.s.Mux()
	esp := make([]byte, 1400)
	esp[0] = 1
	for began := time.Now(); !mux.Sends().Pair; time.Sleep(time.Millisecond) {
		if time.Since(began) > socketOpens {
			t.Fatal("the session's data opened no connected socket")
		}
		if err := mux.SendESPBatch([][]byte{esp, esp, esp, esp}); err != nil {
			t.Fatal(err)
		}
	}
	home, away := addrOf(p.home.LocalAddr().(*net.UDPAddr)), p.listen(2)
	p.request(away, 3, 0)
	check, inner, _ := p.next(away)
	if got := mux.Sends(); !got.Pair || got.Destination != home.Addr() || p.hub.PairSockets() != 1 {
		t.Errorf("during the check data goes by %+v with %d connected sockets, want the one to %s", got, p.hub.PairSockets(), home)
	}
	p.send(away, 3, p.seal(FlagResponse, check.MessageID, copiedCookies(inner)))
	p.request(away, 3, 1)
	p.holds(away, 3)
}
