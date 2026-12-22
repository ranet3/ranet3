// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"ranet3.com/pkgs/ranet3/internal/bubble"
	"ranet3.com/pkgs/ranet3/transport"
)

// an answer to a request in fragments fits the largest of them, down to the smaller floor of the stored address and the one the request came from
// RFC 7383 section 2.5.1 recommends 1280 bytes over IPv6 and 576 over IPv4, which leave 1228 and 544 octets of IKE message
func TestAnswerFitsTheRequestDownToTheSmallerFloorOfItsTwoAddresses(t *testing.T) {
	over4, over6 := net.IPv4(127, 0, 0, 1), net.IPv6loopback
	from4, from6 := netip.MustParseAddrPort("127.0.0.1:4501"), netip.MustParseAddrPort("[::1]:4501")
	for _, test := range []struct {
		name          string
		stored        net.IP
		from          netip.AddrPort
		largest, want int
	}{
		{"IPv4 to the stored address", over4, netip.AddrPort{}, 300, 544},
		{"IPv4 from IPv4", over4, from4, 300, 544},
		{"IPv4 from IPv6", over4, from6, 300, 544},
		{"IPv6 to the stored address", over6, netip.AddrPort{}, 300, 1228},
		{"IPv6 from IPv4", over6, from4, 300, 544},
		{"IPv6 from IPv6", over6, from6, 300, 1228},
		{"IPv4 from IPv6 in larger fragments", over4, from6, 900, 900},
		{"IPv6 from IPv4 in larger fragments", over6, from4, 900, 900},
		{"IPv6 from IPv6 in larger fragments", over6, from6, 900, 1228},
	} {
		t.Run(test.name, bubble.Run(func(t *testing.T) {
			mux, err := testNetwork(t).Dial(test.stored, 4500)
			if err != nil {
				t.Fatal(err)
			}
			defer mux.Close()
			s := newSession(mux, &transport.Hub{}, testContext(), RekeyTiming{}, func() Suites { return Suites{} }, true, pathMTUOf(1500))
			response, err := s.current.seal(s.current.localEncryptionKey(), Header{ExchangeType: INFORMATIONAL, Flags: FlagInitiator | FlagResponse}, []RawPayload{bulkyStatus(4000)})
			if err != nil {
				t.Fatal(err)
			}
			sent, err := s.transmit(response, form{total: 9, largest: test.largest, from: test.from})
			if err != nil {
				t.Fatal(err)
			}
			if got := largest(sent.datagrams); got != test.want {
				t.Fatalf("the answer went in datagrams of up to %d octets of IKE message, want %d", got, test.want)
			}
		}))
	}
}

// a peer starts a rekey with ML-KEM-768 at home, leaves for a narrow path, and sends its IKE_FOLLOWUP_KE from there in fragments every path to its new address carries
// the session's answer comes whole at once, or at the next repeat where it was lost, or at the first repeat where the request itself had gone out from home, and the session follows the peer
// RFC 7383 section 2.5.1: "The responder in the exchange may use the maximum size of the received IKE Fragment message IP datagrams as a threshold when constructing a fragmented response."
func TestPeerThatMovedAmidItsRekeyTakesTheAnswerOnANarrowPath(t *testing.T) {
	loopback := net.IPv4(127, 0, 0, 1)
	for _, test := range []struct {
		name       string
		home, away net.IP
		widths     []int
	}{
		{"IPv4 to IPv4", loopback, loopback, []int{576, 1000, 1500}},
		{"IPv6 to IPv4", net.IPv6loopback, loopback, []int{576, 1000, 1188, 1189, 1500}},
		{"IPv4 to IPv6", loopback, net.IPv6loopback, []int{1280, 1500}},
	} {
		for _, width := range test.widths {
			for _, first := range []string{"taken", "lost", "sent from home"} {
				t.Run(fmt.Sprintf("%s over %d octets, first %s", test.name, width, first), bubble.Run(func(t *testing.T) {
					testPeerThatMovedAmidItsRekeyTakesTheAnswer(t, test.home, test.away, width, first)
				}))
			}
		}
	}
}

func testPeerThatMovedAmidItsRekeyTakesTheAnswer(t *testing.T, from, to net.IP, width int, first string) {
	network := testNetwork(t)
	home, err := network.ListenUDP(from)
	if err != nil {
		t.Fatal(err)
	}
	defer home.Close()
	away, err := network.ListenUDP(to)
	if err != nil {
		t.Fatal(err)
	}
	defer away.Close()
	mux, err := network.Dial(from, home.LocalAddr().(*net.UDPAddr).Port)
	if err != nil {
		t.Fatal(err)
	}
	sa := &ikeContext{suite: chainSuite, spiI: collisionOldSPIi, spiR: collisionOldSPIr, nextLocalMID: 2, established: time.Now(),
		skD: drawnOctets(t, 32), skei: drawnOctets(t, 20), sker: drawnOctets(t, 20)}
	if err := mux.RegisterIKE(sa.spiI); err != nil {
		t.Fatal(err)
	}
	// the host reads the MTU of its own link and learns nothing of the narrow one behind it
	s := newSession(mux, &transport.Hub{}, sa, RekeyTiming{}, func() Suites { return chainLists }, true, pathMTUOf(1500))
	s.dpdEvery, s.nat = noDPD, NATNone
	s.child = ChildSA{EncrID: ENCR_AES_GCM_16, EncrKeyBits: 128, LocalSPI: 21, RemoteSPI: 22}
	s.SetChildHandler(func(ChildSA) error { return nil })
	ctx, cancel := context.WithCancel(context.Background())
	ended := make(chan error, 1)
	go func() { ended <- s.Run(ctx) }()
	defer func() {
		cancel()
		<-ended
	}()

	tell := func(conn *transport.MemoryConn, at net.IP, datagrams ...[]byte) {
		t.Helper()
		for _, raw := range datagrams {
			if _, err := conn.WriteToUDP(withNonESPMarker(raw), &net.UDPAddr{IP: at, Port: mux.LocalAddr().(*net.UDPAddr).Port}); err != nil {
				t.Fatal(err)
			}
		}
		synctest.Wait()
	}
	seal := func(on *ikeContext, header Header, inner []RawPayload) []byte {
		t.Helper()
		header.SPIInitiator, header.SPIResponder = on.spiI, on.spiR
		raw, err := EncryptMessage(on.suite, on.peerEncryptionKey(), header, nil, inner)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}

	p, request := newPeerRekey(t, hybridOffer, drawnOctets(t, 32))
	tell(home, from, seal(sa, Header{ExchangeType: CREATE_CHILD_SA, MessageID: 0}, request))
	_, answer, _, _ := assembled(t, sa.suite, sa.localEncryptionKey(), peerReads(t, home, time.Second))
	if p.read(t, answer); p.link == nil {
		t.Fatalf("the rekey drew payload types %v and no link", payloadTypes(answer))
	}

	request, decapsulate := followupRequest(t, ML_KEM_768, p.link)
	fragments := cutInto(t, sa.suite, sa.peerEncryptionKey(), Header{SPIInitiator: sa.spiI, SPIResponder: sa.spiR, ExchangeType: IKE_FOLLOWUP_KE, MessageID: 1}, request, 480)
	edge := around(away.LocalAddr().(*net.UDPAddr).AddrPort())
	if size := largest(fragments) + edge; size > width {
		t.Fatalf("the request goes in datagrams of %d octets, which the path of %d drops", size, width)
	}
	want := 1
	if first == "lost" {
		want = 2
	}
	if first == "sent from home" {
		// the peer leaves before the answer reaches it, so what comes from its new address is a repeat alone
		tell(home, from, fragments...)
	}
	sends, dropped, widest := 0, 0, 0
	var came [][]byte
	for _, wait := range []time.Duration{2 * time.Second, 4 * time.Second, 8 * time.Second, 16 * time.Second, 32 * time.Second} {
		tell(away, to, fragments...)
		sends++
		cuts := map[uint16][][]byte{}
		for _, raw := range peerReads(t, away, wait) {
			m, err := DecodeMessage(raw)
			if err != nil {
				t.Fatal(err)
			}
			if !m.Header.IsResponse() || first == "lost" && sends == 1 {
				continue
			}
			if size := len(raw) + edge; size > width {
				dropped, widest = dropped+1, max(widest, size)
				continue
			}
			total := uint16(1)
			if fragment(m) {
				_, total = fragmentNumbers(m)
			}
			if cuts[total] = append(cuts[total], raw); len(cuts[total]) == int(total) {
				came = cuts[total]
			}
		}
		if came != nil {
			break
		}
	}
	if came == nil {
		t.Fatalf("no answer came whole over %d sends of the request, past %d datagrams of up to %d octets the path dropped, and the session sends its data to %s", sends, dropped, widest, mux.Endpoint())
	}
	if sends != want {
		t.Errorf("the answer came whole at send %d of the request, want %d", sends, want)
	}
	_, answer, _, _ = assembled(t, sa.suite, sa.localEncryptionKey(), came)
	p.take(t, answer, ML_KEM_768, decapsulate)
	keys := p.keys(t, sa, chainSuite)
	made := &ikeContext{suite: chainSuite, spiI: p.spiI, spiR: p.spiR, responder: true, skD: keys[0], skei: keys[1], sker: keys[2]}

	tell(away, to, seal(sa, Header{ExchangeType: INFORMATIONAL, MessageID: 2}, deleteIKEPayloads()))
	for _, raw := range peerReads(t, away, time.Second) {
		m, err := DecodeMessage(raw)
		if err != nil {
			t.Fatal(err)
		}
		if m.Header.IsResponse() || m.Header.SPIInitiator != made.spiI {
			continue
		}
		inner, err := DecryptMessage(made.suite, made.localEncryptionKey(), raw, m)
		if err != nil {
			t.Fatal(err)
		}
		tell(away, to, seal(made, Header{ExchangeType: INFORMATIONAL, Flags: FlagInitiator | FlagResponse, MessageID: m.Header.MessageID}, inner))
	}
	if got, want := mux.Endpoint().AddrPort(), away.LocalAddr().(*net.UDPAddr).AddrPort(); got != want {
		t.Errorf("the session sends its data to %s once the rekey is done, want %s", got, want)
	}
}
