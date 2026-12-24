// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"cmp"
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"ranet3.com/pkgs/ranet3/transport"
)

// roaming is a session and its peer, which sends from places it names and reads what reaches each
// the peer is at home as the session starts
type roaming struct {
	t      testing.TB
	s      *Session
	hub    *transport.Hub
	ended  chan error
	stop   func()
	events *recorder
	began  time.Time
	// sa is the IKE SA the peer's next request goes on, as the session holds it, mids the Message ID of that request on each and last the peer's last request
	sa    *ikeContext
	mids  map[*ikeContext]uint32
	last  []byte
	conns map[string]*transport.MemoryConn
	// told is how many of events recorded looked at
	told int

	readers sync.WaitGroup
	mu      sync.Mutex
	sas     []*ikeContext
	// requests and answers hold the messages of the session's that no test looked at yet, and octets the size of all that reached each place
	requests, answers []sighting
	octets            map[string]int
}

// sighting is a message of the session's as it reached a place of the peer's
type sighting struct {
	at     time.Duration
	place  string
	sa     *ikeContext
	header Header
	inner  []RawPayload
}

func (s sighting) String() string {
	return fmt.Sprintf("%v %s %s %d", s.at, s.place, exchangeName(s.header.ExchangeType), s.header.MessageID)
}

// newRoaming is a session that answered its peer's dial, and has no liveness check or jitter of its own, before its Run and with what configure sets
func newRoaming(t testing.TB, configure func(*Session)) *roaming {
	t.Helper()
	r := &roaming{t: t, hub: &transport.Hub{}, ended: make(chan error, 1), stop: func() {}, events: &recorder{}, began: time.Now(),
		mids: make(map[*ikeContext]uint32), conns: make(map[string]*transport.MemoryConn), octets: make(map[string]int)}
	t.Cleanup(func() { r.stop() })
	home := r.at("home").LocalAddr().(*net.UDPAddr)
	mux, err := testNetwork(t).Dial(home.IP, home.Port)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { mux.Close() })
	r.sa = &ikeContext{suite: classicalSuite,
		spiI: collisionOldSPIi, spiR: collisionOldSPIr, nextLocalMID: 2, established: r.began, skD: drawnOctets(t, 32), skei: drawnOctets(t, 20), sker: drawnOctets(t, 20)}
	if err := mux.RegisterIKE(r.sa.spiI); err != nil {
		t.Fatal(err)
	}
	// the lists leave a rekey the suite of the IKE SA it replaces alone
	lists := Suites{ikeCipher: []Transform{encrAES128}, kex: []kexEntry{entryX25519}}
	r.s = newSession(mux, r.hub, r.sa, RekeyTiming{}, func() Suites { return lists }, true, nil)
	r.s.announced, r.s.nat, r.s.dpdEvery, r.s.events = true, NATNone, noDPD, r.events.record
	r.s.rekeyJitterSource = func(time.Duration) (time.Duration, error) { return 0, nil }
	r.s.child = ChildSA{EncrID: ENCR_AES_GCM_16, EncrKeyBits: 128, LocalSPI: 21, RemoteSPI: 22}
	r.s.SetChildHandler(func(ChildSA) error { return nil })
	if configure != nil {
		configure(r.s)
	}
	r.sas = append(r.sas, r.sa)
	return r
}

// roam is newRoaming with the session's Run started
func roam(t testing.TB, configure func(*Session)) *roaming {
	t.Helper()
	r := newRoaming(t, configure)
	r.run()
	return r
}

func (r *roaming) run() {
	ctx, cancel := context.WithCancel(context.Background())
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		r.ended <- r.s.Run(ctx)
	}()
	r.stop = sync.OnceFunc(func() {
		cancel()
		<-exited
		for _, conn := range r.conns {
			conn.Close()
		}
		r.readers.Wait()
	})
	synctest.Wait()
}

// at is the socket of a place, which it opens on first use
func (r *roaming) at(place string) *transport.MemoryConn {
	r.t.Helper()
	if conn := r.conns[place]; conn != nil {
		return conn
	}
	conn, err := testNetwork(r.t).ListenUDP(net.IPv4(127, 0, 0, 1))
	if err != nil {
		r.t.Fatal(err)
	}
	r.t.Cleanup(func() { conn.Close() })
	r.conns[place] = conn
	r.readers.Go(func() { r.reads(place, conn) })
	return conn
}

func (r *roaming) reads(place string, conn *transport.MemoryConn) {
	buf := make([]byte, 65536)
	for {
		n, _, err := conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		raw := slices.Clone(buf[NonESPMarkerLen:n])
		message, err := DecodeMessage(raw)
		if err != nil {
			r.t.Errorf("%s read a message that does not decode: %v", place, err)
			continue
		}
		seen := sighting{at: time.Since(r.began), place: place, header: message.Header}
		r.mu.Lock()
		for _, sa := range r.sas {
			if sa.spiI == seen.header.SPIInitiator && sa.spiR == seen.header.SPIResponder {
				seen.sa = sa
				if seen.inner, err = DecryptMessage(sa.suite, sa.localEncryptionKey(), raw, message); err != nil {
					r.t.Errorf("%s read %v, which does not decrypt: %v", place, seen, err)
				}
			}
		}
		if seen.header.IsResponse() {
			r.answers = append(r.answers, seen)
		} else {
			r.requests = append(r.requests, seen)
		}
		r.octets[place] += n - NonESPMarkerLen + around(conn.LocalAddr().(*net.UDPAddr).AddrPort())
		r.mu.Unlock()
	}
}

// pass lets d pass on the bubble's clock
func (r *roaming) pass(d time.Duration) {
	time.Sleep(d)
	synctest.Wait()
}

// seal is a message of the peer's on sa
func (r *roaming) seal(sa *ikeContext, header Header, inner []RawPayload) []byte {
	r.t.Helper()
	header.SPIInitiator, header.SPIResponder = sa.spiI, sa.spiR
	if sa.responder {
		header.Flags |= FlagInitiator
	}
	raw, err := EncryptMessage(sa.suite, sa.peerEncryptionKey(), header, nil, inner)
	if err != nil {
		r.t.Fatal(err)
	}
	return raw
}

// tell sends raw from a place and waits until the session took it
func (r *roaming) tell(from string, raw []byte) {
	r.t.Helper()
	if _, err := r.at(from).WriteToUDP(withNonESPMarker(raw), muxLoopback(r.s.mux)); err != nil {
		r.t.Fatal(err)
	}
	synctest.Wait()
}

// ask sends the peer's next request on r.sa from a place, and returns the session's answer there
func (r *roaming) ask(from string, exchange ExchangeType, inner ...RawPayload) []RawPayload {
	r.t.Helper()
	sa, mid := r.sa, r.mids[r.sa]
	r.mids[sa]++
	r.last = r.seal(sa, Header{ExchangeType: exchange, MessageID: mid}, inner)
	r.tell(from, r.last)
	return r.drew(from, sa, mid)
}

// drew takes the session's answer to the peer's request mid on sa from what reached a place, and fails the test where none is there
func (r *roaming) drew(from string, sa *ikeContext, mid uint32) []RawPayload {
	r.t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	for i, answer := range r.answers {
		if answer.place == from && answer.sa == sa && answer.header.MessageID == mid {
			r.answers = slices.Delete(r.answers, i, i+1)
			return answer.inner
		}
	}
	r.t.Fatalf("the peer's request %d from %s drew no answer there", mid, from)
	return nil
}

func (r *roaming) request(from string, inner ...RawPayload) []RawPayload {
	r.t.Helper()
	return r.ask(from, INFORMATIONAL, inner...)
}

// reply answers a request of the session's from a place with inner alone
func (r *roaming) reply(from string, to sighting, inner ...RawPayload) {
	r.t.Helper()
	r.tell(from, r.seal(to.sa, Header{ExchangeType: to.header.ExchangeType, Flags: FlagResponse, MessageID: to.header.MessageID}, inner))
}

// answer is reply with the COOKIE2 of the request as well
func (r *roaming) answer(from string, to sighting, inner ...RawPayload) {
	r.t.Helper()
	r.reply(from, to, append(inner[:len(inner):len(inner)], copiedCookies(to.inner)...)...)
}

// rekey has the peer rekey the IKE SA from a place, and the peer's later requests go on the SA that made
func (r *roaming) rekey(from string) {
	r.t.Helper()
	old := r.sa
	p, request := newPeerRekey(r.t, classicalOffer, drawnOctets(r.t, 32))
	r.takes(old, p, r.ask(from, CREATE_CHILD_SA, request...))
}

// rekeyAgain is rekey with the session's answer lost, where the peer has nothing of the IKE SA made but the answer its repeat draws
func (r *roaming) rekeyAgain(from string) {
	r.t.Helper()
	old, mid := r.sa, r.mids[r.sa]
	p, request := newPeerRekey(r.t, classicalOffer, drawnOctets(r.t, 32))
	r.ask(from, CREATE_CHILD_SA, request...)
	r.tell(from, r.last)
	r.takes(old, p, r.drew(from, old, mid))
}

// takes has the peer take answer, the session's to its rekey p of old
func (r *roaming) takes(old *ikeContext, p *peerRekey, answer []RawPayload) {
	r.t.Helper()
	p.read(r.t, answer)
	if p.spiR == 0 {
		r.t.Fatal("the session refused the peer's IKE SA rekey")
	}
	r.hold(old, p, true)
}

// hold takes the IKE SA p made of old, which the session holds as its responder where responder says so
func (r *roaming) hold(old *ikeContext, p *peerRekey, responder bool) {
	r.t.Helper()
	keys := p.keys(r.t, old, old.suite)
	made := &ikeContext{suite: old.suite, spiI: p.spiI, spiR: p.spiR, responder: responder, skD: keys[0], skei: keys[1], sker: keys[2]}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sas = append(r.sas, made)
	r.sa = made
}

// sent fails the test unless the session's requests since the last look are want, each its time, place, exchange and Message ID, and returns them
func (r *roaming) sent(want ...string) []sighting {
	r.t.Helper()
	synctest.Wait()
	r.mu.Lock()
	seen := r.requests
	r.requests = nil
	r.mu.Unlock()
	slices.SortStableFunc(seen, func(a, b sighting) int {
		return cmp.Or(cmp.Compare(a.at, b.at), strings.Compare(a.place, b.place))
	})
	var got []string
	for _, s := range seen {
		got = append(got, s.String())
	}
	if !slices.Equal(got, want) {
		r.t.Fatalf("the session sent %q, want %q", got, want)
	}
	return seen
}

// placeOf is the name of the place at addr
func (r *roaming) placeOf(addr string) string {
	for place, conn := range r.conns {
		if conn.LocalAddr().String() == addr {
			return place
		}
	}
	return addr
}

// stored fails the test unless the session sends its data to place
func (r *roaming) stored(place string) {
	r.t.Helper()
	if got := r.placeOf(r.s.mux.Endpoint().String()); got != place {
		r.t.Fatalf("the session sends to %s, want %s", got, place)
	}
}

// recorded fails the test unless the endpoint events since the last look are want, each its kind, place and action or packet, or the place a doubt came from
func (r *roaming) recorded(want ...string) {
	r.t.Helper()
	lines := r.events.recorded()
	got := endpointEvents(lines[r.told:], r.placeOf)
	r.told = len(lines)
	if !slices.Equal(got, want) {
		r.t.Fatalf("the session recorded %q, want %q", got, want)
	}
}

// endpointEvents is the endpoint events of a recorder's lines, each its kind, what name makes of its address, and its action or packet, or what name makes of the address a doubt came from
func endpointEvents(lines []string, name func(addr string) string) []string {
	var events []string
	for _, line := range lines {
		fields := strings.Fields(line)
		if kind, ok := strings.CutPrefix(fields[0], "ike.endpoint."); ok {
			_, addr, _ := strings.Cut(fields[2], "=")
			key, how, _ := strings.Cut(fields[3], "=")
			if key == "from" {
				how = name(how)
			}
			events = append(events, strings.Join([]string{kind, name(addr), how}, " "))
		}
	}
	return events
}

// checks lets the session's check of place go, which must be its next request, answers it from there, and holds the session to have moved
func (r *roaming) checks(want, place string) {
	r.t.Helper()
	r.answer(place, r.sent(want)[0])
	r.stored(place)
}

// acceptChild accepts request, a CREATE_CHILD_SA of a Child SA, in the first transform of each type it offers
func acceptChild(t testing.TB, request []RawPayload) []RawPayload {
	t.Helper()
	offer := offerOf(t, request)[0]
	var chosen []Transform
	for _, transform := range offer.Transforms {
		if !slices.ContainsFunc(chosen, func(c Transform) bool { return c.Type == transform.Type }) {
			chosen = append(chosen, transform)
		}
	}
	spi := binary.BigEndian.AppendUint32(nil, newChildSPI(0))
	return []RawPayload{
		{Type: PayloadSA, Body: EncodeSA([]Proposal{{Number: offer.Number, Protocol: ProtoESP, SPI: spi, Transforms: chosen}})},
		{Type: PayloadNonce, Body: EncodeNonce(drawnOctets(t, 32))},
		{Type: PayloadTSi, Body: fullRangeSelectors()},
		{Type: PayloadTSr, Body: fullRangeSelectors()},
	}
}
