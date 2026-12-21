// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package transport

import (
	"bytes"
	"errors"
	"maps"
	"net"
	"net/netip"
	"testing"
)

// taggedMessage is an IKE message under initiator SPI spi with the tag of secret, or with none for a secret of 0
func taggedMessage(spi uint64, secret byte) []byte { return append(ikeMessage(spi, 8), secret) }

// readTag reads the tag of a taggedMessage as the attempt that holds secret does
func readTag(secret byte) func(raw []byte) Tag {
	return func(raw []byte) Tag {
		switch raw[8] {
		case 0:
			return TagNone
		case secret:
			return TagValid
		}
		return TagInvalid
	}
}

// idleHub is a hub over the mesh whose receive loop runs in read alone
func idleHub(t testing.TB) *Hub {
	b := &overlayBind{closed: make(chan struct{})}
	h := startHub(b, nil, OverlayPort, Runtime{})
	t.Cleanup(func() { _ = h.Close() })
	return h
}

type arrivedMessage struct {
	raw      []byte
	from, at netip.AddrPort
}

// read runs h's receive loop over one read of messages, each from from to at
func read(h *Hub, messages []arrivedMessage) {
	reads := 0
	h.receiveLoop(socketShared, func(_ *blockPool, bufs [][]byte, sizes []int, endpoints []Endpoint, records []receiveRecord, _ *refusals) (int, error) {
		if reads++; reads > 1 {
			return 0, net.ErrClosed
		}
		for i, m := range messages {
			bufs[i] = withMarker(m.raw)
			sizes[i], endpoints[i], records[i] = len(bufs[i]), &overlayEndpoint{local: m.at.Addr(), remote: m.from}, receiveRecord{source: m.from}
		}
		return len(messages), nil
	}, func(error) {})
}

// where an IKE message that no mux claimed goes, by whether it comes from the expected address and port, what its tag is and whether the hub listens
// a tag from elsewhere reaches a listening hub's responder, which refuses it
// a hub that listens and one that does not treat every message as before once the expectation closed
func TestExpectedSourceTakesItsTaggedMessagesAlone(t *testing.T) {
	const secret, other = 1, 2
	here, there := netip.MustParseAddrPort("192.0.2.20:4500"), netip.MustParseAddrPort("192.0.2.10:4500")
	const attempt, ordinary, unknown, invalid = "the attempt", "the responder", "unknown_ike", "tag"
	for _, test := range []struct {
		name     string
		from, at netip.AddrPort
		secret   byte
		on, off  string
	}{
		{"expected, valid", there, here, secret, attempt, attempt},
		{"expected, none", there, here, 0, ordinary, unknown},
		{"expected, invalid", there, here, other, invalid, invalid},
		{"another address, none", netip.MustParseAddrPort("192.0.2.11:4500"), here, 0, ordinary, unknown},
		{"another address, valid", netip.MustParseAddrPort("192.0.2.11:4500"), here, secret, ordinary, unknown},
		{"another port, valid", netip.MustParseAddrPort("192.0.2.10:4501"), here, secret, ordinary, unknown},
		{"at another address of this host, valid", there, netip.MustParseAddrPort("192.0.2.21:4500"), secret, ordinary, unknown},
	} {
		for _, listening := range []bool{true, false} {
			t.Run(test.name+map[bool]string{true: ", listening", false: ", not listening"}[listening], func(t *testing.T) {
				h := idleHub(t)
				var listen <-chan Unclaimed
				if listening {
					listen = h.Listen()
				}
				e, err := h.Expect(Pair{Local: here.Addr(), Remote: there}, readTag(secret))
				if err != nil {
					t.Fatal(err)
				}
				message := arrivedMessage{taggedMessage(7, test.secret), test.from, test.at}
				went := func() string {
					before := refusedByLabel(h)
					read(h, []arrivedMessage{message})
					var to []string
					for name, queue := range map[string]<-chan Unclaimed{attempt: e.Unclaimed(), ordinary: listen} {
						select {
						case got := <-queue:
							if string(got.Raw) != string(message.raw) || got.Endpoint.AddrPort() != test.from || got.Endpoint.Local() != test.at.Addr() {
								t.Errorf("%s got %x from %s at %s", name, got.Raw, got.Endpoint, got.Endpoint.Local())
							}
							if name == attempt && got.Endpoint != e.endpoint {
								t.Error("the attempt answers from an endpoint that keeps no source")
							}
							to = append(to, name)
						default:
						}
					}
					for cause, n := range refusedByLabel(h) {
						if n != before[cause] {
							to = append(to, cause)
						}
					}
					if len(to) != 1 {
						t.Fatalf("the message went to %q, want one place", to)
					}
					return to[0]
				}
				want, then := test.off, unknown
				if listening {
					want, then = test.on, ordinary
				}
				if got := went(); got != want {
					t.Errorf("the message went to %s, want %s", got, want)
				}
				e.Close()
				if got := went(); got != then {
					t.Errorf("once the expectation closed the message went to %s, want %s", got, then)
				}
			})
		}
	}
}

// a member can name another's address as its own, so two attempts may expect one source, and each gets the messages of its own secret
// an end of one leaves the other, and closing one twice does nothing more
func TestTwoAttemptsMayExpectOneSource(t *testing.T) {
	h := idleHub(t)
	p := Pair{Local: netip.MustParseAddr("192.0.2.20"), Remote: netip.MustParseAddrPort("192.0.2.10:4500")}
	attempts := map[byte]*Expected{}
	for secret := range byte(2) {
		e, err := h.Expect(p, readTag(secret+1))
		if err != nil {
			t.Fatal(err)
		}
		attempts[secret+1] = e
	}
	at := netip.AddrPortFrom(p.Local, 4500)
	read(h, []arrivedMessage{{taggedMessage(1, 1), p.Remote, at}, {taggedMessage(2, 2), p.Remote, at}, {taggedMessage(3, 3), p.Remote, at}})
	for secret, e := range attempts {
		if len(e.Unclaimed()) != 1 {
			t.Fatalf("the attempt of secret %d got %d messages, want its own", secret, len(e.Unclaimed()))
		}
		if got := <-e.Unclaimed(); got.Raw[8] != secret {
			t.Errorf("the attempt of secret %d got a message of %d", secret, got.Raw[8])
		}
	}
	attempts[1].Close()
	attempts[1].Close()
	read(h, []arrivedMessage{{taggedMessage(4, 1), p.Remote, at}, {taggedMessage(5, 2), p.Remote, at}})
	if len(attempts[1].Unclaimed()) != 0 || len(attempts[2].Unclaimed()) != 1 {
		t.Errorf("after the first closed the attempts got %d and %d messages, want 0 and 1", len(attempts[1].Unclaimed()), len(attempts[2].Unclaimed()))
	}
	if got, want := refusedByLabel(h), map[string]uint64{"tag": 2}; !maps.Equal(got, want) {
		t.Errorf("the hub counted %v, want %v", got, want)
	}
}

// messages of a valid tag that nobody reads, as one repeated by an eavesdropper would be, fill a queue of their own and hold neither the loop nor the responder
// a full queue leaves what comes from there unread to the other attempt on that source, which takes its own, and to the responder, which takes what has no tag
func TestExpectedQueueIsBounded(t *testing.T) {
	h := idleHub(t)
	listen := h.Listen()
	p := Pair{Local: netip.MustParseAddr("192.0.2.20"), Remote: netip.MustParseAddrPort("192.0.2.10:4500")}
	tags := 0
	e, err := h.Expect(p, func(raw []byte) Tag {
		tags++
		return readTag(1)(raw)
	})
	if err != nil {
		t.Fatal(err)
	}
	other, err := h.Expect(p, readTag(2))
	if err != nil {
		t.Fatal(err)
	}
	at := netip.AddrPortFrom(p.Local, 4500)
	var messages []arrivedMessage
	for range ikeQueueSize + 3 {
		messages = append(messages, arrivedMessage{taggedMessage(1, 1), p.Remote, at})
	}
	elsewhere := netip.MustParseAddrPort("192.0.2.11:4500")
	read(h, append(messages, arrivedMessage{taggedMessage(2, 2), p.Remote, at}, arrivedMessage{taggedMessage(3, 0), p.Remote, at}, arrivedMessage{taggedMessage(4, 0), elsewhere, at}))
	if len(e.Unclaimed()) != ikeQueueSize || len(other.Unclaimed()) != 1 || len(listen) != 2 {
		t.Errorf("the queues hold %d, %d and %d messages, want %d, 1 and 2", len(e.Unclaimed()), len(other.Unclaimed()), len(listen), ikeQueueSize)
	}
	if tags != ikeQueueSize {
		t.Errorf("the tags of %d messages were read for a queue of %d", tags, ikeQueueSize)
	}
	if got, want := refusedByLabel(h), map[string]uint64{"unclaimed_full": 3}; !maps.Equal(got, want) {
		t.Errorf("the hub counted %v, want %v", got, want)
	}
}

// a member can name the address of another node as its own and fill the queue of its attempt from there
// the configured dial of the node at that address, whose first message has no tag, still reaches a hub that listens, with or without an attempt of that node's own, which takes its own messages
// a hub that does not listen refuses the dial and counts it for the full queue
func TestFullAttemptLeavesTheDialFromItsSourceToTheResponder(t *testing.T) {
	const member, owner = 1, 2
	p := Pair{Local: netip.MustParseAddr("192.0.2.20"), Remote: netip.MustParseAddrPort("192.0.2.10:4500")}
	at := netip.AddrPortFrom(p.Local, 4500)
	for _, listening := range []bool{true, false} {
		for _, meets := range []bool{false, true} {
			t.Run(map[bool]string{true: "listening", false: "not listening"}[listening]+map[bool]string{true: ", the owner meets too", false: ""}[meets], func(t *testing.T) {
				h := idleHub(t)
				var listen <-chan Unclaimed
				if listening {
					listen = h.Listen()
				}
				filled, err := h.Expect(p, readTag(member))
				if err != nil {
					t.Fatal(err)
				}
				var messages []arrivedMessage
				for i := range ikeQueueSize {
					messages = append(messages, arrivedMessage{taggedMessage(uint64(i+1), member), p.Remote, at})
				}
				messages = append(messages, arrivedMessage{taggedMessage(100, 0), p.Remote, at})
				var own *Expected
				if meets {
					if own, err = h.Expect(p, readTag(owner)); err != nil {
						t.Fatal(err)
					}
					messages = append(messages, arrivedMessage{taggedMessage(200, owner), p.Remote, at})
				}
				read(h, messages)
				if len(filled.Unclaimed()) != ikeQueueSize {
					t.Fatalf("the member's attempt holds %d messages, want %d", len(filled.Unclaimed()), ikeQueueSize)
				}
				if meets && len(own.Unclaimed()) != 1 {
					t.Errorf("the owner's attempt got %d messages, want its own", len(own.Unclaimed()))
				}
				want := map[string]uint64{}
				if !listening {
					want["unclaimed_full"] = 1
				}
				if got := refusedByLabel(h); !maps.Equal(got, want) {
					t.Errorf("the hub counted %v, want %v", got, want)
				}
				if !listening {
					return
				}
				if len(listen) != 1 {
					t.Fatalf("the responder got %d messages, want the dial", len(listen))
				}
				if got := <-listen; !bytes.Equal(got.Raw, taggedMessage(100, 0)) {
					t.Errorf("the responder got %x, want the dial", got.Raw)
				}
			})
		}
	}
}

// attempts begin and end while the receive loop sorts messages of their source, each of which it refuses for its tag
func TestExpectationsEndWhileTheLoopSorts(t *testing.T) {
	h := idleHub(t)
	p := Pair{Local: netip.MustParseAddr("192.0.2.20"), Remote: netip.MustParseAddrPort("192.0.2.10:4500")}
	expect := func(secret byte) *Expected {
		e, err := h.Expect(p, readTag(secret))
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	expect(1)
	const sorted = 20000
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range sorted {
			read(h, []arrivedMessage{{taggedMessage(1, 4), p.Remote, netip.AddrPortFrom(p.Local, 4500)}})
		}
	}()
	for running := true; running; {
		first, second := expect(2), expect(3)
		first.Close()
		second.Close()
		select {
		case <-done:
			running = false
		default:
		}
	}
	if got, want := refusedByLabel(h), map[string]uint64{"tag": sorted}; !maps.Equal(got, want) {
		t.Errorf("the hub counted %v, want %v", got, want)
	}
}

// a mux that holds the SPI keeps its messages whatever tag they carry, and a hub that closed expects nothing
func TestExpectedSourceLeavesClaimedMessages(t *testing.T) {
	h := idleHub(t)
	p := Pair{Local: netip.MustParseAddr("192.0.2.20"), Remote: netip.MustParseAddrPort("192.0.2.10:4500")}
	e, err := h.Expect(p, readTag(1))
	if err != nil {
		t.Fatal(err)
	}
	mux, err := h.NewMuxFrom(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := mux.RegisterIKE(1); err != nil {
		t.Fatal(err)
	}
	at := netip.AddrPortFrom(p.Local, 4500)
	read(h, []arrivedMessage{{taggedMessage(1, 1), p.Remote, at}, {taggedMessage(1, 2), p.Remote, at}})
	if len(mux.IKE()) != 2 || len(e.Unclaimed()) != 0 || h.Refused() != 0 {
		t.Errorf("the mux got %d messages and the attempt %d with %d refused, want 2, 0 and 0", len(mux.IKE()), len(e.Unclaimed()), h.Refused())
	}
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}
	if len(h.tables.Load().expected) != 0 {
		t.Error("a closed hub still expects a source")
	}
	if _, err := h.Expect(p, readTag(1)); !errors.Is(err, ErrClosed) {
		t.Errorf("a closed hub answered %v, want %v", err, ErrClosed)
	}
}
