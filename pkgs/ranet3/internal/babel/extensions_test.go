// SPDX-FileCopyrightText: 2026 Nick Cao
// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: MIT AND FSL-1.1-ALv2

package babel

import (
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestRTTReplyMayReferToAnOlderHello(t *testing.T) {
	s, neighbor, _ := captureSpeaker(t, Config{})
	now := time.Now()
	// Our next scheduled Hello overtakes their reply to a previous Hello.
	s.helloAction(neighbor, now)
	ihu := EncodeIHU(IHU{RxCost: 32, Interval: 100, HasTS: true,
		OriginTS: nowMicros() - uint32(50*time.Millisecond/time.Microsecond), ReceiveTS: 1000})
	hello := EncodeHello(Hello{Seqno: 2, Interval: 100, HasTS: true, TxTS: 11_000})
	s.handlePacket(neighbor, EncodePacket([]RawTLV{hello, ihu}))
	if !neighbor.haveRTT || neighbor.measuredRTT < 40*time.Millisecond {
		t.Fatalf("valid older-Hello sample was discarded: %v, %s", neighbor.haveRTT, neighbor.measuredRTT)
	}
}

func TestIPv4ViaIPv6CompressionIsIndependent(t *testing.T) {
	var decoder PrefixDecoder
	for _, ae := range []uint8{AEIPv4, AEIPv4ViaIPv6} {
		ip := net.IPv4(10, ae, 1, 1)
		if _, err := decoder.Decode(EncodeUpdate(Update{AE: ae, Plen: 32, Prefix: ip}).Body); err != nil {
			t.Fatal(err)
		}
	}
	for _, ae := range []uint8{AEIPv4, AEIPv4ViaIPv6} {
		compressed := []byte{ae, updateFlagRouterID, 32, 3, 0, 100, 0, 1, 0, 32, 2}
		u, err := decoder.Decode(compressed)
		if err != nil || !u.Prefix.Equal(net.IPv4(10, ae, 1, 2)) || u.RouterID != ([8]byte{0, 0, 0, 0, 10, ae, 1, 2}) {
			t.Fatalf("AE %d compressed Update = %+v, %v", ae, u, err)
		}
	}
}

func TestIPv4ViaIPv6RequestsAndAnnouncements(t *testing.T) {
	s, neighbor, packets := captureSpeaker(t, Config{})
	prefix := netip.MustParsePrefix("10.0.0.1/32")
	s.Originate(prefix)
	for _, ae := range []uint8{AEIPv4, AEIPv4ViaIPv6} {
		for _, request := range []RawTLV{
			EncodeRouteRequest(RouteRequest{AE: ae, Prefix: prefix}),
			EncodeSeqnoRequest(SeqnoRequest{AE: ae, Prefix: prefix, RouterID: s.routerID, Seqno: 1, HopCount: 64}),
		} {
			packets.reset()
			s.handlePacket(neighbor, EncodePacket([]RawTLV{request}))
			sent := packets.sent()
			if len(sent) != 1 {
				t.Fatalf("AE %d request produced %d replies", ae, len(sent))
			}
			tlvs, err := DecodePacket(sent[0][48:])
			if err != nil {
				t.Fatal(err)
			}
			u, err := (&PrefixDecoder{}).Decode(tlvs[len(tlvs)-1].Body)
			if err != nil || u.AE != AEIPv4ViaIPv6 || !u.Prefix.Equal(prefix.Addr().AsSlice()) {
				t.Fatalf("reply does not advertise the IPv6 next hop: %+v, %v", u, err)
			}
		}
	}
}

// A v4-mapped address under AE 2 unmaps to IPv4 while its prefix length still
// counts IPv6 bits. The result names no route, and once learned routes are
// re-advertised such an entry would leave as a malformed Update.
func TestMappedPrefixIsRejected(t *testing.T) {
	s, neighbor, _ := captureSpeaker(t, Config{})
	makeNeighborReachable(neighbor)
	mapped := netip.MustParseAddr("::ffff:10.0.0.0").As16()
	body := append([]byte{AEIPv6, updateFlagPrefix, 104, 0, 0, 200, 0, 1, 0, 64}, mapped[:13]...)
	body = append(body, SubTLVSourcePrefix, 14, 104)
	body = append(body, mapped[:13]...)
	s.handlePacket(neighbor, EncodePacket([]RawTLV{EncodeRouterID([8]byte{1}), {Type: TLVUpdate, Body: body}}))
	if got := len(s.routes.entries); got != 0 {
		t.Fatalf("a prefix length that does not fit its address created %d routes", got)
	}

	request := append([]byte{AEIPv6, 104}, mapped[:13]...)
	if _, err := DecodeRouteRequest(request); err == nil {
		t.Fatal("accepted a request for a prefix length that does not fit its address")
	}
}

var errIgnoredTLV = errors.New("babel: TLV ignored")

func TestUnknownMandatoryExtensionsAreRejected(t *testing.T) {
	prefix := netip.MustParsePrefix("2001:db8::/64")
	for _, test := range []struct {
		name string
		tlv  RawTLV
		// ignores says the TLV reports an unknown mandatory sub-TLV as an
		// ignore rather than as a decode failure, because RFC 8966 section 4.5
		// has it set its parser state either way. The two are asserted apart,
		// or the closure translating one into the other would pass whichever
		// the decoder did.
		ignores bool
		decode  func([]byte) error
	}{
		{"Hello", EncodeHello(Hello{Interval: 100}), false, func(b []byte) error { _, err := DecodeHello(b); return err }},
		{"IHU", EncodeIHU(IHU{Interval: 100}), false, func(b []byte) error { _, _, err := DecodeIHU(b); return err }},
		// Router-Id reports the ignore rather than failing, because the parser
		// state is set either way. See TestRouterIDRoundTrip.
		{"RouterID", EncodeRouterID([8]byte{1}), true, func(b []byte) error {
			_, ignore, err := DecodeRouterID(b)
			if ignore {
				return errIgnoredTLV
			}
			return err
		}},
		// NextHop reports the ignore the same way, and for the same reason:
		// RFC 8966 section 4.6.8 sets the next hop either way.
		{"NextHop", EncodeNextHop(net.ParseIP("fe80::1")), true, func(b []byte) error {
			_, _, ignore, err := DecodeNextHop(b)
			if ignore {
				return errIgnoredTLV
			}
			return err
		}},
		{"AckReq", EncodeAckReq(1, 100), false, func(b []byte) error { _, err := DecodeAckReq(b); return err }},
		{"Ack", EncodeAck(1), false, func(b []byte) error { _, err := DecodeAck(b); return err }},
		{"RouteRequest", EncodeRouteRequest(RouteRequest{AE: AEIPv6, Prefix: prefix}), false, func(b []byte) error { _, err := DecodeRouteRequest(b); return err }},
		{"WildcardRequest", EncodeRouteRequest(RouteRequest{AE: AEWildcard}), false, func(b []byte) error { _, err := DecodeRouteRequest(b); return err }},
		{"SeqnoRequest", EncodeSeqnoRequest(SeqnoRequest{AE: AEIPv6, Prefix: prefix, HopCount: 1}), false, func(b []byte) error { _, err := DecodeSeqnoRequest(b); return err }},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := test.decode(test.tlv.Body); err != nil {
				t.Fatalf("valid TLV: %v", err)
			}
			if err := test.decode(append(append([]byte(nil), test.tlv.Body...), 0x7f, 0)); err != nil {
				t.Fatalf("optional extension was rejected: %v", err)
			}
			err := test.decode(append(append([]byte(nil), test.tlv.Body...), 0xff, 0))
			switch {
			case err == nil:
				t.Fatal("accepted an unknown mandatory extension")
			case test.ignores && !errors.Is(err, errIgnoredTLV):
				t.Fatalf("an unknown mandatory sub-TLV failed the decode rather than being ignored: %v", err)
			case !test.ignores && errors.Is(err, errIgnoredTLV):
				t.Fatal("a TLV with no parser state reported an ignore")
			}
		})
	}
}

func TestDuplicateSourcePrefixInvalidatesEnclosingTLV(t *testing.T) {
	dest := netip.MustParsePrefix("2001:db8:1::/64")
	source := netip.MustParsePrefix("2001:db8:2::/64")
	valid := routeKey{dest: netip.MustParsePrefix("2001:db8:3::/64"), source: netip.MustParsePrefix("2001:db8:4::/64")}
	for _, test := range []struct {
		name string
		tlv  RawTLV
	}{
		{"Update", EncodeUpdate(Update{AE: AEIPv6, Plen: dest.Bits(), Prefix: dest.Addr().AsSlice(), Interval: 6000, Seqno: 1, Metric: 64, SourcePrefix: source})},
		{"RouteRequest", EncodeRouteRequest(RouteRequest{AE: AEIPv6, Prefix: dest, SourcePrefix: source})},
		{"SeqnoRequest", EncodeSeqnoRequest(SeqnoRequest{AE: AEIPv6, Prefix: dest, SourcePrefix: source, Seqno: 1, HopCount: 8, RouterID: [8]byte{1}})},
	} {
		t.Run(test.name, func(t *testing.T) {
			baseline := test.tlv
			duplicate := RawTLV{Type: baseline.Type, Body: append(append([]byte(nil), baseline.Body...), encodeSourcePrefix(AEIPv6, source)...)}
			packet := EncodePacket([]RawTLV{duplicate})
			framed, err := DecodePacket(packet)
			if err != nil || len(framed) != 1 {
				t.Fatalf("duplicate TLV did not frame: %v, %d entries", err, len(framed))
			}
			switch baseline.Type {
			case TLVUpdate:
				u, err := (&PrefixDecoder{}).Decode(baseline.Body)
				if err != nil || u.Ignore || u.SourcePrefix != source {
					t.Fatalf("baseline Update = %+v, %v", u, err)
				}
				u, err = (&PrefixDecoder{}).Decode(framed[0].Body)
				if err != nil || !u.Ignore {
					t.Fatalf("duplicate Update = %+v, %v, want ignored", u, err)
				}
				s, neighbor, _ := captureSpeaker(t, Config{})
				makeNeighborReachable(neighbor)
				s.handlePacket(neighbor, EncodePacket([]RawTLV{
					EncodeRouterID([8]byte{1}), duplicate,
					EncodeUpdate(Update{AE: AEIPv6, Plen: valid.dest.Bits(), Prefix: valid.dest.Addr().AsSlice(),
						Interval: 6000, Seqno: 1, Metric: 64, SourcePrefix: valid.source}),
				}))
				for _, key := range []routeKey{{dest: dest, source: source}, {dest: dest}} {
					if entry := s.routes.entries[key]; entry != nil {
						t.Errorf("duplicate Update installed %v: %+v", key, entry)
					}
					if peer, ok := entryAt(s.mesh, key); ok {
						t.Errorf("duplicate Update forwarded %v through %v", key, peerName(peer))
					}
				}
				if entry := s.routes.entries[valid]; entry == nil || entry.selected.neighbor != neighbor {
					t.Errorf("following Update not selected: %+v", entry)
				}
			case TLVRouteRequest:
				r, err := DecodeRouteRequest(baseline.Body)
				if err != nil || r.Prefix != dest || r.SourcePrefix != source {
					t.Fatalf("baseline Route Request = %+v, %v", r, err)
				}
				r, err = DecodeRouteRequest(framed[0].Body)
				if err == nil || r != (RouteRequest{}) {
					t.Errorf("duplicate Route Request = %+v, %v, want error and zero value", r, err)
				}
			case TLVSeqnoRequest:
				r, err := DecodeSeqnoRequest(baseline.Body)
				if err != nil || r.Prefix != dest || r.SourcePrefix != source {
					t.Fatalf("baseline Seqno Request = %+v, %v", r, err)
				}
				r, err = DecodeSeqnoRequest(framed[0].Body)
				if err == nil || r != (SeqnoRequest{}) {
					t.Errorf("duplicate Seqno Request = %+v, %v, want error and zero value", r, err)
				}
			}
		})
	}
}

func TestZeroHopSeqnoRequestGetsNoReply(t *testing.T) {
	speaker, neighbor, packets := captureSpeaker(t, Config{})
	dest := netip.MustParsePrefix("2001:db8:1::/64")
	speaker.Originate(dest)
	packets.reset()
	request := SeqnoRequest{AE: AEIPv6, Prefix: dest, RouterID: speaker.routerID, Seqno: 1}
	zero := EncodeSeqnoRequest(request)
	if _, err := DecodeSeqnoRequest(zero.Body); err == nil {
		t.Fatal("zero-hop Seqno Request decoded")
	}
	speaker.handlePacket(neighbor, EncodePacket([]RawTLV{zero}))
	if sent := packets.sent(); len(sent) != 0 {
		t.Fatalf("zero-hop Seqno Request produced %d replies", len(sent))
	}
	request.HopCount = 1
	speaker.handlePacket(neighbor, EncodePacket([]RawTLV{EncodeSeqnoRequest(request)}))
	if sent := packets.sent(); len(sent) != 1 {
		t.Fatalf("one-hop Seqno Request produced %d replies, want one", len(sent))
	}
}

// RFC 8966 section 4.6.9: an Update's interval "MUST NOT be 0". Honoring one
// would expire the route in the pass that learned it, which collapses the
// section 3.5.4 hold that keeps a retracted prefix from following a covering
// route.
func TestUpdateWithZeroIntervalIsIgnored(t *testing.T) {
	dec := &PrefixDecoder{}
	body := EncodeUpdate(Update{AE: AEIPv6, Plen: 64, Interval: 0, Seqno: 1, Metric: 64,
		Prefix: net.ParseIP("fd00:1::")}).Body
	update, err := dec.Decode(body)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !update.Ignore {
		t.Error("an Update asking for a zero interval was accepted")
	}

	retraction := EncodeUpdate(Update{AE: AEIPv6, Plen: 64, Interval: 0, Seqno: 1,
		Metric: MetricInfinity, Prefix: net.ParseIP("fd00:1::")}).Body
	if update, err := dec.Decode(retraction); err != nil || !update.Ignore {
		t.Errorf("a zero-interval retraction was accepted (err %v)", err)
	}
}

func TestZeroIntervalUpdatePreservesSelectedRoute(t *testing.T) {
	speaker, neighbor, _ := captureSpeaker(t, Config{})
	makeNeighborReachable(neighbor)
	dest := netip.MustParsePrefix("2001:db8:1::/64")
	key := routeKey{dest: dest}
	update := func(metric, interval uint16) RawTLV {
		return EncodeUpdate(Update{AE: AEIPv6, Plen: dest.Bits(), Prefix: dest.Addr().AsSlice(),
			Interval: interval, Seqno: 1, Metric: metric})
	}
	send := func(tlv RawTLV) {
		speaker.handlePacket(neighbor, EncodePacket([]RawTLV{EncodeRouterID([8]byte{1}), tlv}))
	}
	send(update(64, 1000))
	if entry := speaker.routes.entries[key]; entry == nil || entry.selected.neighbor != neighbor {
		t.Fatalf("initial route was not selected: %+v", entry)
	}
	if peer, ok := entryAt(speaker.mesh, key); !ok || peer != neighbor.peer {
		t.Fatal("initial route was not installed in the forwarding table")
	}
	for _, metric := range []uint16{64, MetricInfinity} {
		send(update(metric, 0))
		if route := speaker.routes.route(neighbor, key); route == nil || route.rxMetric != 64 {
			t.Errorf("zero-interval metric %d changed the route: %+v", metric, route)
		}
		if entry := speaker.routes.entries[key]; entry == nil || entry.selected.neighbor != neighbor {
			t.Errorf("zero-interval metric %d changed the selection: %+v", metric, entry)
		}
		if peer, ok := entryAt(speaker.mesh, key); !ok || peer != neighbor.peer {
			t.Errorf("zero-interval metric %d changed forwarding", metric)
		}
	}
}

// A neighbor may read its RFC 9616 timestamps off a wall clock, so a step there
// makes validTimestampGap reject every sample from then on. Without an expiry the
// neighbor keeps the last cost it computed for the life of the session, and
// nothing can correct it.
func TestRTTMeasurementThatStoppedArrivingStopsBeingUsed(t *testing.T) {
	s, neighbor, _ := captureSpeaker(t, Config{})
	now := time.Now()
	s.helloAction(neighbor, now)
	ihu := EncodeIHU(IHU{RxCost: 32, Interval: 100, HasTS: true,
		OriginTS: nowMicros() - uint32(50*time.Millisecond/time.Microsecond), ReceiveTS: 1000})
	hello := EncodeHello(Hello{Seqno: 2, Interval: 100, HasTS: true, TxTS: 11_000})
	s.handlePacket(neighbor, EncodePacket([]RawTLV{hello, ihu}))
	if !neighbor.haveRTT {
		t.Fatal("a valid sample was discarded, so there is nothing here to expire")
	}

	// Still fresh well before the window is out.
	s.mu.Lock()
	s.sweepExpiredLocked(now.Add(time.Millisecond))
	s.mu.Unlock()
	if !neighbor.haveRTT {
		t.Error("a measurement that had just arrived was already treated as stale")
	}

	s.mu.Lock()
	s.sweepExpiredLocked(neighbor.rttExpiry.Add(time.Millisecond))
	s.mu.Unlock()
	if neighbor.haveRTT {
		t.Error("a measurement that stopped arriving is still costing this link")
	}
}
