// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package babel

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"slices"
	"testing"
)

func FuzzBabelPacket(f *testing.F) {
	dest := netip.MustParsePrefix("2001:db8:1::/64")
	source := netip.MustParsePrefix("2001:db8:2::/64")
	update := EncodeUpdate(Update{AE: AEIPv6, Plen: dest.Bits(), Prefix: dest.Addr().AsSlice(),
		Interval: 6000, Seqno: 1, Metric: 64, SourcePrefix: source})
	route := EncodeRouteRequest(RouteRequest{AE: AEIPv6, Prefix: dest, SourcePrefix: source})
	seqno := EncodeSeqnoRequest(SeqnoRequest{AE: AEIPv6, Prefix: dest, SourcePrefix: source,
		Seqno: 1, HopCount: 8, RouterID: [8]byte{1}})
	valid := EncodePacket([]RawTLV{update})
	shortBody := bytes.Clone(valid)
	shortBody[3]++
	badMagic := bytes.Clone(valid)
	badMagic[0]++
	badVersion := bytes.Clone(valid)
	badVersion[1]++
	dirtyPrefix := bytes.Clone(valid)
	dirtyPrefix[headerLen+2+2] = 63
	dirtyPrefix[headerLen+2+10+7] = 0xff
	trailer := append(bytes.Clone(valid), byte(TLVUpdate), 0)
	shortTLV := bytes.Clone(valid)
	shortTLV[headerLen+1]++
	duplicate := RawTLV{Type: TLVUpdate, Body: append(bytes.Clone(update.Body), encodeSourcePrefix(AEIPv6, source)...)}
	duplicateRoute := RawTLV{Type: TLVRouteRequest, Body: append(bytes.Clone(route.Body), encodeSourcePrefix(AEIPv6, source)...)}
	duplicateSeqno := RawTLV{Type: TLVSeqnoRequest, Body: append(bytes.Clone(seqno.Body), encodeSourcePrefix(AEIPv6, source)...)}
	malformedSub := RawTLV{Type: TLVUpdate, Body: append(bytes.Clone(update.Body), SubTLVSourcePrefix)}
	ignoredRouter := EncodeRouterID([8]byte{4})
	ignoredRouter.Body = append(ignoredRouter.Body, 0xff, 0)
	ignoredHop := EncodeNextHop(net.IPv4(192, 0, 2, 1))
	ignoredHop.Body = append(ignoredHop.Body, 0xff, 0)
	v4Update := EncodeUpdate(Update{AE: AEIPv4, Plen: 24, Prefix: net.IPv4(192, 0, 2, 0),
		Interval: 6000, Seqno: 1, Metric: 64})
	for _, seed := range [][]byte{
		{}, {Magic, Version, 0}, valid,
		EncodePacket([]RawTLV{route, seqno}),
		EncodePacket([]RawTLV{{Type: TLVPad1}, {Type: TLVPadN, Body: []byte{0, 0}}, {Type: 127, Body: []byte{1, 2}}}),
		shortBody, shortTLV, badMagic, badVersion, dirtyPrefix, trailer,
		EncodePacket([]RawTLV{duplicate, duplicateRoute, duplicateSeqno, malformedSub}),
		EncodePacket([]RawTLV{ignoredRouter, ignoredHop, {Type: 127}, v4Update}),
	} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, wire []byte) {
		if len(wire) > 1500-ipv6HeaderLen-udpHeaderLen {
			return
		}
		// without the room go leaves behind an input, reading past its end panics
		wire = slices.Clip(wire)
		tlvs, err := DecodePacket(wire)
		if err != nil {
			if tlvs != nil {
				t.Fatalf("refused packet returned %d TLVs", len(tlvs))
			}
			return
		}
		if len(wire) < headerLen || wire[0] != Magic || wire[1] != Version {
			t.Fatal("accepted an invalid Babel header")
		}
		end := headerLen + int(binary.BigEndian.Uint16(wire[2:4]))
		if end > len(wire) {
			t.Fatalf("accepted body ending at %d past %d bytes", end, len(wire))
		}
		frame := 0
		for offset := headerLen; offset < end; {
			typ := TLVType(wire[offset])
			if typ == TLVPad1 {
				offset++
				continue
			}
			if offset+2 > end || offset+2+int(wire[offset+1]) > end {
				t.Fatalf("accepted truncated TLV at %d in body ending at %d", offset, end)
			}
			next := offset + 2 + int(wire[offset+1])
			if typ != TLVPadN {
				if frame >= len(tlvs) || tlvs[frame].Type != typ || !bytes.Equal(tlvs[frame].Body, wire[offset+2:next]) {
					t.Fatalf("frame %d at %d disagrees with packet decoder", frame, offset)
				}
				frame++
			}
			offset = next
			if offset == end && frame != len(tlvs) {
				t.Fatalf("walk consumed %d TLVs, decoder returned %d", frame, len(tlvs))
			}
		}
		if frame != len(tlvs) {
			t.Fatalf("empty body consumed %d TLVs, decoder returned %d", frame, len(tlvs))
		}

		var prefixes PrefixDecoder
		var wantState, decodedState struct {
			routerID [8]byte
			nextHop  [AEIPv4ViaIPv6 + 1][16]byte
			haveHop  [AEIPv4ViaIPv6 + 1]bool
		}
		for _, tlv := range tlvs {
			if wantState != decodedState {
				t.Fatalf("parser state changed across TLV %d: want %+v, got %+v", tlv.Type, wantState, decodedState)
			}
			switch tlv.Type {
			case TLVHello:
				_, _ = DecodeHello(tlv.Body)
			case TLVIHU:
				_, _, _ = DecodeIHU(tlv.Body)
			case TLVNextHop:
				addr, ae, ignore, err := DecodeNextHop(tlv.Body)
				wantAddr, wantAE, after, valid := packetNextHop(tlv.Body)
				if !valid {
					if err == nil {
						t.Fatalf("accepted malformed Next Hop: %v, %d", addr, ae)
					}
					break
				}
				if err != nil || ae != wantAE || len(addr) != len(wantAddr) ||
					ignore != packetOptionalIgnored(tlv.Body[after:]) {
					t.Fatalf("Next Hop parser state = %v, %d, %v, %v", addr, ae, ignore, err)
				}
				wantState.haveHop[wantAE] = true
				decodedState.haveHop[ae] = true
				copy(wantState.nextHop[wantAE][:], wantAddr)
				copy(decodedState.nextHop[ae][:], addr)
			case TLVRouterID:
				id, ignore, err := DecodeRouterID(tlv.Body)
				if len(tlv.Body) < 10 {
					if err == nil {
						t.Fatal("accepted short Router-Id")
					}
					break
				}
				if err != nil || ignore != packetOptionalIgnored(tlv.Body[10:]) {
					t.Fatalf("Router-Id parser state = %v, %v, %v", id, ignore, err)
				}
				copy(wantState.routerID[:], tlv.Body[2:10])
				decodedState.routerID = id
			case TLVUpdate:
				u, err := prefixes.Decode(tlv.Body)
				if err != nil {
					continue
				}
				if u.AE != AEWildcard && tlv.Body[1]&updateFlagRouterID != 0 && !u.HasRouterID {
					t.Fatal("Update dropped its router-id parser state")
				}
				if u.HasRouterID {
					clear(wantState.routerID[:])
					copy(wantState.routerID[8-min(8, len(u.Prefix)):], u.Prefix[max(0, len(u.Prefix)-8):])
					decodedState.routerID = u.RouterID
				}
				if !u.Ignore && malformedUpdateSubTLVs(tlv.Body, u) {
					t.Fatal("accepted Update with malformed enclosing sub-TLV")
				}
				if u.Ignore || u.AE == AEWildcard {
					continue
				}
				bits := 128
				if u.AE == AEIPv4 || u.AE == AEIPv4ViaIPv6 {
					bits = 32
				}
				addr, ok := netip.AddrFromSlice(u.Prefix)
				if !ok || u.Plen < 0 || u.Plen > bits || addr.BitLen() != bits ||
					!bytes.Equal(netip.PrefixFrom(addr, u.Plen).Masked().Addr().AsSlice(), u.Prefix) {
					t.Fatalf("unmasked or invalid Update destination: %+v", u)
				}
				if u.SourcePrefix.IsValid() && (u.SourcePrefix.Bits() == 0 ||
					u.SourcePrefix != u.SourcePrefix.Masked() || u.SourcePrefix.Addr().BitLen() != bits) {
					t.Fatalf("invalid Update source: %+v", u)
				}
			case TLVAckReq:
				_, _ = DecodeAckReq(tlv.Body)
			case TLVAck:
				_, _ = DecodeAck(tlv.Body)
			case TLVRouteRequest:
				r, err := DecodeRouteRequest(tlv.Body)
				if err != nil {
					if r != (RouteRequest{}) {
						t.Fatalf("failed Route Request returned %+v", r)
					}
				} else if r.AE != AEWildcard {
					checkPacketRequest(t, r.Prefix, r.SourcePrefix)
				}
			case TLVSeqnoRequest:
				r, err := DecodeSeqnoRequest(tlv.Body)
				if err != nil {
					if r != (SeqnoRequest{}) {
						t.Fatalf("failed Seqno Request returned %+v", r)
					}
				} else {
					checkPacketRequest(t, r.Prefix, r.SourcePrefix)
				}
			}
		}
		if wantState != decodedState {
			t.Fatalf("final parser state: want %+v, got %+v", wantState, decodedState)
		}
	})
}

func checkPacketRequest(t *testing.T, dest, source netip.Prefix) {
	t.Helper()
	if !dest.IsValid() || dest != dest.Masked() {
		t.Fatalf("invalid request destination: %v", dest)
	}
	if source.IsValid() && (source.Bits() == 0 || source != source.Masked() || source.Addr().Is4() != dest.Addr().Is4()) {
		t.Fatalf("invalid request source %v for %v", source, dest)
	}
}

func malformedUpdateSubTLVs(body []byte, u Update) bool {
	if len(body) < 10 {
		return true
	}
	prefixBytes := prefixByteLen(u.Plen) - int(body[3])
	if u.AE == AEIPv6LinkLocal {
		prefixBytes -= min(prefixByteLen(u.Plen), 8)
	}
	start := 10 + prefixBytes
	if prefixBytes < 0 || start > len(body) {
		return true
	}
	for offset := start; offset < len(body); {
		if body[offset] == byte(TLVPad1) {
			offset++
			continue
		}
		if offset+2 > len(body) || offset+2+int(body[offset+1]) > len(body) {
			return true
		}
		offset += 2 + int(body[offset+1])
	}
	return false
}

func packetNextHop(body []byte) (addr []byte, ae uint8, after int, valid bool) {
	if len(body) < 2 {
		return nil, 0, 0, false
	}
	ae = body[0]
	size := 0
	switch ae {
	case AEIPv4:
		size = 4
	case AEIPv6:
		size = 16
	case AEIPv6LinkLocal:
		size = 8
	default:
		return nil, 0, 0, false
	}
	after = 2 + size
	if len(body) < after {
		return nil, 0, 0, false
	}
	if ae == AEIPv6LinkLocal {
		addr = make([]byte, 16)
		addr[0], addr[1] = 0xfe, 0x80
		copy(addr[8:], body[2:after])
	} else {
		addr = body[2:after]
	}
	return addr, ae, after, true
}

func packetOptionalIgnored(body []byte) bool {
	for len(body) > 0 {
		if body[0] == byte(TLVPad1) {
			body = body[1:]
			continue
		}
		if len(body) < 2 || 2+int(body[1]) > len(body) || body[0] >= 128 {
			return true
		}
		body = body[2+int(body[1]):]
	}
	return false
}
