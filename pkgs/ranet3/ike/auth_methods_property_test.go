// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package ike

import (
	"bytes"
	"slices"
	"testing"

	"hegel.dev/go/hegel"

	"ranet3.com/pkgs/ranet3/internal/pbt"
	"ranet3.com/pkgs/ranet3/trust"
)

// announcement is one announcement of a list as the model has it, its octets and what they say
// algorithm is zero where this end knows no algorithm by them, and linked tells a nonzero Cert Link
type announcement struct {
	octets    []byte
	algorithm trust.DeviceAlgorithm
	linked    bool
}

// knownIdentifiers are the AlgorithmIdentifiers of TestRFC9593AnnouncementVectors, by the algorithm each names
var knownIdentifiers = []struct {
	algorithm trust.DeviceAlgorithm
	octets    []byte
}{
	{trust.Ed25519, []byte{0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70}},
	{trust.MLDSA44, []byte{0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11}},
	{trust.MLDSA65, []byte{0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12}},
	{trust.MLDSA87, []byte{0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13}},
}

// announced is the announcement of method and what follows it, its Length counting itself and the method
func announced(method int, rest ...byte) []byte {
	return append([]byte{byte(2 + len(rest)), byte(method)}, rest...)
}

// drawAnnouncement draws an announcement of one of this end's algorithms, linked or not, as often as one this end must pass over
func drawAnnouncement(tc hegel.TestCase) announcement {
	draw := func(lo, hi int) int { return hegel.Draw(tc, pbt.Spanning(lo, hi)) }
	known := knownIdentifiers[draw(0, len(knownIdentifiers)-1)]
	// a method other than Digital Signature, 14
	other := draw(0, 254)
	if other >= 14 {
		other++
	}
	switch draw(0, 8) {
	case 0, 1, 2:
		return announcement{octets: announced(14, append([]byte{0}, known.octets...)...), algorithm: known.algorithm}
	case 3, 4:
		return announcement{octets: announced(14, append([]byte{byte(draw(1, 255))}, known.octets...)...), algorithm: known.algorithm, linked: true}
	case 5:
		// the two shapes of RFC 9593 sections 3.2.1 and 3.2.2, of any method
		return announcement{octets: announced(draw(0, 255), make([]byte, draw(0, 1))...)}
	case 6:
		return announcement{octets: announced(other, append([]byte{0}, known.octets...)...)}
	case 7:
		unknown := slices.Clone(known.octets)
		unknown[len(unknown)-1] ^= 0x40
		return announcement{octets: announced(14, append([]byte{0}, unknown...)...)}
	default:
		// one of this end's identifiers with octets after it, up to the 255 a Length counts
		return announcement{octets: announced(14, slices.Concat([]byte{0}, known.octets, make([]byte, draw(1, 252-len(known.octets))))...)}
	}
}

// reading gives each algorithm list announces to this end once, in the order first announced, and nil where list holds no announcement
// where a CERTREQ named the trust anchors, an announcement linked to one is passed over, since this end presents no certificate
func reading(list []announcement, certificates bool) []trust.DeviceAlgorithm {
	if len(list) == 0 {
		return nil
	}
	said := []trust.DeviceAlgorithm{}
	for _, one := range list {
		if one.algorithm != 0 && !(one.linked && certificates) && !slices.Contains(said, one.algorithm) {
			said = append(said, one.algorithm)
		}
	}
	return said
}

func sameReading(got, want []trust.DeviceAlgorithm) bool {
	return (got == nil) == (want == nil) && slices.Equal(got, want)
}

// a message's SUPPORTED_AUTH_METHODS notifications read as one ordered list of what the model put in them, whatever their Protocol ID and whatever lies between them
// with one notification cut short, the message reads as the announcements left where the cut falls between two of them, and as no announcement where it falls in one
// RFC 9593 section 3.1: "If multiple SUPPORTED_AUTH_METHODS notifications are included in a message, all their announcements form a single ordered list, unless overridden by other extension (see Section 4)."
// section 3.2: "Implementations MUST ignore announcements whose semantics they don't understand."
func TestAnnouncementsReadAsTheModelWroteThem(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		draw := func(lo, hi int) int { return hegel.Draw(ht, pbt.Spanning(lo, hi)) }
		certificates := draw(0, 1) == 1
		lists := make([][]announcement, draw(1, 3))
		for i := range lists {
			for range draw(0, 5) {
				lists[i] = append(lists[i], drawAnnouncement(ht))
			}
		}
		protocol := byte(draw(0, 3))
		// message is the payloads of lists, the notification at cut holding its first octets alone
		message := func(cut, octets int) []RawPayload {
			var payloads []RawPayload
			for i, list := range lists {
				var data []byte
				for _, one := range list {
					data = append(data, one.octets...)
				}
				notification := rfc9593Notify(data...)
				notification.Body[0] = protocol
				if i == cut {
					notification.Body = notification.Body[:octets]
				}
				payloads = append(payloads, RawPayload{Type: PayloadN, Body: EncodeNotify(Notify{Type: N_INITIAL_CONTACT})}, notification)
			}
			return payloads
		}
		if got, want := announcedMethods(message(-1, 0), certificates), reading(slices.Concat(lists...), certificates); !sameReading(got, want) {
			ht.Fatalf("the message %x read as %v, want %v", encodePayloadChain(message(-1, 0)), got, want)
		}

		at := draw(0, len(lists)-1)
		size := 4
		for _, one := range lists[at] {
			size += len(one.octets)
		}
		octets := draw(0, size-1)
		// left is the announcements before the cut, and whole tells whether the cut falls between two of them
		// a notification cut within its own four octets names no type, and is none
		var left []announcement
		end := 4
		for _, one := range lists[at] {
			if end+len(one.octets) > octets {
				break
			}
			left, end = append(left, one), end+len(one.octets)
		}
		whole := octets <= 4 || end == octets
		want := []trust.DeviceAlgorithm(nil)
		if whole {
			rest := slices.Clone(lists)
			rest[at] = left
			want = reading(slices.Concat(rest...), certificates)
		}
		if got := announcedMethods(message(at, octets), certificates); !sameReading(got, want) {
			ht.Fatalf("the message %x, its notification %d cut to %d octets of %d, read as %v, want %v", encodePayloadChain(message(at, octets)), at, octets, size, got, want)
		}
	})
}

// the notification this end writes for an order holds an unlinked announcement of each algorithm in it, which the reader gives back in that order, each once
func TestAnnouncedOrderRoundTrips(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		var order []trust.DeviceAlgorithm
		var list []announcement
		var data []byte
		for range hegel.Draw(ht, pbt.Spanning(0, 8)) {
			known := knownIdentifiers[hegel.Draw(ht, pbt.Spanning(0, len(knownIdentifiers)-1))]
			one := announcement{octets: announced(14, append([]byte{0}, known.octets...)...), algorithm: known.algorithm}
			order, list, data = append(order, known.algorithm), append(list, one), append(data, one.octets...)
		}
		payload := authMethods(order)
		if want := rfc9593Notify(data...); payload.Type != want.Type || !bytes.Equal(payload.Body, want.Body) {
			ht.Fatalf("the order %v is written %x, want %x", order, payload.Body, want.Body)
		}
		for _, certificates := range []bool{false, true} {
			if got, want := announcedMethods([]RawPayload{payload}, certificates), reading(list, certificates); !sameReading(got, want) {
				ht.Fatalf("the order %v came back as %v, want %v", order, got, want)
			}
		}
	})
}
