// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"bytes"
	"slices"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/bubble"
	"ranet3.com/pkgs/ranet3/trust"
)

// the notification headers and announcements below are octets written by hand, in the layouts of RFC 9593 section 3.2's figures 5 to 7
// each AlgorithmIdentifier is a SEQUENCE holding the OBJECT IDENTIFIER alone: id-Ed25519 1.3.101.112 of RFC 8410 section 3, and id-ml-dsa-44, 65 and 87, 2.16.840.1.101.3.4.3.17, 18 and 19, of draft-ietf-ipsecme-ikev2-pqc-auth-12 Appendix B, with the parameters absent as RFC 9881 section 2 requires
// the ML-DSA OID's content octets are 0x60 for 2.16 (2*40+16), 0x86 0x48 for 840 in base 128, then 0x01 0x65 0x03 0x04 0x03 and 0x11, 0x12 or 0x13, nine octets under the tag and length 06 09 within 30 0b, and the blob of 16 octets counts its length, method and Cert Link octets with those 13
func rfc9593Notify(data ...byte) RawPayload {
	return RawPayload{Type: PayloadN, Body: append([]byte{0x00, 0x00, 0x40, 0x3b}, data...)}
}

func TestRFC9593AnnouncementVectors(t *testing.T) {
	ed := rfc9593Notify(0x0a, 0x0e, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70)
	ml44 := rfc9593Notify(0x10, 0x0e, 0x00, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11)
	ml := rfc9593Notify(0x10, 0x0e, 0x00, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12)
	ml87 := rfc9593Notify(0x10, 0x0e, 0x00, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13)
	for _, tc := range []struct {
		name      string
		algorithm trust.DeviceAlgorithm
		want      RawPayload
	}{
		{"ed25519 wire", trust.Ed25519, ed},
		{"mldsa44 wire", trust.MLDSA44, ml44},
		{"mldsa65 wire", trust.MLDSA65, ml},
		{"mldsa87 wire", trust.MLDSA87, ml87},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := authMethods([]trust.DeviceAlgorithm{tc.algorithm}); !slices.Equal(got.Body, tc.want.Body) {
				t.Errorf("notify = %x, want %x", got.Body, tc.want.Body)
			}
		})
	}
	// a blob of 255 octets, the most its Length field counts, of method 14 and an AlgorithmIdentifier this end does not know
	longest := append([]byte{0xff, 0x0e, 0x00}, bytes.Repeat([]byte{0x30}, 252)...)
	for _, tc := range []struct {
		name         string
		payloads     []RawPayload
		certificates bool
		want         []trust.DeviceAlgorithm
	}{
		{"ed25519 received", []RawPayload{ed}, false, []trust.DeviceAlgorithm{trust.Ed25519}},
		{"mldsa44 received", []RawPayload{ml44}, false, []trust.DeviceAlgorithm{trust.MLDSA44}},
		{"mldsa65 received", []RawPayload{ml}, false, []trust.DeviceAlgorithm{trust.MLDSA65}},
		{"mldsa87 received", []RawPayload{ml87}, false, []trust.DeviceAlgorithm{trust.MLDSA87}},
		{"two octets", []RawPayload{rfc9593Notify(0x02, 0x02)}, false, []trust.DeviceAlgorithm{}},
		{"three octets", []RawPayload{rfc9593Notify(0x03, 0x09, 0x07)}, false, []trust.DeviceAlgorithm{}},
		{"two three unknown then ours", []RawPayload{rfc9593Notify(0x02, 0x02, 0x03, 0x09, 0x07, 0x04, 0x63, 0x00, 0x7f, 0x0a, 0x0e, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70)}, false, []trust.DeviceAlgorithm{trust.Ed25519}},
		{"method 14 in two octets then ours", []RawPayload{rfc9593Notify(append([]byte{0x02, 0x0e}, ed.Body[4:]...)...)}, false, []trust.DeviceAlgorithm{trust.Ed25519}},
		{"method 14 in three octets then ours", []RawPayload{rfc9593Notify(append([]byte{0x03, 0x0e, 0x00}, ed.Body[4:]...)...)}, false, []trust.DeviceAlgorithm{trust.Ed25519}},
		{"255 octets then ours", []RawPayload{rfc9593Notify(append(longest, ed.Body[4:]...)...)}, false, []trust.DeviceAlgorithm{trust.Ed25519}},
		{"nonzero cert link without certreq", []RawPayload{rfc9593Notify(0x0a, 0x0e, 0x07, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70)}, false, []trust.DeviceAlgorithm{trust.Ed25519}},
		{"nonzero cert link with certreq", []RawPayload{rfc9593Notify(0x0a, 0x0e, 0x07, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70)}, true, []trust.DeviceAlgorithm{}},
		{"zero cert link with certreq", []RawPayload{ml, ed}, true, []trust.DeviceAlgorithm{trust.MLDSA65, trust.Ed25519}},
		{"two notifications ordered", []RawPayload{ml, ed}, false, []trust.DeviceAlgorithm{trust.MLDSA65, trust.Ed25519}},
		{"each algorithm once", []RawPayload{ml, ed, ml, rfc9593Notify(append(slices.Clone(ed.Body[4:]), ml.Body[4:]...)...)}, false, []trust.DeviceAlgorithm{trust.MLDSA65, trust.Ed25519}},
		{"empty before methods", []RawPayload{rfc9593Notify(), ed}, false, []trust.DeviceAlgorithm{trust.Ed25519}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := announcedMethods(tc.payloads, tc.certificates)
			if got == nil || !slices.Equal(got, tc.want) {
				t.Errorf("announcement = %v, want non-nil %v", got, tc.want)
			}
		})
	}
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"zero length", []byte{0x00, 0x01, 0x30}},
		{"one length", []byte{0x01, 0x01, 0x30}},
		{"past data", []byte{0x05, 0x01, 0x30}},
		{"invalid after valid", []byte{0x0a, 0x0e, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x00, 0x01, 0x30}},
		// a Length one short of the blob leaves its last octet, 0x70, to read as a Length past the data
		{"one octet short", []byte{0x09, 0x0e, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := announcedMethods([]RawPayload{rfc9593Notify(tc.data...)}, false); got != nil {
				t.Errorf("malformed length %x accepted as %v", tc.data, got)
			}
		})
	}
	// the notification without data defers the list, and says nothing of it
	for name, payloads := range map[string][]RawPayload{
		"empty":       {rfc9593Notify()},
		"empty twice": {rfc9593Notify(), rfc9593Notify()},
		"absent":      nil,
	} {
		t.Run(name, func(t *testing.T) {
			if got := announcedMethods(payloads, false); got != nil {
				t.Errorf("announcement = %v, want nil", got)
			}
		})
	}
}

// a dial whose responder deferred its list and never sent it signs as it does where the responder announces nothing, and the session forms
// this end starts no IKE_INTERMEDIATE exchange for the list alone, which RFC 9593 section 3.1 leaves to it: "Otherwise, the initiator MAY start the IKE_INTERMEDIATE exchange for this sole purpose by sending an empty IKE_INTERMEDIATE request."
// section 3.1 of the notification: "Note that sending the SUPPORTED_AUTH_METHODS notification and using information obtained from it are optional for both the initiator and the responder."
func TestDialTakesADeferralWithoutItsListAsNoAnnouncement(t *testing.T) {
	for name, additional := range map[string]bool{
		"no IKE_INTERMEDIATE exchange":                false,
		"an IKE_INTERMEDIATE answer without the list": true,
	} {
		t.Run(name, bubble.Run(func(t *testing.T) {
			lists, transforms, mid := classicalLists, modelBase, uint32(1)
			if additional {
				lists.kex, transforms, mid = []kexEntry{entry768}, slices.Concat(modelBase, addkeOf(TransADDKE1, ML_KEM_768)), 2
			}
			p := dialPlayedWith(t, lists, nil, func(cfg *PeerConfig) { cfg.pathMTU = noPathMTU })
			p.extra = []RawPayload{rfc9593Notify()}
			p.answerSAInit(1, transforms, additional)
			if additional {
				p.answerIntermediate(1, ML_KEM_768, nil)
			}
			p.answerAuth(mid, nil)
			session, err := p.ended()
			if err != nil {
				t.Fatalf("the dial ended with %v", err)
			}
			if local, remote := session.Auth(); local != trust.Ed25519 || remote != trust.Ed25519 {
				t.Errorf("the dial authenticated under %s and the responder under %s, want ed25519 for both", algorithmName(local), algorithmName(remote))
			}
		}))
	}
}
