// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/internal/bubble"
)

// RFC 7296 section 2.23: "In the case of a mismatching NAT_DETECTION_DESTINATION_IP hash, it means that the system receiving the NAT_DETECTION_DESTINATION_IP payload is behind a NAT"
// a hash of the SPIs and the address and port the message arrived at says no NAT, another hash says behind, and a message without one, or whose arrival the transport does not tell, says nothing
func TestNATOfTheDestinationHash(t *testing.T) {
	const spiI, spiR = 0x0102030405060708, 0x1112131415161718
	local := netip.MustParseAddrPort("192.0.2.33:13000")
	hash := func(spiR uint64, at netip.AddrPort) RawPayload {
		data := natDetectionHash(spiI, spiR, net.IP(at.Addr().AsSlice()), at.Port())
		return RawPayload{Type: PayloadN, Body: EncodeNotify(Notify{Type: N_NAT_DETECTION_DESTINATION_IP, Data: data})}
	}
	source := RawPayload{Type: PayloadN, Body: EncodeNotify(Notify{Type: N_NAT_DETECTION_SOURCE_IP, Data: make([]byte, 20)})}
	for name, test := range map[string]struct {
		payloads []RawPayload
		at       netip.AddrPort
		want     NAT
	}{
		"hash of where it arrived":            {[]RawPayload{source, hash(spiR, local)}, local, NATNone},
		"hash of another port":                {[]RawPayload{hash(spiR, netip.AddrPortFrom(local.Addr(), 4500))}, local, NATBehind},
		"hash of another address":             {[]RawPayload{hash(spiR, netip.MustParseAddrPort("203.0.113.9:13000"))}, local, NATBehind},
		"hash under another responder SPI":    {[]RawPayload{hash(0, local)}, local, NATBehind},
		"no destination hash":                 {[]RawPayload{source}, local, NATUnknown},
		"arrival the transport does not tell": {[]RawPayload{hash(spiR, local)}, netip.AddrPort{}, NATUnknown},
	} {
		t.Run(name, func(t *testing.T) {
			if got := natOf(test.payloads, spiI, spiR, test.at); got != test.want {
				t.Errorf("natOf is %s, want %s", got, test.want)
			}
		})
	}
}

// each end uses the NAT_DETECTION_DESTINATION_IP it receives to check whether it is behind a NAT
// each finds NATNone on a direct path and NATBehind when a relay rewrites both ends' addresses
func TestHandshakeFindsWhetherThisEndIsBehindNAT(t *testing.T) {
	for _, relayed := range []bool{false, true} {
		name := map[bool]string{false: "directly", true: "through a relay"}[relayed]
		t.Run(name, bubble.Run(func(t *testing.T) {
			h := newResponderHarness(t, nil)
			cfg := h.peerConfig()
			if relayed {
				cfg.RemotePort = relay(t, h.remotePort, func(bool, *Header, []byte) bool { return true })
			}
			ctx, cancel := context.WithTimeout(context.Background(), answerBudget)
			defer cancel()
			initiator, err := InitiateContext(ctx, cfg)
			if err != nil {
				t.Fatalf("the dial ended with %v", err)
			}
			t.Cleanup(func() { initiator.Mux().Close() })
			var responder *Session
			select {
			case responder = <-h.sessions:
				<-h.identities
			case <-time.After(answerBudget):
				t.Fatal("the responder handed over no session")
			}
			t.Cleanup(func() { responder.Mux().Close() })
			want := map[bool]NAT{false: NATNone, true: NATBehind}[relayed]
			if got := initiator.NAT(); got != want {
				t.Errorf("the initiator finds NAT %s, want %s", got, want)
			}
			if got := responder.NAT(); got != want {
				t.Errorf("the responder finds NAT %s, want %s", got, want)
			}
		}))
	}
}
