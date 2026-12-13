// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package transport_test

import (
	"errors"
	"net/netip"
	"slices"
	"syscall"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/transport"
)

// senderWait is how long a test waits for the sender to finish with a packet
const senderWait = 10 * time.Second

// namedEndpoint is an endpoint with an address and no hub behind it
type namedEndpoint struct {
	transport.Endpoint
	addr netip.AddrPort
}

func (e namedEndpoint) String() string           { return e.addr.String() }
func (e namedEndpoint) AddrPort() netip.AddrPort { return e.addr }

// a transmit longer than one send of the mux loses its first packet to the path's MTU, carries the small ones behind it and then fails with one of the 2 datagrams of its second send gone
// that one is no leading packet of the transmit, so the first packet is told its loss, where a Babel retraction told it went would never go again
func TestPartialSendPastAReportLeavesTheRefusedPacketFailed(t *testing.T) {
	to := namedEndpoint{addr: netip.MustParseAddrPort("198.51.100.5:4500")}
	report := &transport.PathMTUError{Endpoint: to, MTU: 1280}
	mux, sends := transport.AnsweringMux(t, to, report, &transport.SendFailure{Sent: 1, Err: syscall.ENETUNREACH})
	// the packets of other reservations that fill the transmit past the mux's first send
	behind := make([][]byte, transport.SendBatch+1)
	for i := range behind {
		behind[i] = make([]byte, 64)
	}
	peer := netstack.NewPeer("peer", func(int) (netstack.BatchSealer, error) {
		return func(raw [][]byte, _ []byte, out [][]byte) ([][]byte, error) { return append(out[:0], raw...), nil }, nil
	}, func(sealed [][]byte) error { return mux.SendESPBatch(slices.Concat(sealed, behind)) }, nil)
	t.Cleanup(peer.Close)
	place, err := peer.ReserveRawOrDrop(make([]byte, report.Largest()+1), 41)
	if err != nil {
		t.Fatal(err)
	}
	failed, done := make(chan error, 1), make(chan error, 1)
	place.OnFailure(func(err error) { failed <- err })
	place.OnResult(func(err error) { done <- err })
	if err := place.Send(); err != nil {
		t.Fatal(err)
	}
	select {
	case err = <-done:
	case <-time.After(senderWait):
		t.Fatal("the sender never finished with the packet")
	}
	if got, want := sends(), []int{transport.SendBatch, 2}; !slices.Equal(got, want) {
		t.Fatalf("the transmit went in sends of %v datagrams, want %v", got, want)
	}
	if !errors.Is(err, syscall.ENETUNREACH) || len(failed) != 1 {
		t.Errorf("the refused packet was told %v and its failure ran %d times, want the transmit's failure told once", err, len(failed))
	}
	if lost := peer.SendFailed(); lost != 1 {
		t.Errorf("the peer counts %d packets lost in the transport, want the refused one", lost)
	}
}
