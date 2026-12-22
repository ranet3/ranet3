// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package ike

import (
	"bytes"
	"errors"
	"net"
	"syscall"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/internal/netnstest"
	"ranet3.com/pkgs/ranet3/internal/underlay"
	"ranet3.com/pkgs/ranet3/transport"
)

const nativeRetryTimeout = 100 * time.Millisecond

func TestMain(m *testing.M) { netnstest.Main(m) }

func TestKernelSendErrorRetriesIntermediate(t *testing.T) {
	netnstest.RunIsolated(t, func(t *testing.T) {
		peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer peer.Close()
		if err := peer.SetDeadline(time.Now().Add(requestTimeout)); err != nil {
			t.Fatal(err)
		}
		hub, err := transport.NewHub(0, transport.Runtime{Prepare: underlay.Unchanged})
		if err != nil {
			t.Fatal(err)
		}
		defer hub.Close()
		port := peer.LocalAddr().(*net.UDPAddr).Port
		mux, err := hub.NewMux(net.IPv4(192, 0, 2, 1), port)
		if err != nil {
			t.Fatal(err)
		}
		defer mux.Close()
		loopback, err := hub.NewMux(net.IPv4(127, 0, 0, 1), port)
		if err != nil {
			t.Fatal(err)
		}
		defer loopback.Close()

		header := Header{SPIInitiator: randUint64Nonzero(), SPIResponder: randUint64Nonzero(), ExchangeType: IKE_INTERMEDIATE, Flags: FlagInitiator, MessageID: 1}
		request := encodeTestMessage(t, header, nil)
		header.Flags = FlagResponse
		answer := encodeTestMessage(t, header, nil)
		received := make(chan error, 1)
		go func() {
			buf := make([]byte, 2048)
			n, from, err := peer.ReadFromUDP(buf)
			if err != nil {
				received <- err
				return
			}
			if !bytes.Equal(buf[:n], withNonESPMarker(request)) {
				received <- errors.New("the retried request changed")
				return
			}
			_, err = peer.WriteToUDP(withNonESPMarker(answer), from)
			received <- err
		}()

		sends := 0
		raw, _, err := sendRecvWithin(mux, nil, &transmission{datagrams: [][]byte{request}}, 2, nativeRetryTimeout,
			func(*transmission) (bool, error) {
				sends++
				if sends == 2 {
					mux.AdoptEndpoint(loopback.Endpoint())
				}
				err := mux.SendIKE(request)
				if sends == 1 && !errors.Is(err, syscall.ENETUNREACH) {
					t.Errorf("the native send returned %v, want ENETUNREACH", err)
				}
				return false, err
			}, nil, nil)
		if got := <-received; got != nil {
			t.Fatalf("the peer did not answer the retried request: %v", got)
		}
		if err != nil || sends != 2 || !bytes.Equal(raw, answer) {
			t.Fatalf("native retry returned %v after %d sends with answer %x, want the response at Message ID 1", err, sends, raw)
		}
	})
}
