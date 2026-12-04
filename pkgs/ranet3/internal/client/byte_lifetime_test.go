// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"errors"
	"testing"

	"ranet3.com/pkgs/ranet3/esp"
)

func TestTunnelByteLifetimeAsksOnceAndRefusesAfterHardLimit(t *testing.T) {
	child := tunnelChild(1)
	child.ByteLimit = 72
	var sess handlerSession
	tun, err := sessionTunnel(&sess, child, esp.DefaultReplayWindow, func(error) {})
	if err != nil {
		t.Fatal(err)
	}
	tun.launchAsk = func(ask func()) { ask() }
	for i := range 2 {
		seal, err := tun.reserve(1)
		if err != nil {
			t.Fatal(err)
		}
		packets, err := seal([][]byte{nil}, []byte{esp.NextHeaderIPv4}, nil)
		if err != nil || len(packets) != 1 || len(packets[0]) != 36 {
			t.Fatalf("packet %d: %d ciphertexts, %v", i, len(packets), err)
		}
		if sess.asked != i {
			t.Fatalf("after packet %d, rekey requests = %d, want %d", i, sess.asked, i)
		}
	}
	if _, err := tun.reserve(1); !errors.Is(err, esp.ErrByteLimit) {
		t.Fatalf("reserve past byte lifetime: %v", err)
	}
	if sess.asked != 1 || len(sess.spent) != 1 || sess.spent[0] != child.LocalSPI || len(sess.failed) != 0 {
		t.Fatalf("byte limit requested %d rekeys, reported spent %v and failures %v", sess.asked, sess.spent, sess.failed)
	}
}

func TestInboundAndOutboundByteLimitsShareOneRekeyRequest(t *testing.T) {
	child := tunnelChild(1)
	child.ByteLimit = 72
	var sess handlerSession
	tun, err := sessionTunnel(&sess, child, esp.DefaultReplayWindow, func(error) {})
	if err != nil {
		t.Fatal(err)
	}
	tun.launchAsk = func(ask func()) { ask() }
	sender := remoteSA(t, child)
	in := tun.sas.Load().inbound[child.LocalSPI]
	for range 2 {
		packet, err := sender.Seal(nil, esp.NextHeaderIPv4)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := in.Open(packet); err != nil {
			t.Fatal(err)
		}
	}
	if sess.asked != 1 {
		t.Fatalf("inbound byte lifetime requested %d rekeys, want one", sess.asked)
	}
	tun.askedAt.Store(-int64(rekeyAskInterval))
	for range 2 {
		seal, err := tun.reserve(1)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := seal([][]byte{nil}, []byte{esp.NextHeaderIPv4}, nil); err != nil {
			t.Fatal(err)
		}
	}
	if sess.asked != 2 {
		t.Fatalf("both directions requested %d rekeys after refusal, want two", sess.asked)
	}
}

func TestTunnelByteLifetimeRetriesRefusedAsk(t *testing.T) {
	child := tunnelChild(1)
	child.ByteLimit = 720
	sess := &handlerSession{rekeyResults: []error{errSessionRekeyRefused, nil}}
	tun, err := sessionTunnel(sess, child, esp.DefaultReplayWindow, func(error) {})
	if err != nil {
		t.Fatal(err)
	}
	tun.launchAsk = func(ask func()) { ask() }
	send := func() {
		t.Helper()
		seal, err := tun.reserve(1)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := seal([][]byte{nil}, []byte{esp.NextHeaderIPv4}, nil); err != nil {
			t.Fatal(err)
		}
	}
	for range 18 {
		send()
	}
	if sess.asked != 1 {
		t.Fatalf("soft lifetime requested %d rekeys, want one refused attempt", sess.asked)
	}
	tun.askedAt.Store(-int64(rekeyAskInterval))
	send()
	if sess.asked != 2 {
		t.Fatalf("next counted packet requested %d rekeys, want a second attempt", sess.asked)
	}
	tun.askedAt.Store(-int64(rekeyAskInterval))
	send()
	if sess.asked != 2 {
		t.Fatalf("successful request was repeated %d times, want two attempts", sess.asked)
	}
}

func TestTunnelByteLifetimeRetriesAfterSessionHold(t *testing.T) {
	child := tunnelChild(1)
	child.ByteLimit = 720
	sess := &handlerSession{rekeySkips: 1, rekeyResults: []error{nil}}
	var refused []error
	tun, err := sessionTunnel(sess, child, esp.DefaultReplayWindow, func(err error) { refused = append(refused, err) })
	if err != nil {
		t.Fatal(err)
	}
	tun.launchAsk = func(ask func()) { ask() }
	send := func() {
		t.Helper()
		seal, err := tun.reserve(1)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := seal([][]byte{nil}, []byte{esp.NextHeaderIPv4}, nil); err != nil {
			t.Fatal(err)
		}
	}
	for range 18 {
		send()
	}
	if sess.asked != 1 || len(refused) != 0 {
		t.Fatalf("held retry caused %d asks and refusals %v, want one skipped ask", sess.asked, refused)
	}
	tun.askedAt.Store(-int64(rekeyAskInterval))
	send()
	if sess.asked != 2 || len(refused) != 0 {
		t.Fatalf("packet after hold requested %d rekeys and refusals %v, want one new ask", sess.asked, refused)
	}
	tun.askedAt.Store(-int64(rekeyAskInterval))
	send()
	if sess.asked != 2 {
		t.Fatalf("accepted request repeated %d times, want two asks", sess.asked)
	}
}

func TestTunnelByteLifetimeRetriesAfterHeldReplacementCancelled(t *testing.T) {
	child, next := tunnelChild(1), tunnelChild(2)
	child.ByteLimit = 720
	var sess handlerSession
	tun, err := sessionTunnel(&sess, child, esp.DefaultReplayWindow, func(error) {})
	if err != nil {
		t.Fatal(err)
	}
	tun.launchAsk = func(ask func()) { ask() }
	sender := remoteSA(t, child)
	in := tun.sas.Load().inbound[child.LocalSPI]
	if err := tun.hold(next); err != nil {
		t.Fatal(err)
	}
	for range 18 {
		packet, err := sender.Seal(nil, esp.NextHeaderIPv4)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := in.Open(packet); err != nil {
			t.Fatal(err)
		}
	}
	if sess.asked != 0 {
		t.Fatalf("held replacement caused %d rekey requests", sess.asked)
	}
	if !tun.cancel(next.LocalSPI) {
		t.Fatal("held replacement was not cancelled")
	}
	packet, err := sender.Seal(nil, esp.NextHeaderIPv4)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := in.Open(packet); err != nil {
		t.Fatal(err)
	}
	if sess.asked != 1 {
		t.Fatalf("packet after cancellation requested %d rekeys, want one", sess.asked)
	}
}
