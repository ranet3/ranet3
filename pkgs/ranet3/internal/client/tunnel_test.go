// SPDX-FileCopyrightText: 2026 Nick Cao
// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: MIT AND FSL-1.1-ALv2

package client

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/net/ipv4"

	"ranet3.com/pkgs/ranet3/esp"
	"ranet3.com/pkgs/ranet3/internal/bubble"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/internal/packet"
	"ranet3.com/pkgs/ranet3/transport"
)

func tunnelChild(id uint32) esp.ChildSA {
	in, out := make([]byte, 20), make([]byte, 20)
	binary.BigEndian.PutUint32(in, id)
	binary.BigEndian.PutUint32(out, id+100)
	return esp.ChildSA{EncrID: esp.ENCRAESGCM16, EncrKeyBits: 128, LocalSPI: 1000 + id, RemoteSPI: 2000 + id, InboundKey: in, OutboundKey: out}
}

func remoteSA(t testing.TB, child esp.ChildSA) *esp.OutboundSA {
	t.Helper()
	child.RemoteSPI, child.OutboundKey = child.LocalSPI, child.InboundKey
	sa, err := esp.NewOutbound(child)
	if err != nil {
		t.Fatal(err)
	}
	return sa
}

func sealTestPacket(t *testing.T, sa *esp.OutboundSA, id uint32) []byte {
	t.Helper()
	plain := make([]byte, 24)
	plain[0], plain[3] = 0x45, 24
	binary.BigEndian.PutUint32(plain[20:24], id)
	raw, err := sa.Seal(plain, esp.NextHeaderIPv4)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestTunnelRekeyPreservesInflightKeys(t *testing.T) {
	tunnel := &tunnel{replayWindow: 4096}
	old, next := tunnelChild(1), tunnelChild(2)
	if err := tunnel.install(old); err != nil {
		t.Fatal(err)
	}
	reserved, err := tunnel.reserve(1)
	if err != nil {
		t.Fatal(err)
	}
	remote := remoteSA(t, old)
	authenticated := tunnel.decryptBatch([][]byte{sealTestPacket(t, remote, 1)}, nil)
	if err := tunnel.install(next); err != nil {
		t.Fatal(err)
	}
	if err := tunnel.install(next); err == nil {
		t.Fatal("duplicate SPI installation overwrote its replay state")
	}
	// A range reserved before replacement stays bound to the old outbound SA.
	packets, err := reserved([][]byte{{1}}, []byte{esp.NextHeaderIPv4}, nil)
	if err != nil || binary.BigEndian.Uint32(packets[0][:4]) != old.RemoteSPI {
		t.Fatalf("reserved range lost its original SA: %v", err)
	}
	if err := tunnel.retire(old.LocalSPI); err != nil {
		t.Fatal(err)
	}
	esp.CommitBatch(authenticated)
	if _, _, err := authenticated[0].Plaintext(); err != nil {
		t.Fatalf("in-flight authenticated packet lost retired keys: %v", err)
	}
	for _, raw := range [][]byte{nil, {0, 1}, sealTestPacket(t, remote, 2)} {
		result := tunnel.decryptBatch([][]byte{raw}, nil)
		esp.CommitBatch(result)
		if _, _, err := result[0].Plaintext(); err == nil {
			t.Fatal("accepted truncated data or a retired SPI")
		}
	}
	// packets naming no SPI before and after one the replacement opens keep their places in the results
	result := tunnel.decryptBatch([][]byte{nil, sealTestPacket(t, remoteSA(t, next), 3), {0, 1}}, nil)
	esp.CommitBatch(result)
	if len(result) != 3 {
		t.Fatalf("a batch of 3 packets gave %d results", len(result))
	}
	for _, i := range []int{0, 2} {
		if _, _, err := result[i].Plaintext(); err == nil {
			t.Fatalf("the result in place %d opened, where the packet there names no SPI", i)
		}
	}
	if _, _, err := result[1].Plaintext(); err != nil {
		t.Fatalf("retiring old SA disturbed the replacement, or its result left second place: %v", err)
	}
	if err := tunnel.retire(next.LocalSPI); err != nil {
		t.Fatal(err)
	}
	if _, err := tunnel.reserve(1); err == nil {
		t.Fatal("reserved a sequence after the active Child SA was deleted")
	}
}

// heldTunnel is a tunnel sending on old, holding next, which a peer's rekey made, as its replacement
// skippedAskGap is less than rekeyAskInterval, the time between an ask a hold skipped and the ask made at a spent SA left in place by a cancel
const skippedAskGap = rekeyAskInterval / 3

func heldTunnel(t *testing.T) (tun *tunnel, old, next esp.ChildSA) {
	t.Helper()
	tun = &tunnel{replayWindow: 4096, started: time.Now()}
	tun.askedAt.Store(-int64(rekeyAskInterval))
	old, next = tunnelChild(1), tunnelChild(2)
	if err := tun.install(old); err != nil {
		t.Fatal(err)
	}
	if err := tun.hold(next); err != nil {
		t.Fatal(err)
	}
	return tun, old, next
}

// sendingOn is the SPI the next batch the tunnel reserves goes out under, 0 for a reservation refused
func sendingOn(t *testing.T, tun *tunnel) uint32 {
	t.Helper()
	reserved, err := tun.reserve(1)
	if err != nil {
		return 0
	}
	packets, err := reserved([][]byte{{1}}, []byte{esp.NextHeaderIPv4}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return binary.BigEndian.Uint32(packets[0][:4])
}

// opens reports whether each result of the batch opened
func opens(t *testing.T, tun *tunnel, packets ...[]byte) []bool {
	t.Helper()
	results := tun.decryptBatch(packets, nil)
	esp.CommitBatch(results)
	opened := make([]bool, len(results))
	for i := range results {
		_, _, err := results[i].Plaintext()
		opened[i] = err == nil
	}
	return opened
}

// RFC 7296 section 2.8: "When rekeying an SA, the responder continues to send traffic on the old SA until one of those events occurs."
// a Child SA held for a peer's rekey opens the peer's packets at once and takes the outbound SA on the first of them that authenticates, on the retirement of the SA it replaces or on that SA's spent sequence space, a held SA that goes leaves the outbound SA where it is, and a hold with no outbound SA left takes it at once
// a packet authenticated against a replacement since canceled moves nothing, and a batch reserved before a move goes out on the SA it reserved
func TestHeldReplacementTakesTheOutboundSA(t *testing.T) {
	t.Run("held", func(t *testing.T) {
		tun, old, _ := heldTunnel(t)
		if got := opens(t, tun, sealTestPacket(t, remoteSA(t, old), 1)); !got[0] {
			t.Fatal("the replaced SA does not open the peer's packets")
		}
		if got, current := sendingOn(t, tun), tun.sas.Load(); got != old.RemoteSPI || current.replacement == nil {
			t.Errorf("a held replacement sends on %08x with a replacement held %v, want the replaced SA's %08x and the replacement held", got, current.replacement != nil, old.RemoteSPI)
		}
	})
	t.Run("replaced SA before a failed run of the replacement", func(t *testing.T) {
		tun, old, next := heldTunnel(t)
		forged := sealTestPacket(t, remoteSA(t, next), 1)
		forged[len(forged)-1] ^= 1
		if got := opens(t, tun, sealTestPacket(t, remoteSA(t, old), 1), forged); !got[0] || got[1] {
			t.Fatalf("a batch of a good packet on the replaced SA and a forged one on the replacement opened %v, want the first alone", got)
		}
		if got := sendingOn(t, tun); got != old.RemoteSPI {
			t.Errorf("a packet that authenticated on the replaced SA moved the outbound SA to %08x, want %08x", got, old.RemoteSPI)
		}
	})
	t.Run("packet before cancel", func(t *testing.T) {
		tun, _, next := heldTunnel(t)
		if got := opens(t, tun, sealTestPacket(t, remoteSA(t, next), 1)); !got[0] {
			t.Fatal("the replacement does not open the peer's packet")
		}
		if tun.cancel(next.LocalSPI) {
			t.Error("a replacement a packet moved the outbound SA to was canceled")
		}
		if got := sendingOn(t, tun); got != next.RemoteSPI {
			t.Errorf("a refused cancel left the outbound SA on %08x, want %08x", got, next.RemoteSPI)
		}
	})
	t.Run("cancel before a stale packet", func(t *testing.T) {
		tun, old, next := heldTunnel(t)
		stale := tun.sas.Load().replacement
		if !tun.cancel(next.LocalSPI) {
			t.Fatal("the held replacement was not canceled")
		}
		if err := tun.hold(next); err != nil {
			t.Fatal(err)
		}
		tun.promote(stale)
		if got, current := sendingOn(t, tun), tun.sas.Load(); got != old.RemoteSPI || current.replacement == nil || current.replacement == stale {
			t.Errorf("a packet authenticated against the canceled replacement moved the outbound SA to %08x, want %08x with the later replacement still held", got, old.RemoteSPI)
		}
	})
	t.Run("reservation across a take", func(t *testing.T) {
		tun, old, next := heldTunnel(t)
		reserved, err := tun.reserve(1)
		if err != nil {
			t.Fatal(err)
		}
		tun.take(next.LocalSPI)
		packets, err := reserved([][]byte{{1}}, []byte{esp.NextHeaderIPv4}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := binary.BigEndian.Uint32(packets[0][:4]); got != old.RemoteSPI {
			t.Errorf("a batch reserved before the take went out under %08x, want the replaced SA's %08x", got, old.RemoteSPI)
		}
		if got := sendingOn(t, tun); got != next.RemoteSPI {
			t.Errorf("the next batch goes out under %08x, want the replacement's %08x", got, next.RemoteSPI)
		}
	})
	t.Run("packet", func(t *testing.T) {
		tun, old, next := heldTunnel(t)
		if got := opens(t, tun, sealTestPacket(t, remoteSA(t, old), 1), sealTestPacket(t, remoteSA(t, next), 1)); !got[0] || !got[1] {
			t.Fatalf("a batch across the rekey opened %v, want both", got)
		}
		if got := sendingOn(t, tun); got != next.RemoteSPI {
			t.Errorf("a packet opened on the replacement left the outbound SA on %08x, want %08x", got, next.RemoteSPI)
		}
	})
	t.Run("unauthenticated", func(t *testing.T) {
		tun, old, next := heldTunnel(t)
		forged := sealTestPacket(t, remoteSA(t, next), 1)
		forged[len(forged)-1] ^= 1
		if got := opens(t, tun, forged); got[0] {
			t.Fatal("a packet whose ICV does not verify opened")
		}
		if got := sendingOn(t, tun); got != old.RemoteSPI {
			t.Errorf("a packet that did not authenticate on the replacement moved the outbound SA to %08x, want %08x", got, old.RemoteSPI)
		}
	})
	t.Run("retire held", func(t *testing.T) {
		tun, old, next := heldTunnel(t)
		if err := tun.retire(next.LocalSPI); err != nil {
			t.Fatal(err)
		}
		if got, current := sendingOn(t, tun), tun.sas.Load(); got != old.RemoteSPI || current.replacement != nil {
			t.Errorf("retiring the held replacement left the outbound SA on %08x with a replacement held %v, want %08x and none", got, current.replacement != nil, old.RemoteSPI)
		}
		if got := opens(t, tun, sealTestPacket(t, remoteSA(t, next), 1)); got[0] {
			t.Error("the retired replacement still opens")
		}
	})
	t.Run("retire replaced", func(t *testing.T) {
		tun, old, next := heldTunnel(t)
		if err := tun.retire(old.LocalSPI); err != nil {
			t.Fatal(err)
		}
		if got := sendingOn(t, tun); got != next.RemoteSPI {
			t.Errorf("retiring the replaced SA left the outbound SA on %08x, want the replacement's %08x", got, next.RemoteSPI)
		}
	})
	t.Run("spent", func(t *testing.T) {
		tun, old, next := heldTunnel(t)
		var asks atomic.Int32
		tun.rekey = func() bool {
			asks.Add(1)
			return true
		}
		var told []uint32
		tun.spent = func(spi uint32, _ uint64) { told = append(told, spi) }
		for range 3 {
			if _, err := tun.reserve(1 << 30); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := tun.reserve(1<<30 - 1); err != nil {
			t.Fatal(err)
		}
		reserved, err := tun.reserve(1)
		if err != nil {
			t.Fatalf("the reservation that met the spent sequence space = %v, want it carried by the replacement", err)
		}
		packets, err := reserved([][]byte{{1}}, []byte{esp.NextHeaderIPv4}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := binary.BigEndian.Uint32(packets[0][:4]); got != next.RemoteSPI {
			t.Errorf("the batch that met the spent sequence space went out under %08x, want the replacement's %08x", got, next.RemoteSPI)
		}
		if got := sendingOn(t, tun); got != next.RemoteSPI {
			t.Errorf("a spent sequence space left the outbound SA on %08x, want the replacement's %08x", got, next.RemoteSPI)
		}
		if !slices.Equal(told, []uint32{old.LocalSPI}) || asks.Load() != 0 {
			t.Errorf("the spent sequence space told the session %08x and asked %d times for a rekey, want %08x and none", told, asks.Load(), old.LocalSPI)
		}
	})
	t.Run("cancel between a spent reservation and its promotion", bubble.Run(func(t *testing.T) {
		tun, old, next := heldTunnel(t)
		var asks atomic.Int32
		tun.rekey = func() bool {
			asks.Add(1)
			return true
		}
		var told []uint32
		tun.spent = func(spi uint32, _ uint64) { told = append(told, spi) }
		met := tun.sas.Load()
		for range 3 {
			if _, err := met.outbound.ReserveSequenceRange(1 << 30); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := met.outbound.ReserveSequenceRange(1 << 30); !errors.Is(err, esp.ErrSequenceExhausted) {
			t.Fatalf("a reservation past the replaced SA's sequence space = %v, want ErrSequenceExhausted", err)
		}
		if !tun.cancel(next.LocalSPI) {
			t.Fatal("the held replacement was not canceled")
		}
		if tun.moveOffSpent(met) {
			t.Error("a reservation that met the spent SA after the cancel reports another outbound SA")
		}
		synctest.Wait()
		if !slices.Equal(told, []uint32{old.LocalSPI}) || asks.Load() != 1 {
			t.Errorf("the spent SA left selected told the session %08x and asked %d times for a rekey, want %08x and once", told, asks.Load(), old.LocalSPI)
		}
	}))
	t.Run("ask skipped during the hold before a cancel", bubble.Run(func(t *testing.T) {
		tun, old, next := heldTunnel(t)
		var asks atomic.Int32
		tun.rekey = func() bool {
			asks.Add(1)
			return true
		}
		tun.spent = func(uint32, uint64) {}
		// an ask past the sequence mark while the replacement waits
		if tun.requestRekey(tun.sas.Load().outbound, nil) {
			t.Error("an ask while the replacement waits reported a rekey started")
		}
		synctest.Wait()
		time.Sleep(skippedAskGap)
		met := tun.sas.Load()
		for range 4 {
			_, _ = met.outbound.ReserveSequenceRange(1 << 30)
		}
		if !tun.cancel(next.LocalSPI) {
			t.Fatal("the held replacement was not canceled")
		}
		tun.moveOffSpent(met)
		synctest.Wait()
		if got := asks.Load(); got != 1 {
			t.Errorf("the spent SA %08x left selected %v after a skipped ask asked %d times for a rekey, want once", old.LocalSPI, skippedAskGap, got)
		}
	}))
	t.Run("nothing to keep", func(t *testing.T) {
		tun := &tunnel{replayWindow: 4096}
		old, next := tunnelChild(1), tunnelChild(2)
		if err := tun.install(old); err != nil {
			t.Fatal(err)
		}
		if err := tun.retire(old.LocalSPI); err != nil {
			t.Fatal(err)
		}
		if err := tun.hold(next); err != nil {
			t.Fatal(err)
		}
		if got := sendingOn(t, tun); got != next.RemoteSPI {
			t.Errorf("a hold with no outbound SA left sends on %08x, want %08x", got, next.RemoteSPI)
		}
	})
	t.Run("cancel", func(t *testing.T) {
		tun, old, next := heldTunnel(t)
		if !tun.cancel(next.LocalSPI) {
			t.Fatal("the held replacement was not canceled")
		}
		if got := sendingOn(t, tun); got != old.RemoteSPI {
			t.Errorf("canceling the replacement left the outbound SA on %08x, want %08x", got, old.RemoteSPI)
		}
		if got := opens(t, tun, sealTestPacket(t, remoteSA(t, next), 1)); got[0] {
			t.Error("the canceled replacement still opens")
		}
		if err := tun.hold(next); err != nil {
			t.Fatal(err)
		}
		tun.take(next.LocalSPI)
		if tun.cancel(next.LocalSPI) {
			t.Error("a replacement that took the outbound SA was canceled")
		}
		if got := sendingOn(t, tun); got != next.RemoteSPI {
			t.Errorf("a refused cancel left the outbound SA on %08x, want %08x", got, next.RemoteSPI)
		}
	})
	t.Run("take once", func(t *testing.T) {
		tun, old, next := heldTunnel(t)
		tun.take(old.LocalSPI)
		if got := sendingOn(t, tun); got != old.RemoteSPI {
			t.Errorf("taking an SPI no replacement waits under moved the outbound SA to %08x", got)
		}
		tun.take(next.LocalSPI)
		tun.take(next.LocalSPI)
		if got, current := sendingOn(t, tun), tun.sas.Load(); got != next.RemoteSPI || len(current.inbound) != 2 {
			t.Errorf("two takes send on %08x with %d inbound SAs, want %08x with both", got, len(current.inbound), next.RemoteSPI)
		}
	})
	t.Run("concurrent", func(t *testing.T) {
		tun, _, next := heldTunnel(t)
		peer := remoteSA(t, next)
		var workers sync.WaitGroup
		for id := range uint32(8) {
			raw := sealTestPacket(t, peer, id)
			workers.Go(func() { tun.decryptBatch([][]byte{raw}, nil) })
		}
		workers.Wait()
		if got, current := sendingOn(t, tun), tun.sas.Load(); got != next.RemoteSPI || current.replacement != nil || len(current.inbound) != 2 {
			t.Errorf("packets opened at once on the replacement send on %08x with %d inbound SAs, want %08x with both", got, len(current.inbound), next.RemoteSPI)
		}
	})
}

// handlerSession records what a session gets from sessionTunnel
type handlerSession struct {
	install, hold func(esp.ChildSA) error
	retire        func(uint32) error
	take          func(uint32)
	cancel        func(uint32) bool
	asked         int
	spent         []uint32
	spentSerials  []uint64
	failed        []error
	rekeyResults  []error
	rekeySkips    int
	// the inbound SA's report of the peer's last sequence number, kept apart from the outbound and byte reports in spent
	inSpent   []uint32
	inSerials []uint64
}

func (h *handlerSession) RekeyChildProactively() error {
	h.asked++
	if len(h.rekeyResults) != 0 {
		err := h.rekeyResults[0]
		h.rekeyResults = h.rekeyResults[1:]
		return err
	}
	return errSessionRekeyRefused
}

func (h *handlerSession) RekeyChildIfReady() (bool, error) {
	if h.rekeySkips > 0 {
		h.rekeySkips--
		h.asked++
		return false, nil
	}
	err := h.RekeyChildProactively()
	return err == nil, err
}

func (h *handlerSession) ChildSequenceSpent(spi uint32, serial uint64) {
	h.spent, h.spentSerials = append(h.spent, spi), append(h.spentSerials, serial)
}

func (h *handlerSession) ChildBytesSpent(spi uint32, serial uint64) {
	h.spent, h.spentSerials = append(h.spent, spi), append(h.spentSerials, serial)
}

func (h *handlerSession) ChildInboundSequenceSpent(spi uint32, serial uint64) {
	h.inSpent, h.inSerials = append(h.inSpent, spi), append(h.inSerials, serial)
}

func (h *handlerSession) ChildFailed(err error) { h.failed = append(h.failed, err) }

func (h *handlerSession) SetChildHandler(fn func(esp.ChildSA) error) { h.install = fn }

func (h *handlerSession) SetChildRetireHandler(fn func(uint32) error) { h.retire = fn }

func (h *handlerSession) SetChildReplacementHandler(hold func(esp.ChildSA) error, take func(uint32), cancel func(uint32) bool) {
	h.hold, h.take, h.cancel = hold, take, cancel
}

var errSessionRekeyRefused = errors.New("the session refuses the rekey")

// serveSession takes its tunnel from sessionTunnel, which installs the handshake's Child SA and sets the session's handler for each change of its Child SAs, the hold of a peer's rekey and the two ends the session gives that hold among them
func TestSessionTunnelSetsEveryChildSAHandler(t *testing.T) {
	var sess handlerSession
	old, next, other := tunnelChild(1), tunnelChild(2), tunnelChild(3)
	var refused []error
	tun, err := sessionTunnel(&sess, old, 4096, func(err error) { refused = append(refused, err) })
	if err != nil {
		t.Fatal(err)
	}
	if got := sendingOn(t, tun); got != old.RemoteSPI {
		t.Errorf("the session's tunnel sends on %08x, want the handshake's Child SA %08x", got, old.RemoteSPI)
	}
	tun.rekey()
	tun.spent(old.LocalSPI, old.Serial)
	tun.failed(errSessionRekeyRefused)
	if sess.asked != 1 || !slices.Equal(refused, []error{errSessionRekeyRefused}) || !slices.Equal(sess.spent, []uint32{old.LocalSPI}) || !slices.Equal(sess.failed, []error{errSessionRekeyRefused}) {
		t.Errorf("the tunnel asked %d rekeys with refusals %v, told spent %08x and failures %v, want one ask refused, %08x and the failure", sess.asked, refused, sess.spent, sess.failed, old.LocalSPI)
	}
	if err := sess.hold(next); err != nil {
		t.Fatal(err)
	}
	if got := sendingOn(t, tun); got != old.RemoteSPI {
		t.Errorf("after the session's hold the tunnel sends on %08x, want the replaced SA's %08x", got, old.RemoteSPI)
	}
	if !sess.cancel(next.LocalSPI) {
		t.Error("the session's cancel removed no replacement")
	}
	if err := sess.hold(other); err != nil {
		t.Fatal(err)
	}
	sess.take(other.LocalSPI)
	if got := sendingOn(t, tun); got != other.RemoteSPI {
		t.Errorf("after the session's take the tunnel sends on %08x, want %08x", got, other.RemoteSPI)
	}
	if err := sess.retire(other.LocalSPI); err != nil {
		t.Fatal(err)
	}
	if err := sess.install(next); err != nil {
		t.Fatal(err)
	}
	if got := sendingOn(t, tun); got != next.RemoteSPI {
		t.Errorf("after the session's retire and install the tunnel sends on %08x, want %08x", got, next.RemoteSPI)
	}
}

// an outbound SA past its sequence mark asks for no rekey while a replacement waits to take over, since the session refuses a rekey until the replaced SA is deleted and holds the next one for the retry delay, and asks again once the replacement is canceled
func TestHeldReplacementSilencesTheAskPastTheMark(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		tun, _, next := heldTunnel(t)
		tun.askJitter = func(time.Duration) time.Duration { return 0 }
		var asks atomic.Int32
		tun.rekey = func() bool {
			asks.Add(1)
			return true
		}
		if _, err := tun.reserve(int(esp.ProactiveRekeySequence)); err != nil {
			t.Fatal(err)
		}
		sendingOn(t, tun)
		synctest.Wait()
		if got := asks.Load(); got != 0 {
			t.Fatalf("the replaced SA past its mark asked %d times for a rekey with a replacement held, want none", got)
		}
		time.Sleep(rekeyAskInterval)
		tun.cancel(next.LocalSPI)
		sendingOn(t, tun)
		synctest.Wait()
		if got := asks.Load(); got != 1 {
			t.Errorf("the SA past its mark asked %d times for a rekey once the replacement was canceled, want once", got)
		}
	})(t)
}

// an ask whose goroutine runs once a hold has begun asks for no rekey and gives the floor back, so the spent SA a cancel then leaves selected asks at once
// the test runs the ask's goroutine body itself after the hold, so no schedule decides the order
func TestHoldBeforeTheAsksGoroutineRunsSilencesTheAsk(t *testing.T) {
	old, next := tunnelChild(100), tunnelChild(101)
	tun := &tunnel{replayWindow: 64, started: time.Now()}
	primed := -int64(rekeyAskInterval)
	tun.askedAt.Store(primed)
	var asks atomic.Int32
	tun.rekey = func() bool {
		asks.Add(1)
		return true
	}
	tun.spent = func(uint32, uint64) {}
	var launched []func()
	tun.launchAsk = func(ask func()) { launched = append(launched, ask) }
	if err := tun.install(old); err != nil {
		t.Fatal(err)
	}
	if !tun.requestRekey(tun.sas.Load().outbound, nil) || len(launched) != 1 {
		t.Fatalf("the ask did not start, %d launched", len(launched))
	}
	if err := tun.hold(next); err != nil {
		t.Fatal(err)
	}
	launched[0]()
	if got := asks.Load(); got != 0 {
		t.Errorf("an ask whose goroutine ran after a hold asked %d rekeys, want none", got)
	}
	if got := tun.askedAt.Load(); got != primed {
		t.Errorf("an ask whose goroutine ran after a hold left the floor at %d, want %d", got, primed)
	}
	if tun.rekeying.Load() {
		t.Error("an ask whose goroutine returned left rekeying set")
	}
	met := tun.sas.Load()
	for range 4 {
		_, _ = met.outbound.ReserveSequenceRange(1 << 30)
	}
	if !tun.cancel(next.LocalSPI) {
		t.Fatal("the held replacement was not canceled")
	}
	tun.moveOffSpent(met)
	if len(launched) != 2 {
		t.Fatalf("the spent SA a cancel left selected started %d asks after the silenced one, want 1", len(launched)-1)
	}
	launched[1]()
	if got := asks.Load(); got != 1 {
		t.Errorf("the spent SA a cancel left selected asked %d rekeys, want 1", got)
	}
}

// each result reaches the emit in receive order beside the outer ECN field its datagram arrived with, with one worker and with four
// the first datagram's batch is held in decryption until the second's is decrypted, so four workers complete out of order and the emit puts them back
func TestReceiveESPOrderAndShutdown(t *testing.T) {
	sent := []packet.ECN{packet.CE, packet.ECT0}
	for _, workers := range []int{1, 4} {
		t.Run(fmt.Sprintf("workers=%d", workers), func(t *testing.T) {
			remote, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer remote.Close()
			addr := remote.LocalAddr().(*net.UDPAddr)
			hub, err := transport.NewHub(0, transport.Runtime{Prepare: testPrepare()})
			if err != nil {
				t.Fatal(err)
			}
			defer hub.Close()
			mux, err := hub.NewMux(addr.IP, addr.Port)
			if err != nil {
				t.Fatal(err)
			}
			child := tunnelChild(1)
			if err := mux.RegisterESP(child.LocalSPI); err != nil {
				t.Fatal(err)
			}
			tunnel := &tunnel{replayWindow: 4096}
			if err := tunnel.install(child); err != nil {
				t.Fatal(err)
			}
			firstStarted, releaseFirst, secondFinished := make(chan struct{}), make(chan struct{}), make(chan struct{})
			defer func() {
				select {
				case <-releaseFirst:
				default:
					close(releaseFirst)
				}
			}()
			decrypt := func(raw [][]byte, results []inboundDecrypted) []inboundDecrypted {
				if binary.BigEndian.Uint32(raw[0][4:8]) == 1 {
					close(firstStarted)
					<-releaseFirst
				} else {
					defer close(secondFinished)
				}
				return tunnel.decryptBatch(raw, results)
			}
			type delivery struct {
				id  uint32
				ecn packet.ECN
			}
			delivered := make(chan delivery, 2)
			done := make(chan error, 1)
			// Joined whatever the test does. The receiver reports through t,
			// and a t.Fatal below would otherwise finish the test with it
			// still running: its next log line panics the whole package binary
			// instead of printing the failure that caused it.
			finished := make(chan struct{})
			t.Cleanup(func() { _ = mux.Close(); <-finished })
			go func() {
				defer close(finished)
				done <- receiveESP(mux, workers, decrypt, func(results []inboundDecrypted, ecn []inboundECN, _ netstack.Hold) {
					esp.CommitBatch(results)
					if ecn != nil && len(ecn) != len(results) {
						t.Errorf("the emit was handed %d results and %d ECN fields", len(results), len(ecn))
					}
					for i, result := range results {
						plain, _, err := result.Plaintext()
						if err != nil {
							t.Error(err)
							continue
						}
						field := packet.NotECT
						if i < len(ecn) {
							field = ecn[i]
						}
						delivered <- delivery{binary.BigEndian.Uint32(plain[20:24]), field}
					}
				})
			}()
			peer := remoteSA(t, child)
			destination := &net.UDPAddr{IP: addr.IP, Port: mux.LocalAddr().(*net.UDPAddr).Port}
			sender := ipv4.NewPacketConn(remote)
			send := func(id int) {
				t.Helper()
				if err := sender.SetTOS(0xb8 | int(sent[id-1])); err != nil {
					t.Fatal(err)
				}
				if _, err := remote.WriteToUDP(sealTestPacket(t, peer, uint32(id)), destination); err != nil {
					t.Fatal(err)
				}
			}
			send(1)
			select {
			case <-firstStarted:
			case <-time.After(time.Second):
				t.Fatal("first batch did not start")
			}
			send(2)
			if workers > 1 {
				select {
				case <-secondFinished:
				case <-time.After(time.Second):
					t.Fatal("crypto did not run concurrently")
				}
				if len(delivered) != 0 {
					t.Fatal("later crypto completion overtook the first batch")
				}
			}
			close(releaseFirst)
			for id := 1; id <= len(sent); id++ {
				select {
				case got := <-delivered:
					if want := (delivery{uint32(id), sent[id-1]}); got != want {
						t.Fatalf("received packet %d with the ECN field %v, want packet %d with %v", got.id, got.ecn, want.id, want.ecn)
					}
				case <-time.After(time.Second):
					t.Fatal("packet delivery stalled")
				}
			}
			_ = mux.Close()
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("receiver did not join its workers on shutdown")
			}
		})
	}
}

// RFC 7296 section 1.4.1 lets a peer delete the Child SA and keep the IKE SA.
// Sending has to stop and ask for a replacement, not report the kind of error
// that closes the session: the next babel hello would otherwise tear down the
// adjacency and withdraw every route through the peer.
func TestDeletedChildSAAsksForReplacementInsteadOfFailingHard(t *testing.T) {
	child := tunnelChild(1)
	tunnel := &tunnel{}
	asked := make(chan struct{}, 4)
	tunnel.rekey = func() bool {
		asked <- struct{}{}
		return true
	}
	if err := tunnel.install(child); err != nil {
		t.Fatal(err)
	}
	if err := tunnel.retire(child.LocalSPI); err != nil {
		t.Fatal(err)
	}

	_, err := tunnel.reserve(1)
	if !errors.Is(err, errNoChildSA) {
		t.Fatalf("reserve after the peer's delete = %v, want errNoChildSA", err)
	}
	select {
	case <-asked:
	case <-time.After(5 * time.Second):
		t.Fatal("no replacement Child SA was requested")
	}
}

// Every packet routed to a peer with no outbound SA reaches reserve, so the
// request has to collapse into one attempt at a time.
func TestReplacementChildSARequestsDoNotPileUp(t *testing.T) {
	tunnel := &tunnel{}
	entered := make(chan struct{}, 128)
	release := make(chan struct{})
	var running, peak atomic.Int32
	tunnel.rekey = func() bool {
		n := running.Add(1)
		for {
			if seen := peak.Load(); seen >= n || peak.CompareAndSwap(seen, n) {
				break
			}
		}
		entered <- struct{}{}
		<-release
		running.Add(-1)
		return true
	}
	for range 100 {
		if _, err := tunnel.reserve(1); !errors.Is(err, errNoChildSA) {
			t.Fatalf("reserve = %v, want errNoChildSA", err)
		}
	}
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("no replacement Child SA was requested")
	}
	close(release)
	if got := peak.Load(); got != 1 {
		t.Fatalf("%d concurrent rekey attempts, want exactly 1", got)
	}
}

// withdrawnWatch is how long a test sends batches into a tunnel whose outbound SA was withdrawn, long enough for asks a rekeyAskInterval apart to repeat
// withdrawnBatches is how often it sends one
const withdrawnWatch, withdrawnBatches = 4 * rekeyAskInterval, 10 * time.Millisecond

// a Child SA whose keys are withdrawn, at its lifetime or by the peer's Delete, draws one ask for its replacement however many batches find it gone, and a replacement installed lets the next withdrawal ask again
// the second SA goes right after the first one's ask, so the batches that find it gone inside rekeyAskInterval of that ask are held back and a later one makes its ask
// the test holds each ask and runs it at a chosen point, since an ask that runs after the second SA is installed belongs to a successor and is dropped as stale, which a goroutine racing the test would decide at random
// an ask run before the successor counts as the current one, and one run after it counts for nothing and leaves the floor open for the successor's own
func TestWithdrawnChildSAAsksOnceForItsReplacement(t *testing.T) {
	for _, tc := range []struct {
		name       string
		staleFirst bool
		asks       int32
	}{
		{"first ask runs before the second SA", false, 2},
		{"first ask runs after the second SA", true, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tunnel := &tunnel{started: time.Now()}
			tunnel.askedAt.Store(-int64(rekeyAskInterval))
			var asks atomic.Int32
			tunnel.rekey = func() bool {
				asks.Add(1)
				return true
			}
			var queued []func()
			tunnel.launchAsk = func(ask func()) { queued = append(queued, ask) }
			ran := 0
			runQueued := func() {
				for ran < len(queued) {
					ran++
					queued[ran-1]()
				}
			}
			install := func(child esp.ChildSA) {
				t.Helper()
				if err := tunnel.install(child); err != nil {
					t.Fatal(err)
				}
			}
			retire := func(child esp.ChildSA) {
				t.Helper()
				if err := tunnel.retire(child.LocalSPI); err != nil {
					t.Fatal(err)
				}
			}
			batch := func() {
				t.Helper()
				if _, err := tunnel.reserve(1); !errors.Is(err, errNoChildSA) {
					t.Fatalf("reserve after the withdrawal = %v, want errNoChildSA", err)
				}
			}
			first, second := tunnelChild(1), tunnelChild(2)
			install(first)
			retire(first)
			batch()
			if len(queued) != 1 {
				t.Fatalf("the first withdrawal queued %d asks, want one", len(queued))
			}
			if !tc.staleFirst {
				runQueued()
			}
			install(second)
			if tc.staleFirst {
				runQueued()
			}
			retire(second)
			for deadline := time.Now().Add(withdrawnWatch); time.Now().Before(deadline); time.Sleep(withdrawnBatches) {
				batch()
				runQueued()
			}
			if len(queued) != 2 {
				t.Fatalf("two withdrawals queued %d asks for a replacement, want one each", len(queued))
			}
			if got := asks.Load(); got != tc.asks {
				t.Fatalf("two withdrawals drew %d asks that were still current, want %d", got, tc.asks)
			}
		})
	}
}

// an ask for the replacement of a Child SA the peer deleted that the session skips, as it does within the retry delay of a failed rekey, is made again by a batch rekeyAskInterval later, until the session takes one
// one that failed is not, since the session's schedule retries it
func TestSkippedAskForAReplacementIsMadeAgain(t *testing.T) {
	for _, tc := range []struct {
		name    string
		skips   int
		results []error
		asks    int
	}{
		{"skipped", 3, []error{nil}, 4},
		{"failed", 0, []error{errSessionRekeyRefused, nil}, 1},
	} {
		t.Run(tc.name, bubble.Run(func(t *testing.T) {
			child := tunnelChild(1)
			sess := &handlerSession{rekeySkips: tc.skips, rekeyResults: tc.results}
			tun, err := sessionTunnel(sess, child, esp.DefaultReplayWindow, func(error) {})
			if err != nil {
				t.Fatal(err)
			}
			tun.launchAsk = func(ask func()) { ask() }
			if err := sess.retire(child.LocalSPI); err != nil {
				t.Fatal(err)
			}
			for i := range tc.asks + 2 {
				for range 3 {
					if _, err := tun.reserve(1); !errors.Is(err, errNoChildSA) {
						t.Fatalf("reserve after the peer's Delete = %v, want errNoChildSA", err)
					}
				}
				if want := min(i+1, tc.asks); sess.asked != want {
					t.Fatalf("%s after the first batch that found no SA the session was asked %d times for a replacement, want %d", time.Duration(i)*rekeyAskInterval, sess.asked, want)
				}
				time.Sleep(rekeyAskInterval)
			}
		}))
	}
}

// A spent sequence space ends the SA, not the session. RFC 4303 section 3.3.3
// forbids reusing a sequence number, so refusing to send is right. RFC 7296
// section 1.3.1 says what to do about it ("A failed attempt to create a
// Child SA SHOULD NOT tear down the IKE SA"), and the margin
// ProactiveRekeySequence leaves is sized for a rekey that failed and is
// retried. Closing the mux there loses the session at the one moment a
// replacement matters most.
func TestSpentSequenceSpaceAsksForAReplacementAndKeepsTheSession(t *testing.T) {
	child := tunnelChild(1)
	tunnel := &tunnel{}
	asked := make(chan struct{}, 4)
	tunnel.rekey = func() bool {
		asked <- struct{}{}
		return true
	}
	if err := tunnel.install(child); err != nil {
		t.Fatal(err)
	}
	// Spent through the same path production uses. Four reservations of 2^30
	// carry the 32-bit space past its end, and 1<<30 still fits an int on a
	// 32-bit build.
	var err error
	for range 4 {
		_, err = tunnel.reserve(1 << 30)
	}
	if !errors.Is(err, esp.ErrSequenceExhausted) {
		t.Fatalf("reserve on a spent SA = %v, want ErrSequenceExhausted", err)
	}
	select {
	case <-asked:
	case <-time.After(5 * time.Second):
		t.Fatal("a spent sequence space asked for no replacement Child SA")
	}
	if fatalReserveError(err) {
		t.Error("a spent sequence space closes the mux, which withdraws every route through the peer")
	}
	// The refusals that are a real transport failure still do.
	if !fatalReserveError(errors.New("the socket is gone")) {
		t.Error("a genuine transport failure no longer closes the mux")
	}
	if fatalReserveError(errNoChildSA) || fatalReserveError(nil) {
		t.Error("a refusal a replacement fixes closes the mux")
	}
}

// a batch refused for a spent sequence space tells the session which Child SA it was, so the session can close the IKE SA when no rekey replaces it, and keeps the mux open meanwhile
func TestSpentSequenceSpaceTellsTheSession(t *testing.T) {
	child := tunnelChild(1)
	tunnel := &tunnel{}
	tunnel.rekey = func() bool { return true }
	var told []uint32
	tunnel.spent = func(spi uint32, _ uint64) { told = append(told, spi) }
	if err := tunnel.install(child); err != nil {
		t.Fatal(err)
	}
	var err error
	for range 4 {
		_, err = tunnel.reserve(1 << 30)
	}
	if !errors.Is(err, esp.ErrSequenceExhausted) || fatalReserveError(err) {
		t.Fatalf("reserve on a spent SA = %v, want ErrSequenceExhausted, which leaves the mux open", err)
	}
	if len(told) == 0 || slices.ContainsFunc(told, func(spi uint32) bool { return spi != child.LocalSPI }) {
		t.Errorf("the spent sequence space told the session %08x, want the SA's inbound SPI %08x", told, child.LocalSPI)
	}
}

// a reservation refused for a reason that ends the session tells the session why, and one refused for a missing or spent SA does not
func TestFatalReservationTellsTheSession(t *testing.T) {
	tunnel := &tunnel{}
	tunnel.rekey = func() bool { return true }
	var failed []error
	tunnel.failed = func(err error) { failed = append(failed, err) }
	if _, err := tunnel.reserve(1); !errors.Is(err, errNoChildSA) {
		t.Fatalf("reserve with no SA = %v, want errNoChildSA", err)
	}
	if err := tunnel.install(tunnelChild(1)); err != nil {
		t.Fatal(err)
	}
	_, refused := tunnel.reserve(0)
	if !fatalReserveError(refused) {
		t.Fatalf("reserve of no packet = %v, want a refusal that ends the session", refused)
	}
	for range 4 {
		_, _ = tunnel.reserve(1 << 30)
	}
	if len(failed) != 1 || failed[0] != refused {
		t.Errorf("the session was told %v, want the one refusal that ends it, %v", failed, refused)
	}
}

// markDelay is the delay the jitter test draws for the first ask past the sequence mark, markWatch how long past it the test waits for that ask, and markBatches how often it sends a batch meanwhile
const markDelay, markWatch, markBatches = 200 * time.Millisecond, 5 * time.Second, 10 * time.Millisecond

// RFC 7296 section 2.8.1: "To reduce the probability of this happening, the timing of rekeying requests SHOULD be jittered (delayed by a random amount of time after the need for rekeying is noticed)."
// the batches past the mark ask for no rekey until the delay drawn at the first of them has passed, and then ask as before, and a delay drawn at random stays below its bound
func TestFirstAskPastTheSequenceMarkWaitsItsJitter(t *testing.T) {
	tunnel := &tunnel{started: time.Now()}
	tunnel.askedAt.Store(-int64(rekeyAskInterval))
	var bounds []time.Duration
	tunnel.askJitter = func(bound time.Duration) time.Duration {
		bounds = append(bounds, bound)
		return markDelay
	}
	asked := make(chan time.Time, 8)
	tunnel.rekey = func() bool {
		asked <- time.Now()
		return true
	}
	if err := tunnel.install(tunnelChild(1)); err != nil {
		t.Fatal(err)
	}
	marked := time.Now()
	if _, err := tunnel.reserve(int(esp.ProactiveRekeySequence)); err != nil {
		t.Fatal(err)
	}
	var first time.Time
	for deadline := time.Now().Add(markDelay + markWatch); first.IsZero(); time.Sleep(markBatches) {
		if time.Now().After(deadline) {
			t.Fatal("the batches past the sequence mark never asked for a rekey")
		}
		if _, err := tunnel.reserve(1); err != nil {
			t.Fatal(err)
		}
		select {
		case first = <-asked:
		default:
		}
	}
	if early := marked.Add(markDelay); first.Before(early) {
		t.Errorf("the first ask past the sequence mark came %s after it, want no sooner than the %s drawn", first.Sub(marked), markDelay)
	}
	if !slices.Equal(bounds, []time.Duration{proactiveRekeyJitter}) {
		t.Errorf("the delay was drawn with the bounds %v, want once with %s", bounds, proactiveRekeyJitter)
	}
	tunnel.askJitter = nil
	for range 1000 {
		if delay := tunnel.askDelay(proactiveRekeyJitter); delay < 0 || delay >= proactiveRekeyJitter {
			t.Fatalf("a delay drawn at random is %s, want it in [0, %s)", delay, proactiveRekeyJitter)
		}
	}
}

// an IKE peer that rekeys on time or bytes alone runs this end's inbound sequence space out at a high packet rate, which RFC 4303 section 3.3.3 then has it refuse to send past
// so the inbound SA asks for a rekey once it commits a packet past esp.ProactiveRekeySequence, after inboundRekeyWait and the jitter of an outbound SA's first ask past it, and a packet below the mark asks nothing
// once a rekey the ask started completes, later packets past the mark ask no more, the floor between attempts aside
func TestInboundSAPastTheSequenceMarkAsksForARekey(t *testing.T) {
	bubble.Run(testInboundSAPastTheSequenceMarkAsksForARekey)(t)
}

func testInboundSAPastTheSequenceMarkAsksForARekey(t *testing.T) {
	child := tunnelChild(1)
	sess := &handlerSession{rekeyResults: []error{nil}}
	tun, err := sessionTunnel(sess, child, esp.DefaultReplayWindow, func(error) {})
	if err != nil {
		t.Fatal(err)
	}
	tun.launchAsk = func(ask func()) { ask() }
	var bounds []time.Duration
	tun.askJitter = func(bound time.Duration) time.Duration {
		bounds = append(bounds, bound)
		return 0
	}
	receive := inboundBelowTheMark(t, tun, child)
	receive()
	if sess.asked != 0 || len(bounds) != 0 {
		t.Fatalf("a packet below the sequence mark asked for %d rekeys and drew %d delays, want none", sess.asked, len(bounds))
	}
	receive()
	if sess.asked != 0 || !slices.Equal(bounds, []time.Duration{proactiveRekeyJitter}) {
		t.Fatalf("the first packet past the sequence mark asked for %d rekeys and drew delays below %v, want none and one delay below %s", sess.asked, bounds, proactiveRekeyJitter)
	}
	// the delay drawn is zero, so the first packet once inboundRekeyWait has passed asks
	time.Sleep(inboundRekeyWait)
	receive()
	if sess.asked != 1 {
		t.Fatalf("the inbound SA past the sequence mark asked for %d rekeys, want one", sess.asked)
	}
	tun.askedAt.Store(-int64(rekeyAskInterval))
	receive()
	receive()
	if sess.asked != 1 {
		t.Fatalf("the inbound SA past the sequence mark asked for %d rekeys once one completed, want one", sess.asked)
	}
}

// an ask past the inbound sequence mark that the session refuses is made again by a later packet past it once the floor between attempts has passed, and not before
func TestInboundSAPastTheSequenceMarkAsksAgainAfterARefusal(t *testing.T) {
	bubble.Run(testInboundSAPastTheSequenceMarkAsksAgainAfterARefusal)(t)
}

func testInboundSAPastTheSequenceMarkAsksAgainAfterARefusal(t *testing.T) {
	child := tunnelChild(1)
	sess := &handlerSession{rekeyResults: []error{errSessionRekeyRefused, nil}}
	var refused []error
	tun, err := sessionTunnel(sess, child, esp.DefaultReplayWindow, func(err error) { refused = append(refused, err) })
	if err != nil {
		t.Fatal(err)
	}
	tun.launchAsk = func(ask func()) { ask() }
	tun.askJitter = func(time.Duration) time.Duration { return 0 }
	receive := inboundBelowTheMark(t, tun, child)
	receive()
	receive()
	time.Sleep(inboundRekeyWait)
	receive()
	receive()
	if sess.asked != 1 || !slices.Equal(refused, []error{errSessionRekeyRefused}) {
		t.Fatalf("past the inbound sequence mark %d rekeys were asked for and %v refused, want one refused", sess.asked, refused)
	}
	tun.askedAt.Store(-int64(rekeyAskInterval))
	receive()
	if sess.asked != 2 {
		t.Fatalf("the next packet past the inbound sequence mark asked for %d rekeys in all, want a second attempt", sess.asked)
	}
	tun.askedAt.Store(-int64(rekeyAskInterval))
	receive()
	if sess.asked != 2 {
		t.Fatalf("the inbound SA asked for %d rekeys once one completed, want two attempts", sess.asked)
	}
}

// a peer that counts packets, as RANet3 does, asks within proactiveRekeyJitter of sending past the sequence mark, and an inbound SA's first ask past it waits inboundRekeyWait and then its own draw below proactiveRekeyJitter
// so whatever the two ends draw, the sender asks first
func TestInboundAskPastTheSequenceMarkComesAfterTheSenders(t *testing.T) {
	for _, draws := range [][2]time.Duration{{proactiveRekeyJitter - time.Nanosecond, 0}, {0, proactiveRekeyJitter - time.Nanosecond}} {
		sent, received := draws[0], draws[1]
		t.Run("sender "+sent.String()+" receiver "+received.String(), bubble.Run(func(t *testing.T) {
			// the sender's outbound SA, which only times its ask here, and the receiver's inbound SA cross the mark at the same instant
			sender := &tunnel{started: time.Now()}
			sender.askedAt.Store(-int64(rekeyAskInterval))
			sender.askJitter = func(time.Duration) time.Duration { return sent }
			sender.launchAsk = func(ask func()) { ask() }
			var senderAsked time.Time
			sender.rekey = func() bool {
				senderAsked = time.Now()
				return true
			}
			child := tunnelChild(1)
			if err := sender.install(child); err != nil {
				t.Fatal(err)
			}
			sess := &handlerSession{rekeyResults: []error{nil}}
			receiver, err := sessionTunnel(sess, child, esp.DefaultReplayWindow, func(error) {})
			if err != nil {
				t.Fatal(err)
			}
			receiver.launchAsk = func(ask func()) { ask() }
			receiver.askJitter = func(time.Duration) time.Duration { return received }
			receive := inboundBelowTheMark(t, receiver, child)
			receive()
			crossed := time.Now()
			if _, err := sender.reserve(int(esp.ProactiveRekeySequence)); err != nil {
				t.Fatal(err)
			}
			receive()
			time.Sleep(sent)
			if _, err := sender.reserve(1); err != nil {
				t.Fatal(err)
			}
			due := inboundRekeyWait + received
			if !senderAsked.Equal(crossed.Add(sent)) || !senderAsked.Before(crossed.Add(due)) {
				t.Fatalf("the sender asked %s after crossing the sequence mark, want at its draw of %s, before the receiver's earliest ask at %s", senderAsked.Sub(crossed), sent, due)
			}
			time.Sleep(due - time.Nanosecond - sent)
			receive()
			if sess.asked != 0 {
				t.Fatalf("the receiver asked for %d rekeys %s after its first packet past the sequence mark, want none before %s", sess.asked, due-time.Nanosecond, due)
			}
			time.Sleep(time.Nanosecond)
			receive()
			if sess.asked != 1 {
				t.Fatalf("the receiver asked for %d rekeys %s after its first packet past the sequence mark, want one", sess.asked, due)
			}
		}))
	}
}

// RFC 7296 section 2.8: "If an SA has expired or is about to expire and rekeying attempts using the mechanisms described here fail, an implementation MUST close the IKE SA and any associated Child SAs and then MAY start new ones."
// an inbound SA that commits the peer's last sequence number tells the session which Child SA it was, through the entry of its own and not the outbound or byte one, whose log lines speak of this end's sending, and the number before it and a replay of it tell the session nothing
func TestInboundSATakingTheLastSequenceNumberReportsItsChildSA(t *testing.T) {
	child := tunnelChild(1)
	child.Serial = 5
	sess := &handlerSession{}
	tun, err := sessionTunnel(sess, child, esp.DefaultReplayWindow, func(error) {})
	if err != nil {
		t.Fatal(err)
	}
	tun.launchAsk = func(ask func()) { ask() }
	peer := remoteSA(t, child)
	// two reservations, each of which fits an int on a 32-bit build, leave the peer's next packet at 2^32-2
	for _, n := range []int{math.MaxInt32, math.MaxInt32 - 1} {
		if _, err := peer.ReserveSequenceRange(n); err != nil {
			t.Fatal(err)
		}
	}
	in := tun.sas.Load().inbound[child.LocalSPI]
	seal := func() []byte {
		t.Helper()
		packet, err := peer.Seal(nil, esp.NextHeaderIPv4)
		if err != nil {
			t.Fatal(err)
		}
		return packet
	}
	open := func(packet []byte) error {
		_, _, err := in.Open(packet)
		return err
	}
	if err := open(seal()); err != nil || len(sess.inSpent) != 0 || len(sess.spent) != 0 {
		t.Fatalf("the peer's packet before its last opened with %v and reported %08x spent through the inbound entry and %08x through the others, want it open and none spent", err, sess.inSpent, sess.spent)
	}
	last := seal()
	if err := open(last); err != nil || !slices.Equal(sess.inSpent, []uint32{child.LocalSPI}) || !slices.Equal(sess.inSerials, []uint64{child.Serial}) || len(sess.spent) != 0 {
		t.Fatalf("the peer's last packet opened with %v and reported %08x spent with serials %v through the inbound entry and %08x through the outbound and byte ones, want it open and %08x with %d through the inbound entry alone", err, sess.inSpent, sess.inSerials, sess.spent, child.LocalSPI, child.Serial)
	}
	if err := open(last); !errors.Is(err, esp.ErrReplayed) || len(sess.inSpent) != 1 || len(sess.spent) != 0 {
		t.Fatalf("a replay of the peer's last packet opened with %v and left %08x reported spent through the inbound entry and %08x through the others, want ErrReplayed and the one inbound report", err, sess.inSpent, sess.spent)
	}
}

// RFC 7296 section 2.8: "If an SA has expired or is about to expire and rekeying attempts using the mechanisms described here fail, an implementation MUST close the IKE SA and any associated Child SAs and then MAY start new ones."
// a running session's inbound SA passes the sequence mark, the rekey it asks for fails and the IKE SA stays, as section 1.3.1 asks, and the peer's last sequence number then closes the IKE SA
func TestInboundSequenceExhaustionClosesTheIKESAAfterFailedRekey(t *testing.T) {
	p := dialRestoredSpent(t, 0)
	close(p.refuse)
	child := p.answerer.Child()
	refused := errors.New("the answering end's dataplane refuses the Child SA")
	refusedInstall := make(chan struct{})
	var refuseOnce sync.Once
	p.answerer.SetChildHandler(func(esp.ChildSA) error {
		refuseOnce.Do(func() { close(refusedInstall) })
		return refused
	})
	asks := make(chan bool, 1)
	rekey := p.tun.rekey
	p.tun.rekey = func() bool {
		completed := rekey()
		select {
		case asks <- completed:
		default:
		}
		return completed
	}
	p.tun.askJitter = func(time.Duration) time.Duration { return 0 }
	peer := remoteSA(t, child)
	in := p.tun.sas.Load().inbound[child.LocalSPI]
	open := func() error {
		t.Helper()
		packet, err := peer.Seal(nil, esp.NextHeaderIPv4)
		if err != nil {
			t.Fatal(err)
		}
		_, _, err = in.Open(packet)
		return err
	}
	// the peer's next packet is the first past the mark
	if _, err := peer.ReserveSequenceRange(int(esp.ProactiveRekeySequence - 1)); err != nil {
		t.Fatal(err)
	}
	// the first packet past the mark starts the inbound SA's wait, and the first once inboundRekeyWait has passed asks
	if err := open(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(inboundRekeyWait)
	if err := open(); err != nil {
		t.Fatal(err)
	}
	select {
	case completed := <-asks:
		if completed {
			t.Fatal("the rekey asked for past the inbound sequence mark completed, want it refused")
		}
	case <-time.After(restoredSpentWait):
		t.Fatal("the inbound SA past the sequence mark asked for no rekey")
	}
	select {
	case <-refusedInstall:
	default:
		t.Fatal("the rekey asked for past the inbound sequence mark ended before its Child SA reached the dataplane")
	}
	select {
	case err := <-p.ended:
		t.Fatalf("the session ended with %v after a failed rekey and before the peer's last sequence number", err)
	default:
	}
	// the peer's next packet carries its last sequence number
	if _, err := peer.ReserveSequenceRange(int(0xfffffffd - esp.ProactiveRekeySequence)); err != nil {
		t.Fatal(err)
	}
	if err := open(); err != nil {
		t.Fatalf("the peer's last packet: %v", err)
	}
	select {
	case err := <-p.ended:
		if err == nil || !strings.Contains(err.Error(), "ran out of sequence numbers before a rekey replaced it") {
			t.Errorf("the session ended with %v, want its spent Child SA closing the IKE SA", err)
		}
	case <-time.After(restoredSpentWait):
		t.Fatal("the session went on with the peer's last sequence number taken and its rekey failed")
	}
}

// inboundBelowTheMark moves the peer's outbound SA of child, the other end of tun's inbound SA, to one packet below esp.ProactiveRekeySequence
// and returns a receive of the peer's next packet through that inbound SA, which fails the test unless the packet opens
func inboundBelowTheMark(t *testing.T, tun *tunnel, child esp.ChildSA) func() {
	t.Helper()
	peer := remoteSA(t, child)
	if _, err := peer.ReserveSequenceRange(int(esp.ProactiveRekeySequence - 2)); err != nil {
		t.Fatal(err)
	}
	in := tun.sas.Load().inbound[child.LocalSPI]
	return func() {
		t.Helper()
		packet, err := peer.Seal(nil, esp.NextHeaderIPv4)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := in.Open(packet); err != nil {
			t.Fatalf("the peer's packet at sequence %d: %v", binary.BigEndian.Uint32(packet[4:8]), err)
		}
	}
}

// highestSAPacketRate is a conservative packet rate for one SA, in packets a second, above the rate one SA's decrypt and ordered commit reached when measured on one host, and the sequence margin of 2^31 packets lasts a minute up to 35 million packets a second
// meshRoundTrip is a round trip between two nodes on opposite sides of the earth
const (
	highestSAPacketRate = 20_000_000
	meshRoundTrip       = 300 * time.Millisecond
)

// the latest first ask, an inbound SA's after inboundRekeyWait and its own draw, leaves the rest of the sequence margin to the exchange and its retries, and the draw still parts two ends that reached the mark in the same round trip
func TestProactiveRekeyJitterStaysFarInsideTheSequenceMargin(t *testing.T) {
	lasts := time.Duration(0xffffffff-esp.ProactiveRekeySequence) * time.Second / highestSAPacketRate
	if latest := inboundRekeyWait + proactiveRekeyJitter; 10*latest > lasts {
		t.Errorf("an inbound SA's first ask waits up to %s, more than a tenth of the %s the sequence margin lasts at %d packets a second", latest, lasts, highestSAPacketRate)
	}
	if proactiveRekeyJitter < 3*meshRoundTrip {
		t.Errorf("the first ask waits up to %s, under three round trips of %s", proactiveRekeyJitter, meshRoundTrip)
	}
}

// A reload that drops a peer cancels that dialer's context while the node
// keeps running, and the session it opened has to be told: the peer otherwise
// carries on sending ESP into an SPI nobody answers until its own liveness
// check expires, which is up to seventy seconds. Shutdown is not this case,
// because closeAll has already swept by the time the node's context is
// canceled, and that sweep exists so that no peer is told twice.
func TestOnlyADroppedDialerTellsItsPeer(t *testing.T) {
	live := t.Context()
	dropped, cancelDropped := context.WithCancel(context.Background())
	cancelDropped()
	node, stopNode := context.WithCancel(context.Background())
	stopNode()

	for name, test := range map[string]struct {
		dial, node context.Context
		want       bool
	}{
		"a reload dropped the dialer": {dropped, live, true},
		"the session is still open":   {live, live, false},
		"the node is shutting down":   {dropped, node, false},
	} {
		t.Run(name, func(t *testing.T) {
			if got := dialerWasDropped(test.dial, test.node); got != test.want {
				t.Errorf("dialerWasDropped = %v, want %v", got, test.want)
			}
		})
	}
}
