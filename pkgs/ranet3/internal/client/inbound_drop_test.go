// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"bytes"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/esp"
	"ranet3.com/pkgs/ranet3/internal/bubble"
	"ranet3.com/pkgs/ranet3/internal/packet"
)

// droppedByCause is the count of each cause of ranet3_esp_inbound_dropped_total in a scrape
func droppedByCause(t *testing.T, scrape string) map[string]uint64 {
	t.Helper()
	counts := map[string]uint64{}
	for line := range strings.SplitSeq(scrape, "\n") {
		rest, ok := strings.CutPrefix(line, `ranet3_esp_inbound_dropped_total{cause="`)
		if !ok {
			continue
		}
		cause, value, ok := strings.Cut(rest, `"} `)
		n, err := strconv.ParseUint(value, 10, 64)
		if !ok || err != nil {
			t.Fatalf("the scrape carries %q, which reads as no cause and count", line)
		}
		counts[cause] = n
	}
	return counts
}

// a packet of the SA a rekey replaced that arrives behind that SA's window, a repeat and a forgery on the SA that replaced it, and a packet on an SPI with no SA installed
// are each counted under the check that dropped it alone, in the scrape and in ranet3 status, and each one's warning names that check with the packet's SPI and sequence number
func TestDroppedESPPacketsAreCountedByCauseAndNamedBySPIAndSequence(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		written := capturedLog(t)
		c := ecnNode(t)
		old, next, stray := tunnelChild(1), tunnelChild(2), tunnelChild(3)
		session := newECNSession(t, c, "example/gateway:0@0", old)
		if err := session.tunnel.install(next); err != nil {
			t.Fatal(err)
		}
		nextRemote := remoteSA(t, next)
		seal := func(remote *esp.OutboundSA, id int) []byte {
			t.Helper()
			sealed, err := remote.Seal(ecnPacket(4, packet.NotECT, uint16(id)), esp.NextHeaderIPv4)
			if err != nil {
				t.Fatal(err)
			}
			return sealed
		}
		deliver := func(datagrams ...[]byte) {
			session.emit(session.tunnel.decryptBatch(datagrams, nil), nil, nil)
		}
		scrape := func() string {
			var out bytes.Buffer
			c.Metrics(&out)
			return out.String()
		}

		// every packet of the replaced SA but late arrives in order, the last the window's width past late, so late is then behind the window
		const late = 57
		var held []byte
		var batch [][]byte
		for seq := 1; seq <= late+int(esp.DefaultReplayWindow); seq++ {
			sealed := seal(session.remote, seq)
			if seq == late {
				held = sealed
				continue
			}
			if batch = append(batch, sealed); len(batch) == 128 {
				deliver(batch...)
				batch = nil
			}
		}
		deliver(batch...)
		// decryption is in place, so the repeat is a copy taken before the first arrives
		repeated := seal(nextRemote, 1)
		deliver(slices.Clone(repeated), seal(nextRemote, 2))
		forged := seal(nextRemote, 3)
		forged[len(forged)-1] ^= 1
		for cause, n := range droppedByCause(t, scrape()) {
			if n != 0 {
				t.Fatalf("the packets in order were counted dropped under %q, so the counts below prove nothing", cause)
			}
		}
		if lines := written.lines("esp inbound packets dropped"); len(lines) != 0 {
			t.Fatalf("the packets in order drew warnings %q", lines)
		}

		for _, drop := range []struct {
			name     string
			datagram []byte
			cause    string
			spi      uint32
			seq      int
		}{
			{"the replaced SA's late packet", held, "too_old", old.LocalSPI, late},
			{"a repeat on the SA that replaced it", repeated, "replayed", next.LocalSPI, 1},
			{"a forgery on the SA that replaced it", forged, "authentication", next.LocalSPI, 3},
			{"a packet on an SPI with no SA installed", seal(remoteSA(t, stray), 1), "no_sa", stray.LocalSPI, 1},
		} {
			// the warning is said at most once an interval for the whole node
			time.Sleep(espDropReportInterval)
			deliver(drop.datagram)
			lines := written.lines("esp inbound packets dropped")
			if len(lines) == 0 {
				t.Errorf("%s drew no warning", drop.name)
				continue
			}
			for _, want := range []string{" cause=" + drop.cause + " ", fmt.Sprintf(" spi=%08x ", drop.spi), fmt.Sprintf(" seq=%d ", drop.seq)} {
				if !strings.Contains(lines[len(lines)-1], want) {
					t.Errorf("%s drew the warning %q, which does not name %q", drop.name, lines[len(lines)-1], strings.TrimSpace(want))
				}
			}
		}

		want := map[string]uint64{"no_sa": 1, "short": 0, "zero_sequence": 0, "too_old": 1, "replayed": 1, "authentication": 1,
			"trailer": 0, "byte_limit": 0, "payload": 0, "ecn": 0, "other": 0}
		if got := droppedByCause(t, scrape()); !maps.Equal(got, want) {
			t.Errorf("the scrape reads the causes %v, want %v", got, want)
		}
		counts := espCounts(t, c)
		if counts.InboundDropped != 4 {
			t.Errorf("ranet3 status reads %d packets dropped, want 4", counts.InboundDropped)
		}
		if want := (control.InboundDropCauses{NoSA: 1, TooOld: 1, Replayed: 1, Authentication: 1}); counts.InboundDroppedByCause != want {
			t.Errorf("ranet3 status reads the causes %+v, want %+v", counts.InboundDroppedByCause, want)
		}
	})(t)
}

// a repeat in the second of two batches one emit is handed has its warning name the socket its datagram came on, as the batch it was received in names it
// the memory hub reads every datagram on the socket all peers share
func TestDropWarningNamesTheSocketItsDatagramCameOn(t *testing.T) {
	written := capturedLog(t)
	c := ecnNode(t)
	child := tunnelChild(1)
	session := newECNSession(t, c, "example/gateway:0@0", child)
	read := memoryReader(t, child.LocalSPI)
	sealed, err := session.remote.Seal(ecnPacket(4, packet.NotECT, 1), esp.NextHeaderIPv4)
	if err != nil {
		t.Fatal(err)
	}
	first, repeat := read(sealed), read(sealed)
	hold := newDelivery()
	hold.batches = append(hold.batches, first, repeat)
	// both authenticate before the emit commits either, so the commit refuses the second
	results := session.tunnel.decryptBatch(first.Packets(), nil)
	results = session.tunnel.decryptBatch(repeat.Packets(), results)
	session.emit(results, nil, hold)
	hold.Release()
	lines := written.lines("esp inbound packets dropped")
	if len(lines) != 1 {
		t.Fatalf("the repeat drew the warnings %q, want one", lines)
	}
	for _, want := range []string{" cause=replayed ", fmt.Sprintf(" spi=%08x ", child.LocalSPI), " seq=1 ", " socket=shared "} {
		if !strings.Contains(lines[0], want) {
			t.Errorf("the repeat drew the warning %q, which does not name %q", lines[0], strings.TrimSpace(want))
		}
	}
}

// a batch's drops keep the place among its results of the last packet dropped, whose batch the warning reads the socket from
func TestDropsKeepThePlaceOfTheLastPacketDropped(t *testing.T) {
	var drops inboundDrops
	for _, i := range []int{1, 4} {
		drops.note(i, &inboundDecrypted{}, esp.ErrReplayed)
	}
	if drops.count != 2 || drops.index != 4 {
		t.Errorf("two packets dropped at places 1 and 4 read as %d dropped, the last at %d", drops.count, drops.index)
	}
}
