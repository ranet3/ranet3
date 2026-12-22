// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package netstack

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/internal/bubble"
	"ranet3.com/pkgs/ranet3/internal/logtest"
	"ranet3.com/pkgs/ranet3/transport"
)

// reportedEndpoint is an endpoint a path report names, with no hub behind it
// a path report reads its address and prints it, and nothing in netstack calls the rest of the interface
type reportedEndpoint struct {
	transport.Endpoint
	addr netip.AddrPort
}

func (e reportedEndpoint) String() string           { return net.UDPAddrFromAddrPort(e.addr).String() }
func (e reportedEndpoint) AddrPort() netip.AddrPort { return e.addr }

// endpointTo is the endpoint at address a path report names
func endpointTo(t *testing.T, address string) transport.Endpoint {
	t.Helper()
	return reportedEndpoint{addr: netip.MustParseAddrPort(address)}
}

// a bare path report refused only the packets past the path, so only the batches holding one fail and only those packets count as lost
// a control packet that went runs no failure, so babel undoes nothing that reached the wire
// two data batches meet in one transmit, held behind an earlier one, so each is judged by its own packets, and each control packet goes in one of its own
// a report wrapped with a later failure, or any other error, fails every batch of the transmit as before
func TestPathReportFailsOnlyWhatItRefused(t *testing.T) {
	report := &transport.PathMTUError{Endpoint: endpointTo(t, "198.51.100.1:4500"), MTU: 1280}
	// 1252 bytes fit the report's path under IPv4 and UDP headers, 1253 do not
	const fits, past = 1252, 1253
	for _, test := range []struct {
		name string
		err  error
		// failed is which of the two control packets fail, the one past the path and the one within it
		failed [2]bool
		lost   uint64
	}{
		{"bare report", report, [2]bool{true, false}, 1 + 2},
		{"report then another failure", fmt.Errorf("transport: send ESP batch: %w, then %w", report, errors.New("no route")), [2]bool{true, true}, 1 + 1 + 4},
		{"failure that reports no path", errors.New("no route"), [2]bool{true, true}, 1 + 1 + 4},
		{"partial native write", &transport.SendFailure{Sent: 1, Err: errors.New("later message failed")}, [2]bool{false, false}, 3},
	} {
		t.Run(test.name, func(t *testing.T) {
			entered, release := make(chan struct{}), make(chan struct{})
			var calls, carried atomic.Int32
			peer := NewPeer("peer", func(int) (BatchSealer, error) { return passThrough, nil }, func(sealed [][]byte) error {
				if calls.Add(1) == 1 {
					close(entered)
					<-release
					return nil
				}
				carried.Add(int32(len(sealed)))
				if partial, ok := test.err.(*transport.SendFailure); ok && partial.Sent == len(sealed) {
					return nil
				}
				return test.err
			}, nil)
			t.Cleanup(peer.Close)
			if err := sendOrDrop(peer, []byte{1}, 41); err != nil {
				t.Fatal(err)
			}
			select {
			case <-entered:
			case <-time.After(deliveryTimeout):
				t.Fatalf("waited %s for the first transmit", deliveryTimeout)
			}
			var failures [2]chan error
			for i, size := range []int{past, fits} {
				failures[i] = make(chan error, 1)
				place, err := peer.ReserveRawOrDrop(make([]byte, size), 41)
				if err != nil {
					t.Fatal(err)
				}
				place.OnFailure(func(err error) { failures[i] <- err })
				if err := place.Send(); err != nil {
					t.Fatal(err)
				}
			}
			for _, sizes := range [][]int{{fits, past}, {past, 64}} {
				data := peer.reserveBatchNow(len(sizes), sizes[0]+sizes[1])
				for _, size := range sizes {
					data.append(make([]byte, size), 0)
				}
				if err := data.finish(); err != nil {
					t.Fatal(err)
				}
			}
			close(release)
			waitForBudget(t, peer)
			if got := calls.Load() - 1; got != 3 || carried.Load() != 6 {
				t.Fatalf("the sender made %d transmits carrying %d packets after the first, want one for each control packet and one for the data, 6 packets in all", got, carried.Load())
			}
			for i, want := range test.failed {
				select {
				case err := <-failures[i]:
					if !want {
						t.Errorf("control packet %d failed with %v, though it went", i, err)
					}
				default:
					if want {
						t.Errorf("control packet %d never failed, though it was lost", i)
					}
				}
			}
			if got := peer.SendFailed(); got != test.lost {
				t.Errorf("the peer counted %d packets lost in the transport, want %d", got, test.lost)
			}
		})
	}
}

// a control packet goes in a transmit of its own and in its place, between the data sealed ahead of it and behind it, though a Hello and a path MTU probe have the size of the data
// so no message holds a probe with data or with the companion behind it, and each control packet is told the outcome of its own send alone
// a probe behind data refused for its size, with no path MTU read, is therefore not told that refusal
func TestControlPacketGoesInATransmitOfItsOwn(t *testing.T) {
	const full, companion = 1400, 62
	unread := fmt.Errorf("transport: read the path MTU after %w: %w", syscall.EMSGSIZE, errors.New("no route"))
	lost := errors.New("no route")
	entered, release := make(chan struct{}), make(chan struct{})
	var carried [][]int
	peer := NewPeer("peer", func(int) (BatchSealer, error) { return passThrough, nil }, func(sealed [][]byte) error {
		sizes := make([]int, len(sealed))
		for i, packet := range sealed {
			sizes[i] = len(packet)
		}
		carried = append(carried, sizes)
		switch len(carried) {
		case 1:
			close(entered)
			<-release
		case 2:
			return unread
		case 4:
			return lost
		}
		return nil
	}, nil)
	t.Cleanup(peer.Close)
	data := func(count int) {
		t.Helper()
		batch := peer.reserveBatchNow(count, count*full)
		for range count {
			batch.append(make([]byte, full), 4)
		}
		if err := batch.finish(); err != nil {
			t.Fatal(err)
		}
	}
	data(1)
	select {
	case <-entered:
	case <-time.After(deliveryTimeout):
		t.Fatalf("waited %s for the first transmit", deliveryTimeout)
	}
	told := make([]error, 4)
	control := func(i, size int) {
		t.Helper()
		place, err := peer.ReserveRawOrDrop(make([]byte, size), 41)
		if err != nil {
			t.Fatal(err)
		}
		place.OnResult(func(err error) { told[i] = err })
		if err := place.Send(); err != nil {
			t.Fatal(err)
		}
	}
	data(2)
	data(1)
	control(0, full)
	control(1, full)
	control(2, companion)
	data(1)
	control(3, full)
	data(1)
	data(2)
	close(release)
	waitForBudget(t, peer)
	peer.Close()
	want := [][]int{{full}, {full, full, full}, {full}, {full}, {companion}, {full}, {full}, {full, full, full}}
	if !slices.EqualFunc(carried, want, slices.Equal) {
		t.Errorf("the sender's transmits carried %v, want %v", carried, want)
	}
	if want := []error{nil, lost, nil, nil}; !slices.Equal(told, want) {
		t.Errorf("the control packets were told %v, want each its own send's outcome, %v", told, want)
	}
}

// a sender lets the first wakeTurn packets of a wake share messages over their reads, the next wakeTurn not, and goes on in turn
// it merges reads into transmits alike in both, and each packet goes once and in order across the turns, control packets between them alone
func TestWakeTakesTurnsInWhichReadsShareMessagesAndDoNot(t *testing.T) {
	// control stands for a control packet among the reads
	const control = 0
	lone := func(count int) []int { return slices.Repeat([]int{1}, count) }
	for _, test := range []struct {
		name string
		// reads are the packets of each read in the order they were reserved, and want those of each transmit, below zero where reads share no message
		reads, want []int
	}{
		{"100 lone packets", lone(100), []int{100}},
		{"one turn", lone(256), []int{128, 128}},
		{"one past a turn", lone(257), []int{128, 128, -1}},
		{"into the third turn", lone(600), []int{128, 128, -128, -128, 88}},
		{"into the fifth turn", lone(1100), []int{128, 128, -128, -128, 128, 128, -128, -128, 76}},
		// a turn ends with the transmit that passes it, here at 282, 564 and 846 packets
		{"reads of 47", slices.Repeat([]int{47}, 20), []int{141, 141, -141, -141, 141, 141, -94}},
		// 200 packets and a control packet leave the first turn 55, which the next transmit passes
		{"control packets between", slices.Concat(lone(200), []int{control}, lone(100), []int{control}, lone(10)), []int{128, 72, 1, 100, -1, -10}},
	} {
		t.Run(test.name, func(t *testing.T) {
			var carried []int
			var order []uint32
			var peer *Peer
			peer = NewPeer("peer", func(int) (BatchSealer, error) { return passThrough, nil }, func(sealed [][]byte) error {
				if count := len(sealed); peer.JoinsReads() {
					carried = append(carried, count)
				} else {
					carried = append(carried, -count)
				}
				for _, packet := range sealed {
					order = append(order, binary.BigEndian.Uint32(packet))
				}
				return nil
			}, nil)
			t.Cleanup(peer.Close)
			number := uint32(0)
			packet := func() []byte {
				number++
				return binary.BigEndian.AppendUint32(nil, number-1)
			}
			// the first read is sealed last, so the sender wakes once and finds all behind it sealed
			var seals []func() error
			for _, count := range test.reads {
				if count == control {
					place, err := peer.ReserveRawOrDrop(packet(), 41)
					if err != nil {
						t.Fatal(err)
					}
					seals = append(seals, place.Send)
					continue
				}
				batch := peer.reserveBatchNow(count, count*4)
				if batch == nil {
					t.Fatalf("the budget had no room for the read of packet %d", number)
				}
				for range count {
					batch.append(packet(), 4)
				}
				// read below the delay control's target however long the case runs
				batch.admitted += time.Hour
				seals = append(seals, batch.finish)
			}
			for _, seal := range slices.Backward(seals) {
				if err := seal(); err != nil {
					t.Fatal(err)
				}
			}
			waitForBudget(t, peer)
			peer.Close()
			if !slices.Equal(carried, test.want) {
				t.Errorf("the wake's transmits carried %v packets, want %v", carried, test.want)
			}
			for i, got := range order {
				if got != uint32(i) {
					t.Fatalf("packet %d of the wake went as number %d, want each once in order", got, i)
				}
			}
			if len(order) != int(number) {
				t.Errorf("%d of the wake's %d packets went", len(order), number)
			}
		})
	}
}

// sentOnce sends one control packet of size through a peer whose transmit answers err, a probe where probe holds,
// and returns the peer's lost count and what the sender logged at info and above once it took the packet
func sentOnce(t *testing.T, size int, probe bool, err error) (uint64, string) {
	t.Helper()
	var logs bytes.Buffer
	logtest.SetDefault(t, slog.New(slog.NewTextHandler(&logs, nil)))
	carried := make(chan struct{})
	peer := NewPeer("peer", func(int) (BatchSealer, error) { return passThrough, nil }, func([][]byte) error {
		close(carried)
		return err
	}, nil)
	place, reserveErr := peer.ReserveRawOrDrop(make([]byte, size), 41)
	if reserveErr != nil {
		t.Fatal(reserveErr)
	}
	if probe {
		place.MarkProbe()
	}
	if err := place.Send(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-carried:
	case <-time.After(deliveryTimeout):
		t.Fatalf("waited %s for the transmit", deliveryTimeout)
	}
	// the sender is done with the packet once Close returns
	peer.Close()
	return peer.SendFailed(), logs.String()
}

// a probe the host refused past the path has its answer, so it counts in no lost packet and warns of nothing
// a probe whose send failed otherwise is lost as any packet is
func TestProbeRefusedPastThePathIsNoFailure(t *testing.T) {
	report := &transport.PathMTUError{Endpoint: endpointTo(t, "198.51.100.1:4500"), MTU: 1280}
	const past = 1253
	for _, test := range []struct {
		name  string
		err   error
		lost  uint64
		warns bool
	}{
		{"bare report", report, 0, false},
		{"report then another failure", fmt.Errorf("transport: send ESP batch: %w, then %w", report, errors.New("no route")), 1, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			lost, logs := sentOnce(t, past, true, test.err)
			if lost != test.lost {
				t.Errorf("the peer counted %d packets lost, want %d", lost, test.lost)
			}
			if warned := strings.Contains(logs, "netstack send batch failed"); warned != test.warns {
				t.Errorf("the sender warned %t, want %t:\n%s", warned, test.warns, logs)
			}
		})
	}
}

// A probe refused past the path has a report, not transport acceptance or a
// failed send. Its caller must not start a loss deadline for the refused probe.
func TestPathRefusedProbeReportsTransportRefusal(t *testing.T) {
	report := &transport.PathMTUError{Endpoint: endpointTo(t, "198.51.100.1:4500"), MTU: 1280}
	peer := NewPeer("peer", func(int) (BatchSealer, error) { return passThrough, nil },
		func([][]byte) error { return report }, nil)
	t.Cleanup(peer.Close)
	place, err := peer.ReserveRawOrDrop(make([]byte, 1253), 41)
	if err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	failed := make(chan error, 1)
	place.MarkProbe()
	place.OnResult(func(err error) { result <- err })
	place.OnFailure(func(err error) { failed <- err })
	if err := place.Send(); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-result:
		if got != report {
			t.Errorf("probe completion was %v, want the path refusal", got)
		}
		select {
		case err := <-failed:
			t.Errorf("path refusal reported a failed send: %v", err)
		default:
		}
	case <-time.After(deliveryTimeout):
		t.Fatal("path-refused probe had no transport completion")
	}
}

// a send at a closed mux and a bare path report are said at debug, and their lost packets still count
// any other error warns, naming the count of packets the transport was handed and lost, which counts it
func TestSendAtAClosedMuxOrPastThePathWarnsNothing(t *testing.T) {
	report := &transport.PathMTUError{Endpoint: endpointTo(t, "198.51.100.1:4500"), MTU: 1280}
	for _, test := range []struct {
		name  string
		err   error
		warns bool
	}{
		{"closed mux", transport.ErrClosed, false},
		{"closed mux under the send", fmt.Errorf("transport: send ESP batch: %w: %w", transport.ErrClosed, net.ErrClosed), false},
		{"bare report", report, false},
		{"another failure", errors.New("sendto: network is unreachable"), true},
	} {
		t.Run(test.name, func(t *testing.T) {
			lost, logs := sentOnce(t, 1253, false, test.err)
			if lost != 1 {
				t.Errorf("the peer counted %d packets lost, want 1", lost)
			}
			if warned := strings.Contains(logs, "netstack send batch failed"); warned != test.warns {
				t.Errorf("the sender warned %t, want %t:\n%s", warned, test.warns, logs)
			}
			if test.warns && (!strings.Contains(logs, "send_failed_total=1") || strings.Contains(logs, "dropped_total")) {
				t.Errorf("the warning names another count than the packets the transport lost:\n%s", logs)
			}
		})
	}
}

// a peer warns of its first failed send at once and of the next one sendErrReportInterval after it, and of none between
func TestFailedSendWarningsAreASendErrorIntervalApart(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		var logs bytes.Buffer
		logtest.SetDefault(t, slog.New(slog.NewTextHandler(&logs, nil)))
		peer := NewPeer("peer", func(int) (BatchSealer, error) { return passThrough, nil }, func([][]byte) error { return nil }, nil)
		defer peer.Close()
		failure := errors.New("sendto: network is unreachable")
		warned := func() int { return bytes.Count(logs.Bytes(), []byte("netstack send batch failed")) }
		peer.noteSendError(failure, true)
		time.Sleep(sendErrReportInterval - time.Nanosecond)
		peer.noteSendError(failure, true)
		if got := warned(); got != 1 {
			t.Fatalf("two failures within %s warned %d times, want once", sendErrReportInterval, got)
		}
		time.Sleep(time.Nanosecond)
		peer.noteSendError(failure, true)
		if got := warned(); got != 2 {
			t.Errorf("a failure %s after the first warning left %d warnings in all, want two", sendErrReportInterval, got)
		}
	})(t)
}

// a batch whose seal failed never reached the transport, and its warning names the peer's dropped count, which counts it
func TestSealThatFailedWarnsWithTheDroppedCount(t *testing.T) {
	var logs bytes.Buffer
	logtest.SetDefault(t, slog.New(slog.NewTextHandler(&logs, nil)))
	peer := NewPeer("peer", func(int) (BatchSealer, error) {
		return func([][]byte, []byte, [][]byte) ([][]byte, error) { return nil, errors.New("the SA is gone") }, nil
	}, func([][]byte) error { return nil }, nil)
	place, err := peer.ReserveRawOrDrop(make([]byte, 100), 41)
	if err != nil {
		t.Fatal(err)
	}
	_ = place.Send()
	// the sender gives the budget back as it takes the batch, and has warned once Close returns
	waitForBudget(t, peer)
	peer.Close()
	if peer.Dropped() != 1 || peer.SendFailed() != 0 {
		t.Fatalf("the peer counted %d dropped and %d lost by the transport, want the one dropped", peer.Dropped(), peer.SendFailed())
	}
	if text := logs.String(); !strings.Contains(text, "dropped_total=1") || strings.Contains(text, "send_failed_total") {
		t.Errorf("the warning names another count than the dropped packets:\n%s", text)
	}
}

// the sender marks the peer once it hands the transport a data packet, which tells a search of the path that data flows
// a control packet alone leaves the mark off, and TakeSent takes it away
func TestSenderMarksTheDataItHandsTheTransport(t *testing.T) {
	peer := NewPeer("peer", func(int) (BatchSealer, error) { return passThrough, nil }, func([][]byte) error { return nil }, nil)
	t.Cleanup(peer.Close)
	if err := sendOrDrop(peer, []byte("control"), 41); err != nil {
		t.Fatal(err)
	}
	waitForBudget(t, peer)
	if peer.TakeSent() {
		t.Error("a control packet marked the peer as carrying data")
	}
	data := peer.reserveBatchNow(1, len("data"))
	data.append([]byte("data"), 0)
	if err := data.finish(); err != nil {
		t.Fatal(err)
	}
	waitForBudget(t, peer)
	if !peer.TakeSent() {
		t.Error("a data packet the transport took left the peer unmarked")
	}
	if peer.TakeSent() {
		t.Error("the mark outlived the call that took it")
	}
}

// TakeSent and TakePayload each report a data packet once, whichever is called first, and TakePayload no control packet
func TestSentDataIsMarkedForEachOfItsReaders(t *testing.T) {
	peer := NewPeer("peer", func(int) (BatchSealer, error) { return passThrough, nil }, func([][]byte) error { return nil }, nil)
	t.Cleanup(peer.Close)
	if err := sendOrDrop(peer, []byte("control"), 41); err != nil {
		t.Fatal(err)
	}
	waitForBudget(t, peer)
	if peer.TakePayload() {
		t.Error("a control packet marked the peer as carrying payload")
	}
	marks := []struct {
		name string
		take func() bool
	}{{"TakeSent", peer.TakeSent}, {"TakePayload", peer.TakePayload}}
	for range 2 {
		data := peer.reserveBatchNow(1, len("data"))
		data.append([]byte("data"), 0)
		if err := data.finish(); err != nil {
			t.Fatal(err)
		}
		waitForBudget(t, peer)
		for _, mark := range marks {
			if !mark.take() {
				t.Errorf("%s found no mark of a data packet the transport took", mark.name)
			}
			if mark.take() {
				t.Errorf("the mark outlived the call of %s that took it", mark.name)
			}
		}
		slices.Reverse(marks)
	}
}

// a reservation takes its place and its sequence range in one section of its peer's reserveMu
// so a second reservation on the peer, made while the first is parked in reserveFn, waits for the first
// and the wire carries the first's sequence numbers before the second's, as their places order them
func TestReservationsOverlappingOnOnePeerLeaveInReservationOrder(t *testing.T) {
	parked, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int64
	var next uint64
	carried := make(chan []uint64, 4)
	peer := NewPeer("peer", func(count int) (BatchSealer, error) {
		if calls.Add(1) == 1 {
			close(parked)
			<-release
		}
		first := next
		next += uint64(count)
		return func(raw [][]byte, _ []byte, out [][]byte) ([][]byte, error) {
			out = out[:0]
			for i := range raw {
				out = append(out, binary.BigEndian.AppendUint64(nil, first+uint64(i)))
			}
			return out, nil
		}, nil
	}, func(sealed [][]byte) error {
		var numbers []uint64
		for _, packet := range sealed {
			numbers = append(numbers, binary.BigEndian.Uint64(packet))
		}
		carried <- numbers
		return nil
	}, nil)
	t.Cleanup(peer.Close)

	var first, second *peerBatch
	firstReserved, secondReserved := make(chan struct{}), make(chan struct{})
	go func() { first = filled(peer, 2); close(firstReserved) }()
	<-parked
	// tried before the second reservation starts, so only the parked one can hold the section
	inSection := !peer.reserveMu.TryLock()
	if !inSection {
		peer.reserveMu.Unlock()
	}
	go func() { second = filled(peer, 2); close(secondReserved) }()
	if inSection {
		// the second has taken its budget and waits on the section the first holds
		waitUntil(t, "the second reservation to take its budget", func() bool { return peer.dataBudget.used.Load() == int64(2*dataCharge(2, 2)) })
	} else {
		// with no section held, the second takes its place and its sequence range before the first takes its range
		<-secondReserved
	}
	close(release)
	<-firstReserved
	<-secondReserved
	for _, b := range []*peerBatch{first, second} {
		if err := b.finish(); err != nil {
			t.Fatalf("an open peer refused the batch: %v", err)
		}
	}

	var wire []uint64
	for len(wire) < 4 {
		select {
		case numbers := <-carried:
			wire = append(wire, numbers...)
		case <-time.After(deliveryTimeout):
			t.Fatalf("the wire carried %v of the 4 packets reserved", wire)
		}
	}
	if !slices.Equal(wire, []uint64{0, 1, 2, 3}) {
		t.Errorf("the wire carried sequence numbers %v in reservation order, want them rising from 0", wire)
	}
}
