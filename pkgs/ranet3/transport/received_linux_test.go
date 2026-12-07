// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package transport

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const (
	// groSegments is how many datagrams each send of the GRO test and benchmark carries in one UDP_SEGMENT message
	groSegments = 40
	// groBenchSegments is the datagrams of each message the GRO benchmark sends, as many as an older kernel's UDP_SEGMENT takes
	groBenchSegments = gsoMaxSegments
	// groBenchWindow is how many of its messages the GRO benchmark lets the hub hold unread before it sends another, which keeps the socket's buffer from dropping any
	groBenchWindow = 64
	// groBenchSize is the size of each datagram the GRO benchmark sends, so that groBenchSegments of them fit the 64 KiB of one UDP_SEGMENT message
	groBenchSize = 1000
	// groSPI is the SPI the GRO test and benchmark send on
	groSPI = 0x4242
	// wholeSize is the size of each datagram of the whole-message test, so that 128 of them fit one UDP_SEGMENT send
	wholeSize = 400
)

// groPair is a socket of a bind as a hub opens it, UDP_GRO on, and a bind sending to it over loopback with UDP_SEGMENT
func groPair(tb testing.TB) (*udpSocket, packetBind, Endpoint) {
	tb.Helper()
	bind, _, port, err := openPacketBind(0, testPrepare(), nil, nil)
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { _ = bind.Close() })
	socket := bind.(*udpBind).v4
	if socket == nil {
		tb.Skip("IPv4 unavailable")
	}
	sender, _, _, err := openPacketBind(0, testPrepare(), nil, nil)
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { _ = sender.Close() })
	endpoint, err := sender.ParseEndpoint((&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)}).String())
	if err != nil {
		tb.Fatal(err)
	}
	return socket, sender, endpoint
}

// tagged is count ESP datagrams of size on groSPI, each tagged with mark and its index
func tagged(count, size int, mark byte) [][]byte {
	storage := make([]byte, count*size)
	packets := make([][]byte, count)
	for i := range packets {
		packets[i] = storage[i*size : (i+1)*size]
		binary.BigEndian.PutUint32(packets[i], groSPI)
		packets[i][4], packets[i][5] = mark, byte(i)
	}
	return packets
}

// a GRO read lies in a block of the hub's pool, and a block a batch still holds is not read into again, and its bytes stay those of the first read while the kernel writes the next into a fresh block the read points it at
// a block nothing holds any more is read into again in place
func TestGROReadLeavesAHeldBlockAlone(t *testing.T) {
	socket, sender, endpoint := groPair(t)
	messages := receiveVector(pairReadMessages)
	reader := newUDPReader(socket.raw, messages)
	receive := socket.walk(messages, reader.read)
	var pool blockPool
	bufs, sizes, endpoints, records := make([][]byte, espSendBatch), make([]int, espSendBatch), make([]Endpoint, espSendBatch), make([]receiveRecord, espSendBatch)
	// read sends count datagrams marked mark and reads them, each from the one block it answers
	read := func(mark byte) *rxBlock {
		t.Helper()
		if err := sender.Send(tagged(groSegments, 100, mark), endpoint); err != nil {
			t.Fatal(err)
		}
		var block *rxBlock
		for received := 0; received < groSegments; {
			n, err := receive(&pool, bufs, sizes, endpoints, records, new(refusals))
			if err != nil {
				t.Fatal(err)
			}
			for i := range n {
				if bufs[i][4] != mark || int(bufs[i][5]) != received+i {
					t.Fatalf("datagram %d of the send marked %c reads %c %d", received+i, mark, bufs[i][4], bufs[i][5])
				}
				if block == nil {
					block = records[i].block
				}
				if records[i].block != block {
					t.Fatalf("the send marked %c was read into more than one block, so GRO did not coalesce it", mark)
				}
			}
			received += n
		}
		return block
	}
	first := read('a')
	first.retain()
	second := read('b')
	if second == first {
		t.Fatal("the read went into a block a batch holds")
	}
	if got := &messages[0].Buffers[0][0]; reader.iovecs[0].Base != got || got != &second.data[0] {
		t.Error("the kernel was not pointed at the fresh block the message took")
	}
	for i := range groSegments {
		if datagram := first.data[i*100:]; datagram[4] != 'a' || int(datagram[5]) != i {
			t.Fatalf("datagram %d of the held block reads %c %d once the next read is done", i, datagram[4], datagram[5])
		}
	}
	if got := first.refs.Load(); got != 1 {
		t.Errorf("the held block counts %d references once the reader let go of it, want the batch's", got)
	}
	if third := read('c'); third != second {
		t.Error("a block nothing holds was not read into again")
	}
	first.release()
}

// BenchmarkHubReceivesGRO is a hub's receive path from the socket to a batch released, over loopback, one message of groBenchSegments datagrams an op
// a sender seals nothing and sends datagrams on a registered SPI with UDP_SEGMENT, which the hub's socket coalesces back, and a drain takes and releases each batch as the workers would
// it reports the datagrams a second the hub took, what it allocated, and the collector's cycles for each million datagrams
func BenchmarkHubReceivesGRO(b *testing.B) {
	hub, err := NewHub(0, Runtime{Prepare: testPrepare()})
	if err != nil {
		b.Fatal(err)
	}
	defer hub.Close()
	mux, err := hub.NewMux(net.IPv4(127, 0, 0, 1), 9)
	if err != nil {
		b.Fatal(err)
	}
	if err := mux.RegisterESP(groSPI); err != nil {
		b.Fatal(err)
	}
	sender, _, _, err := openPacketBind(0, testPrepare(), nil, nil)
	if err != nil {
		b.Fatal(err)
	}
	defer sender.Close()
	endpoint, err := sender.ParseEndpoint((&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(hub.port)}).String())
	if err != nil {
		b.Fatal(err)
	}
	packets := tagged(groBenchSegments, groBenchSize, 'g')
	// taken carries the datagrams of each batch the drain released
	taken := make(chan int, espChanSize)
	go func() {
		for {
			batch, err := mux.RecvESPBatchConcurrent()
			if err != nil {
				close(taken)
				return
			}
			n := len(batch.Packets())
			batch.Release()
			select {
			case taken <- n:
			case <-mux.Done():
				return
			}
		}
	}()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	b.SetBytes(groBenchSegments * groBenchSize)
	b.ReportAllocs()
	b.ResetTimer()
	start := time.Now()
	sent, received := 0, 0
	for b.Loop() {
		for sent-received >= groBenchWindow*groBenchSegments {
			received += <-taken
		}
		if err := sender.Send(packets, endpoint); err != nil {
			b.Fatal(err)
		}
		sent += groBenchSegments
	}
	for received < sent-int(droppedTotal(hub)) {
		select {
		case n := <-taken:
			received += n
		case <-time.After(arrivalBudget):
			b.Fatalf("the hub took %d of %d datagrams, and dropped %d", received, sent, droppedTotal(hub))
		}
	}
	elapsed := time.Since(start)
	b.StopTimer()
	runtime.ReadMemStats(&after)
	b.ReportMetric(float64(received)/elapsed.Seconds(), "datagrams/s")
	b.ReportMetric(float64(after.NumGC-before.NumGC)*1e6/float64(received), "gc/Mdatagram")
}

// UDP_SEGMENT sends over loopback of 40 datagrams and then twice 64, or twice 128 where the kernel takes that many in one send, reach a socket with UDP_GRO as one message each
// read together, each message goes out whole in one call of the hub's receive loop, the one of 40 alone where the next does not fit beside it, and the session is charged each buffer once
func TestCoalescedMessageGoesOutWholeInOneCall(t *testing.T) {
	for _, segments := range []int{64, 128} {
		t.Run(fmt.Sprintf("%d datagrams", segments), func(t *testing.T) {
			// loopback hands the receiving socket each send at once unless the kernel defers its receive work, so a try whose first read missed a message is made again
			for range 5 {
				if wholeMessages(t, []int{40, segments, segments}) {
					return
				}
			}
			t.Fatal("no read of 5 tries held the three messages together")
		})
	}
}

// wholeMessages sends a message of each count of datagrams over loopback to a socket with UDP_GRO, and a hub's receive loop reads them through walk once every send is queued
// it reports false when the first read held fewer than all the messages, and otherwise checks each message went out in one call, a call ended where the next message did not fit beside it, and each buffer was charged once
func wholeMessages(t *testing.T, counts []int) bool {
	t.Helper()
	bind, _, port, err := openPacketBind(0, testPrepare(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = bind.Close() })
	socket := bind.(*udpBind).v4
	if socket == nil {
		t.Skip("IPv4 unavailable")
	}
	conn, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	total := 0
	for mark, count := range counts {
		payload := make([]byte, count*wholeSize)
		for i := range count {
			datagram := payload[i*wholeSize:]
			binary.BigEndian.PutUint32(datagram, groSPI)
			datagram[4], datagram[5] = byte(mark), byte(i)
		}
		if _, _, err := conn.WriteMsgUDP(payload, appendUDPSegment(nil, wholeSize), nil); err != nil {
			if count > gsoMaxSegments && errors.Is(err, unix.EINVAL) {
				t.Skipf("the kernel refuses %d datagrams in one UDP_SEGMENT send: %v", count, err)
			}
			t.Fatal(err)
		}
		total += count
	}
	start := make(chan struct{})
	messages := receiveVector(espSendBatch)
	reader := newUDPReader(socket.raw, messages)
	var mu sync.Mutex
	var reads []int
	var calls [][]byte
	walk := socket.walk(messages, func() (int, error) {
		n, err := reader.read()
		mu.Lock()
		reads = append(reads, n)
		mu.Unlock()
		return n, err
	})
	receive := func(pool *blockPool, bufs [][]byte, sizes []int, endpoints []Endpoint, records []receiveRecord, refused *refusals) (int, error) {
		<-start
		n, err := walk(pool, bufs, sizes, endpoints, records, refused)
		if n != 0 {
			marks := make([]byte, n)
			for i := range n {
				marks[i] = bufs[i][4]
			}
			mu.Lock()
			calls = append(calls, marks)
			mu.Unlock()
		}
		return n, err
	}
	network := NewMemoryNetwork()
	p := network.hold(netip.Addr{})
	hub := startHub(&memoryBind{network: network, port: p}, []receiveFunc{receive}, p.port, Runtime{})
	defer hub.Close()
	mux, err := hub.NewMux(net.IPv4(127, 0, 0, 1), 9)
	if err != nil {
		t.Fatal(err)
	}
	if err := mux.RegisterESP(groSPI); err != nil {
		t.Fatal(err)
	}
	close(start)
	var held []*Received
	defer func() {
		for _, b := range held {
			b.Release()
		}
	}()
	buffers := make(map[*rxBlock]int)
	for datagrams, deadline := 0, time.Now().Add(arrivalBudget); datagrams < total; {
		select {
		case b := <-mux.espCh:
			held, datagrams = append(held, b), datagrams+len(b.packets)
			for _, block := range b.blocks {
				buffers[block]++
			}
		case <-time.After(time.Until(deadline)):
			t.Fatalf("the session queued %d of %d datagrams, the hub dropped %d", datagrams, total, droppedTotal(hub))
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if reads[0] != len(counts) {
		t.Logf("the first read held %d of the %d messages, so the try is made again", reads[0], len(counts))
		return false
	}
	// the calls of one read a walk handing out whole messages makes: each takes messages while the next fits beside them
	var want []int
	for _, count := range counts {
		if len(want) == 0 || want[len(want)-1]+count > espSendBatch {
			want = append(want, 0)
		}
		want[len(want)-1] += count
	}
	shape := make([]int, len(calls))
	for call, marks := range calls {
		shape[call] = len(marks)
	}
	if !slices.Equal(shape, want) {
		t.Fatalf("the calls handed out %v datagrams, want %v", shape, want)
	}
	in := make(map[byte]int)
	for call, marks := range calls {
		for _, mark := range marks {
			if first, ok := in[mark]; ok && first != call {
				t.Fatalf("the message of %d datagrams went out over calls %d and %d", counts[mark], first, call)
			}
			in[mark] = call
		}
	}
	for _, holders := range buffers {
		if holders != 1 {
			t.Fatalf("a buffer lies in %d batches", holders)
		}
	}
	charged := 0
	for _, b := range held {
		charged += b.charge
	}
	if want := len(held)*batchBytes + len(counts)*readBufferSize; len(buffers) != len(counts) || charged != want || mux.espHeld.Load() != int64(want) {
		t.Fatalf("%d batches hold %d buffers, charged %d and the session %d, want the %d buffers once, %d", len(held), len(buffers), charged, mux.espHeld.Load(), len(counts), want)
	}
	return true
}
