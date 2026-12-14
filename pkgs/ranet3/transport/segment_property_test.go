// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux

package transport

import (
	"bytes"
	"net"
	"slices"
	"testing"

	"hegel.dev/go/hegel"

	"ranet3.com/pkgs/ranet3/internal/pbt"
)

// segmentSizes hold an empty datagram, small ones, one a 1500 byte path carries, one of which two fit a message, and the largest
var segmentSizes = []int{100, 0, 1, 99, 1436, 30000, 65507}

// however a batch's datagrams lie in memory, its messages carry each of them once, in order and from where it lies
// every message holds datagrams that may share one and ends only where the next may not, but for a run in several buffers of fewer than the least that are joined, and any at a least of 1, which goes one buffer to a message
// datagrams next to each other lie in one buffer, and each message carries the pin and its own segment size and no other control message
// the batch holds no buffer that no message carries, so a write that clears the messages' buffers lets go of every datagram
func TestMessagesCarryEveryDatagramFromWhereItLies(t *testing.T) {
	to := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 4500}
	pins := [][]byte{nil, arrivedFrom("198.51.100.1:4500", "192.0.2.10", 2).control}
	batch := newUDPSendBatch()
	pbt.Check(t, func(ht *hegel.T) {
		var packets [][]byte
		// adjoins holds whether each datagram starts where the one before it ends
		var adjoins []bool
		for range hegel.Draw(ht, pbt.Spanning(1, 6)) {
			size := hegel.Draw(ht, hegel.SampledFrom(segmentSizes))
			run := equalRun(hegel.Draw(ht, pbt.Spanning(1, min(70, 2*65507/max(size, 1)))), size)
			last := len(run) - 1
			run[last] = run[last][:hegel.Draw(ht, pbt.Spanning(0, size))]
			switch hegel.Draw(ht, hegel.SampledFrom([]string{"adjacent", "apart", "one buffer"})) {
			case "apart":
				run = apart(run)
				adjoins = append(adjoins, make([]bool, len(run))...)
			case "one buffer":
				run = slices.Repeat(run[:1:1], len(run))
				adjoins = append(adjoins, make([]bool, len(run))...)
			default:
				for i := range run {
					adjoins = append(adjoins, i != 0)
				}
			}
			packets = append(packets, run...)
		}
		packets = packets[:min(len(packets), espSendBatch)]
		pin, least := hegel.Draw(ht, hegel.SampledFrom(pins)), hegel.Draw(ht, hegel.SampledFrom([]int{leastIPv4Segments, 2, 1, 0}))
		sizes := make([]int, len(packets))
		for i, packet := range packets {
			sizes[i] = len(packet)
		}

		// ends are where the messages end
		var ends []int
		for at := 0; at < len(sizes); {
			end := at + 1
			if least != 0 {
				end = joinedEnd(sizes, adjoins, at, least)
			}
			at = end
			ends = append(ends, at)
		}
		clear(batch.buffers[:])
		n := batch.prepare(packets, to, pin, least)
		if got := batch.ends[:n]; !slices.Equal(got, ends) {
			ht.Fatalf("the messages of sizes %v with a least of %d end at datagrams %v, want %v", sizes, least, got, ends)
		}
		start := 0
		for i := range n {
			m, end := &batch.messages[i], batch.ends[i]
			control := slices.Clone(pin)
			if end-start > 1 {
				control = appendUDPSegment(control, sizes[start])
			}
			if !bytes.Equal(m.OOB, control) || m.Addr != to {
				ht.Fatalf("message %d goes to %v with control %x, want %v and %x", i, m.Addr, m.OOB, to, control)
			}
			// each buffer is followed from its first byte, so a datagram copied anywhere else is no byte of it
			buffer, offset := 0, 0
			for d := start; d < end; d++ {
				if d != start && !adjoins[d] {
					if offset != len(m.Buffers[buffer]) {
						ht.Fatalf("buffer %d of message %d runs %d bytes past datagram %d", buffer, i, len(m.Buffers[buffer])-offset, d-1)
					}
					buffer, offset = buffer+1, 0
				}
				if buffer == len(m.Buffers) || len(m.Buffers[buffer])-offset < sizes[d] {
					ht.Fatalf("message %d of sizes %v has no room for datagram %d in buffer %d", i, sizes, d, buffer)
				}
				if sizes[d] != 0 && &m.Buffers[buffer][offset] != &packets[d][0] {
					ht.Fatalf("message %d carries datagram %d from memory it does not lie in", i, d)
				}
				offset += sizes[d]
			}
			if buffer != len(m.Buffers)-1 || offset != len(m.Buffers[buffer]) {
				ht.Fatalf("message %d holds more than its datagrams %d to %d", i, start, end)
			}
			start = end
		}
		for i := range n {
			clear(batch.messages[i].Buffers)
		}
		if i := slices.IndexFunc(batch.buffers[:], func(b []byte) bool { return b != nil }); i != -1 {
			ht.Fatalf("the batch of sizes %v with a least of %d holds buffer %d, which no message carries", sizes, least, i)
		}
		if start != len(packets) {
			ht.Fatalf("the messages carry %d of %d datagrams", start, len(packets))
		}
	})
}

// equalRun cuts count datagrams of size from one allocation, unnumbered, since a size may be too short for a number
func equalRun(count, size int) [][]byte {
	storage := make([]byte, count*size)
	run := make([][]byte, count)
	for i := range run {
		run[i] = storage[i*size : (i+1)*size]
	}
	return run
}
