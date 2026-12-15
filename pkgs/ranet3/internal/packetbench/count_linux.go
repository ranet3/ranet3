// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"encoding/binary"
	"errors"
	"time"
)

func header(b []byte, run, flow uint32, seq uint64) {
	binary.BigEndian.PutUint32(b, run)
	binary.BigEndian.PutUint32(b[4:], flow)
	binary.BigEndian.PutUint64(b[8:], seq)
}

type counts struct {
	Sent      uint64        `json:"sent"`
	Unique    uint64        `json:"unique"`
	Lost      uint64        `json:"lost"`
	Late      uint64        `json:"late"`
	Repeated  uint64        `json:"repeated"`
	Reordered uint64        `json:"reordered"`
	Foreign   uint64        `json:"foreign"`
	Pairs     uint64        `json:"pairs"`
	Gap       time.Duration `json:"gap_ns"`
}

type counter struct {
	counts
	run, flow   uint32
	limit, next uint64
	seen        []uint64
	last        time.Time
	invalid     bool
}

func newCounter(run, flow uint32, limit uint64) *counter {
	return &counter{run: run, flow: flow, limit: limit, seen: make([]uint64, (limit+63)/64)}
}

func (c *counter) record(b []byte, end, now time.Time) {
	if binary.BigEndian.Uint32(b) != c.run {
		c.Foreign++
		return
	}
	if !now.Before(end.Add(drain)) {
		return
	}
	seq := binary.BigEndian.Uint64(b[8:])
	if binary.BigEndian.Uint32(b[4:]) != c.flow || seq >= c.limit {
		c.invalid = true
		return
	}
	word, bit := seq/64, uint64(1)<<(seq%64)
	if c.seen[word]&bit != 0 {
		c.Repeated++
		return
	}
	c.seen[word] |= bit
	c.Unique++
	if !now.Before(end) {
		c.Late++
		now = end
	}
	if seq < c.next {
		c.Reordered++
	} else {
		c.next = seq + 1
	}
	if now.After(c.last) {
		c.Gap = max(c.Gap, now.Sub(c.last))
		c.last = now
	}
}

func (c *counter) finish(sent uint64, end time.Time) (counts, error) {
	// Each sender stops at its first error, so only a contiguous prefix was sent.
	if c.invalid || c.next > sent || sent > c.limit {
		return counts{}, errors.New("packet outside the sent range")
	}
	c.Gap = max(c.Gap, end.Sub(c.last))
	c.Sent, c.Lost = sent, sent-c.Unique
	return c.counts, nil
}
