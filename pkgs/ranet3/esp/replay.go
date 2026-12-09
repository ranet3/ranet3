// SPDX-FileCopyrightText: 2026 Nick Cao
// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: MIT AND FSL-1.1-ALv2

package esp

import (
	"errors"
	"fmt"
)

var (
	// ErrSequenceZero is a packet with sequence number 0, which no sender sends
	ErrSequenceZero = errors.New("esp: sequence number 0 is invalid")
	// ErrTooOld is a sequence number the window's width or more behind the highest one committed
	ErrTooOld = errors.New("esp: sequence number too old")
	// ErrReplayed is a sequence number the window holds as committed
	ErrReplayed = errors.New("esp: sequence number replayed")
)

// replayWindow is an XFRM-style circular anti-replay bitmap. A zero window
// disables replay checking, matching strongSwan's replay_window = 0 behavior.
type replayWindow struct {
	window uint32
	last   uint32
	mask   []uint64
}

func newReplayWindow(window uint32) replayWindow {
	return replayWindow{window: window, mask: make([]uint64, (uint64(window)+63)/64)}
}

func (w *replayWindow) check(seq uint32) error {
	if w.window == 0 {
		return nil
	}
	if seq == 0 {
		return ErrSequenceZero
	}
	if w.last == 0 || seq > w.last {
		return nil
	}
	diff := w.last - seq
	if diff >= w.window {
		return fmt.Errorf("%w: %d is %d or more behind %d", ErrTooOld, seq, w.window, w.last)
	}
	if w.set(w.bit(w.last, diff)) {
		return fmt.Errorf("%w: %d", ErrReplayed, seq)
	}
	return nil
}

func (w *replayWindow) commit(seq uint32) {
	if w.window == 0 {
		return
	}
	var bit uint32
	if w.last == 0 {
		w.last, bit = seq, (seq-1)%w.window
	} else if seq > w.last {
		diff := seq - w.last
		if diff >= w.window {
			clear(w.mask)
		} else {
			w.clearRange((w.last-1)%w.window+1, diff-1)
		}
		w.last, bit = seq, (seq-1)%w.window
	} else {
		bit = w.bit(w.last, w.last-seq)
	}
	w.mark(bit)
}

// clearRange clears n bits from start, wrapping at the window. The positions a
// forward jump skips are one or two contiguous runs, so they come out as two
// partial words and one memclr.
//
// A peer chooses how far to jump, so it chooses how much of this it pays for,
// on the per-session commit emitter, which is single-threaded and holds the
// inbound SA's lock. Sequence numbers just under a window apart are the worst
// case: they skip the whole window on every packet and miss the full-clear
// path by one.
func (w *replayWindow) clearRange(start, n uint32) {
	if n == 0 {
		return
	}
	start %= w.window
	if start+n > w.window {
		head := w.window - start
		w.clearSpan(start, head)
		w.clearSpan(0, n-head)
		return
	}
	w.clearSpan(start, n)
}

// clearSpan clears n bits from start without wrapping.
//
// clearRange returns early on n == 0 and its wrap split gives both halves a
// positive length, so the guard below is unreachable from there. It stays
// because the arithmetic that follows it does not survive a zero: (end-1)/64
// underflows and indexes past the mask.
func (w *replayWindow) clearSpan(start, n uint32) {
	if n == 0 {
		return
	}
	end := start + n
	first, last := start/64, (end-1)/64
	if first == last {
		w.mask[first] &^= (^uint64(0) >> (64 - n)) << (start % 64)
		return
	}
	if offset := start % 64; offset != 0 {
		w.mask[first] &^= ^uint64(0) << offset
		first++
	}
	if tail := end % 64; tail != 0 {
		w.mask[last] &^= ^uint64(0) >> (64 - tail)
		last--
	}
	if first <= last {
		clear(w.mask[first : last+1])
	}
}

func (w *replayWindow) bit(last, diff uint32) uint32 {
	pos := (last - 1) % w.window
	return (pos + w.window - diff) % w.window
}
func (w *replayWindow) set(bit uint32) bool { return w.mask[bit/64]&(uint64(1)<<(bit%64)) != 0 }
func (w *replayWindow) mark(bit uint32)     { w.mask[bit/64] |= uint64(1) << (bit % 64) }
