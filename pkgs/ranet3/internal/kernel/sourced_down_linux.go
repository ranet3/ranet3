// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"errors"
	"log/slog"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/nftables"
)

// sourcedWhole is a read that found the filter as this run wrote it: the
// generation it began at, 0 where there was none, the monitor's count of stops
// then, and the handle of the table it was read in
type sourcedWhole struct {
	generation uint32
	stops      uint64
	table      uint64
}

// sourcedReason is why a pass leaves the filter as it found it, and what it
// found, both empty where the filter reads as written
type sourcedReason struct{ why, found string }

// list is the flags of the table and the filter's chains as w's socket lists
// them
func (w *sourcedWatch) list() (map[uint8]uint32, nftables.Readback, error) {
	tables, err := nftables.Tables(w.conn, nftables.Table)
	if err != nil {
		return nil, nftables.Readback{}, err
	}
	read, err := sourcedContents.Read(w.conn, tables, unix.NFPROTO_INET, sourcedScope)
	return tables, read, err
}

// deleted is whether another writer deleted all of s, which this run wrote,
// from the table it was last read in, which stands with no flag, and the
// generation that holds at. A dump can miss a transaction the generation
// already counts, so a list that finds s gone counts only behind the end of
// that transaction on the monitor, which also tells whether anybody else wrote
// the chains since the last read that found s. One that finds s counts ahead
// of that end too, since a transaction it missed is one since that read.
func (w *sourcedWatch) deleted(s sourcedFilter, list func() (map[uint8]uint32, nftables.Readback, error)) (generation uint32, deleted bool, left sourcedReason) {
	unread := func(err error) (uint32, bool, sourcedReason) {
		return 0, false, sourcedReason{sourcedUnread, err.Error()}
	}
	generation, err := w.conn.Generation()
	if err != nil {
		return unread(err)
	}
	within := sourcedEndWait
	// no wait where no whole read stands, so that no write can follow, where the monitor reads nothing that could end it, or where the generation has not moved since that read
	if _, reading := w.monitor.Reading(); w.whole.generation == 0 || !reading || generation == w.whole.generation {
		within = 0
	}
	ended := w.monitor.Ended(generation, within)
	stops, reading := w.monitor.Reading()
	table, err := nftables.TableHandle(w.conn, unix.NFPROTO_INET, nftables.Table)
	if err != nil {
		return unread(err)
	}
	tables, read, err := list()
	if err != nil {
		return unread(err)
	}
	fault, err := s.fault(w.conn, read)
	if err != nil {
		return unread(err)
	}
	if fault == "" {
		w.whole = sourcedWhole{generation: generation, stops: stops, table: table}
		return 0, false, sourcedReason{}
	}
	flags, stands := tables[unix.NFPROTO_INET]
	switch {
	case !stands:
		return 0, false, sourcedReason{sourcedNoTable, fault}
	case flags != 0:
		return 0, false, sourcedReason{sourcedFlagged, fault}
	case read.Held:
		return 0, false, sourcedReason{sourcedStands, fault}
	case w.whole.generation == 0:
		// ahead of the end, so that the reason does not change with when that comes
		return 0, false, sourcedReason{sourcedNotOurs, fault}
	case !ended:
		return 0, false, sourcedReason{sourcedBehind, fault}
	case !reading || stops != w.whole.stops || w.monitor.MadeSince(w.whole.generation):
		return 0, false, sourcedReason{sourcedNotOurs, fault}
	case table == 0 || table != w.whole.table:
		return 0, false, sourcedReason{sourcedOtherTable, fault}
	}
	return generation, true, sourcedReason{}
}

// again is the transaction that writes s where none of its chains stands. The
// kernel refuses it whole beside any of them, and where the table is gone,
// which it does not make.
func (s sourcedFilter) again() ([]nftables.Request, error) {
	var requests []nftables.Request
	for _, chain := range sourcedContents.Chains {
		made := chain.Create(unix.NFPROTO_INET)
		made.Flags |= unix.NLM_F_EXCL
		requests = append(requests, made)
	}
	return sourcedRequests(requests, sourcedContents.Chains, s.lines(nftables.Table))
}

// putSourcedBack writes s, which deleted found gone at generation, once
func (p *netlinkPlatform) putSourcedBack(w *sourcedWatch, s sourcedFilter, generation uint32) sourcedReason {
	requests, err := s.again()
	if err == nil {
		err = p.sourcedFilterHeld.WriteAt(w.conn, requests, generation)
	}
	return w.wrote(s, err)
}

// wrote tells of the write of s that answered err, and is why s is left. A
// write the kernel refused changed nothing, so the last reason and the last whole
// read stand, and one refused at each pass is warned of once. Any other is told
// ahead of its reading back and ends both, which were of the filter deleted ahead
// of it, also where its answer was lost. The reading back is judged as any read
// is, so the filter written counts as this run's only once a read found it whole.
func (w *sourcedWatch) wrote(s sourcedFilter, err error) sourcedReason {
	_, unanswered := errors.AsType[*nftables.CommitUnknown](err)
	switch {
	case unanswered:
		slog.Warn(sourcedUnanswered, "err", err)
	case err != nil:
		return sourcedReason{sourcedUnwritten, err.Error()}
	default:
		slog.Warn(sourcedPutBack)
	}
	w.whole, w.left = sourcedWhole{}, ""
	_, _, left := w.deleted(s, w.list)
	return left
}

// mendSourcedFilter puts the last filter stood back where a stopped pass read it
// whole since and another writer deleted all of it, and leaves anything else it
// finds, with a warning where the reason is not the last pass's. It returns no
// error, since a pass that leaves the filter is owed no retry of its own.
func (p *netlinkPlatform) mendSourcedFilter() {
	w, s := p.sourcedWatch, p.sourcedFilterStood
	if w == nil || s.tun == "" {
		return
	}
	generation, deleted, left := w.deleted(s, w.list)
	if deleted {
		left = p.putSourcedBack(w, s, generation)
	}
	if left.why != "" && left.why != w.left {
		slog.Warn(sourcedNotPutBack, "reason", left.why, "found", left.found)
	}
	w.left = left.why
}

// forgetSourcedFilter ends what the stopped passes read of the filter
func (p *netlinkPlatform) forgetSourcedFilter() {
	if w := p.sourcedWatch; w != nil {
		w.whole, w.left = sourcedWhole{}, ""
	}
}
