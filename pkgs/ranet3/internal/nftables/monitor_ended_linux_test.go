// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package nftables

import (
	"encoding/binary"
	"math"
	"slices"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// endedShort is how long a test waits for an end that does not come
const endedShort = 20 * time.Millisecond

// A chain, a rule or a set another writer makes under the scope's names, and a
// chain of the scope it renames out of them, is made since the generation of
// its transaction, and only once the monitor has read the transaction's end. A
// deletion, a flag on the table, what goes in another table or under another
// owner's names and the owner's own writes move the end alone.
func TestMonitorTellsTheLastTransactionThatMadeSomethingOfItsScope(t *testing.T) {
	const found = 1
	f := feedMonitorHolding(t, chainHandles{found: true})
	// moved is another writer's notification of that chain under a name outside the scope
	moved := func(kind int, generation uint32) []monitorRead {
		notice := chainNotice(kind, otherPort, Table, "elsewhere", found)
		binary.BigEndian.PutUint16(notice.datagram[unix.SizeofNlMsghdr+2:], uint16(generation))
		return []monitorRead{notice}
	}
	made := uint32(0)
	for i, step := range []struct {
		name  string
		makes bool
		reads func(generation uint32) []monitorRead
	}{
		{"the owner's install", false, func(g uint32) []monitorRead { return transaction(ownPort, g, installed...) }},
		{"another writer's rule", true, func(g uint32) []monitorRead { return transaction(otherPort, g, ruled...) }},
		{"another writer's flush of a chain", false, func(g uint32) []monitorRead { return transaction(otherPort, g, flushedChain...) }},
		{"another writer's chain", true, func(g uint32) []monitorRead {
			return transaction(otherPort, g, []notifications{exit(1, unix.NFT_MSG_NEWCHAIN, "forward")})
		}},
		{"another writer's deletion of the table", false, func(g uint32) []monitorRead { return transaction(otherPort, g, deleted...) }},
		{"another writer's set", true, func(g uint32) []monitorRead {
			return transaction(otherPort, g, []notifications{exit(1, unix.NFT_MSG_NEWSET, "flows4")})
		}},
		{"another writer's table of another name", false, func(g uint32) []monitorRead { return transaction(otherPort, g, flooded("flood0")...) }},
		{"another writer setting the table dormant", false, func(g uint32) []monitorRead { return transaction(otherPort, g, slept...) }},
		{"another owner's chains", false, func(g uint32) []monitorRead { return transaction(siblingPort, g, remade...) }},
		{"another writer's rename of a chain of the scope", true, func(g uint32) []monitorRead {
			return slices.Concat(moved(unix.NFT_MSG_NEWCHAIN, g), transaction(otherPort, g))
		}},
		{"another writer's deletion of that chain", false, func(g uint32) []monitorRead {
			return slices.Concat(moved(unix.NFT_MSG_DELCHAIN, g), transaction(otherPort, g))
		}},
	} {
		generation := uint32(i + 1)
		reads := step.reads(generation)
		for _, read := range reads[:len(reads)-1] {
			f.answer(t, read)
			if f.Ended(generation, 0) {
				t.Fatalf("%s reads as ended before its end was read", step.name)
			}
			if f.MadeSince(generation) {
				t.Fatalf("%s reads as made before its end was read", step.name)
			}
		}
		f.answer(t, reads[len(reads)-1])
		if step.makes {
			made = generation
		}
		if !f.Ended(generation, 0) {
			t.Errorf("%s does not read as ended behind its end", step.name)
		}
		if made != 0 && !f.MadeSince(made) || f.MadeSince(made+1) {
			t.Errorf("behind %s the last transaction that made something is not the one of generation %d", step.name, made)
		}
	}
	// the stamp of a transaction comes again with every 65536th behind it
	again := made + 1<<16
	for _, read := range transaction(ownPort, again, installed...) {
		f.answer(t, read)
	}
	if !f.Ended(again, 0) || f.MadeSince(made+1) {
		t.Errorf("behind the owner's install of generation %d the last transaction that made something is not the one of generation %d", again, made)
	}
}

// What the monitor read another writer make ahead of a loss was made in its own
// transaction, whichever end the monitor reads next. So it does not count since
// the owner's write behind it, and it does since its own generation where the
// loss is over in the middle of the commit.
func TestMonitorTellsWhatWasMadeAheadOfALossInItsOwnTransaction(t *testing.T) {
	loss, drain := []monitorRead{{err: unix.ENOBUFS}}, []monitorRead{drained}
	// the kernel skips the generation 0
	next := func(generation uint32) uint32 { return max(generation+1, 1) }
	for _, c := range []struct {
		name string
		// reads has a loss behind the first datagram of write, which makes a rule
		reads func(write, install []monitorRead) []monitorRead
	}{
		{"that took its end", func(write, install []monitorRead) []monitorRead {
			return slices.Concat(write[:1], loss, drain, install)
		}},
		{"that took its end and the owner's write", func(write, _ []monitorRead) []monitorRead {
			return slices.Concat(write[:1], loss, drain)
		}},
		{"over in the middle of it", func(write, install []monitorRead) []monitorRead {
			return slices.Concat(write[:1], loss, drain, write[1:], install)
		}},
		{"over behind its end", func(write, install []monitorRead) []monitorRead {
			return slices.Concat(write[:1], loss, write[1:], drain, install)
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			for _, made := range []uint32{5, math.MaxUint16 - 1, math.MaxUint16, math.MaxUint32} {
				own := next(made)
				last := next(own)
				f := feedMonitor(t)
				write := transaction(otherPort, made, append(slices.Clone(ruled), flushedChain...)...)
				for _, read := range append(c.reads(write, transaction(ownPort, own, installed...)), transaction(otherPort, last, flushedChain...)...) {
					f.answer(t, read)
				}
				if !f.Ended(last, 0) {
					t.Fatalf("the deletion of generation %d does not read as ended behind its end", last)
				}
				if since, sinceOwn := f.MadeSince(made), f.MadeSince(own); !since || sinceOwn {
					t.Errorf("a rule of generation %d reads as made since then %t and since the owner's write of generation %d %t, want true and false", made, since, own, sinceOwn)
				}
			}
		})
	}
	// a whole write behind one whose end was lost counts since its own generation
	f := feedMonitor(t)
	for _, read := range slices.Concat(transaction(otherPort, 5, ruled...)[:1], loss, drain, transaction(otherPort, 6, ruled...)) {
		f.answer(t, read)
	}
	if !f.Ended(6, 0) || !f.MadeSince(6) {
		t.Error("another writer's rule of generation 6 does not read as made since then behind one of generation 5 whose end was lost")
	}
}

// Ended waits for the end of the transaction it is asked for, takes a later
// one's for it, and gives up at its bound
func TestMonitorWaitsForTheEndOfATransaction(t *testing.T) {
	f := feedMonitor(t)
	if f.Ended(1, endedShort) {
		t.Fatal("a transaction reads as ended before the monitor read any")
	}
	ended := make(chan bool, 1)
	go func() { ended <- f.Ended(3, monitorWait) }()
	for _, read := range transaction(otherPort, 2) {
		f.answer(t, read)
	}
	select {
	case <-ended:
		t.Fatal("the end of an earlier transaction ended the wait")
	case <-time.After(endedShort):
	}
	for _, read := range transaction(otherPort, 4) {
		f.answer(t, read)
	}
	select {
	case got := <-ended:
		if !got {
			t.Fatal("the wait gave up behind the end of a later transaction")
		}
	case <-time.After(monitorWait):
		t.Fatal("the wait goes on behind the end of a later transaction")
	}
}

// The generation wraps past its last value to 1, since the kernel skips 0, and
// a monitor that has read nothing is behind every one
func TestMonitorComparesGenerationsPastTheirWrap(t *testing.T) {
	m := &Monitor{}
	for _, generation := range []uint32{1, math.MaxInt32, math.MaxInt32 + 2, math.MaxUint32} {
		if m.Ended(generation, 0) || m.MadeSince(generation) {
			t.Errorf("generation %d reads as ended or made since before the monitor read any", generation)
		}
	}
	m.ended.Store(math.MaxUint32)
	if m.Ended(1, 0) {
		t.Error("the generation behind the wrap reads as ended at the one ahead of it")
	}
	m.ended.Store(1)
	if !m.Ended(math.MaxUint32, 0) {
		t.Error("the generation ahead of the wrap does not read as ended behind it")
	}
}
