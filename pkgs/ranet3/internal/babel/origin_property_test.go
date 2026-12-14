// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package babel

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"hegel.dev/go/hegel"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/internal/logtest"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/internal/pbt"
)

// originSteps is the longest run of moves one case makes, which keeps every seqno of a case within 32768 of the others
const originSteps = 12

// the moves a case draws, by index
const (
	// originStart ends the running process, where one runs, and starts the next from what the disk holds
	originStart = iota
	// originCrash ends the running process, which writes nothing, as a clean stop writes nothing
	originCrash
	// originRun runs the speaker of the running process again, as ranet3 down and up do after its first run
	originRun
	// originRequests answers a drawn number of seqno requests asking past the seqno in use, one per packet
	originRequests
	// originToLimit answers such requests until the seqno in use is the limit the process holds itself to
	originToLimit
	// originStale answers a request asking for the seqno in use, which owes no raise
	originStale
	// originAnswer has the disk answer a save it stalled
	originAnswer
	// originPowerLoss ends the running process, where one runs, and leaves the disk holding what was last synced
	originPowerLoss
	originMoves
)

var originMoveNames = [originMoves]string{"start", "crash", "run", "requests", "requests up to the limit", "stale request", "disk answers", "power loss"}

// what a save the speaker asks for does, by index
const (
	saveWritten = iota
	// saveFailed writes nothing and says so, as a full or read-only disk does
	saveFailed
	// saveUnsure says it failed with the limit in the file a restart reads and not synced, as a directory that will not sync does
	saveUnsure
	// saveCrashedBefore ends the process before the limit reaches the disk
	saveCrashedBefore
	// saveCrashedAfter ends the process with the limit synced, before the speaker hears of it
	saveCrashedAfter
	saveOutcomes
	// saveStalled does one of the others once the disk answers
	saveStalled = saveOutcomes
)

var (
	// originPrefix is the prefix the node originates and is asked for seqnos of
	originPrefix = netip.MustParsePrefix("fd00:5::/64")
	// originRouterID is the router id a disk drawn at the start of a case holds
	originRouterID = [8]byte{0x72, 0x61, 0x6e, 0x65, 0x74, 0x33, 0, 1}
	// errDiskFull comes back from a failed save
	errDiskFull = errors.New("no space left on device")
)

// before is the order of RFC 8966 section 3.2.1 as the section writes it, s < later
func before(s, later uint16) bool {
	gap := (int(later) - int(s)) & 0xffff
	return 0 < gap && gap < 32768
}

// originDisk is the state file as persist sees it, each save doing what the case drew for it
type originDisk struct {
	mu sync.Mutex
	// visible is the file a restart reads, and synced the one a power loss leaves
	visible, synced *Origin
	// next is the outcome of a save, and answers gives a stalled one its own
	next    int
	answers chan int
	stalled bool
	// crashed is whether a save ended its process, and failed whether the last one to return said so
	crashed, failed bool
}

func (d *originDisk) save(origin Origin) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	outcome := d.next
	if outcome == saveStalled {
		d.stalled = true
		d.mu.Unlock()
		outcome = <-d.answers
		d.mu.Lock()
		d.stalled = false
	}
	switch outcome {
	case saveWritten, saveCrashedAfter:
		d.visible, d.synced = &origin, &origin
	case saveUnsure:
		d.visible = &origin
	case saveFailed, saveCrashedBefore:
	}
	d.crashed = outcome == saveCrashedBefore || outcome == saveCrashedAfter
	if d.failed = outcome != saveWritten; d.failed {
		return errDiskFull
	}
	return nil
}

// holds is the origin in the file a restart reads, nil where there is none
func (d *originDisk) holds() *Origin {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.visible
}

// sync has a start sync the file it read, as the client does before it hands the limit on, reporting whether it could
func (d *originDisk) sync(works bool) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if works {
		d.synced = d.visible
	}
	return works
}

// lose leaves the file a power loss leaves
func (d *originDisk) lose() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.visible = d.synced
}

// originProcess is one process of the node, its speaker originating originPrefix and a neighbor asking it for seqnos
type originProcess struct {
	speaker  *Speaker
	neighbor *neighborState
	ran      bool
}

// originRig is the node across its processes, with every seqno each of its router ids has had in use
type originRig struct {
	ht      *hegel.T
	disk    *originDisk
	process *originProcess
	// asker is the session the last start's speaker holds, which the next start closes
	asker *netstack.Peer
	inUse map[[8]byte][]uint16
	done  []string
	now   time.Time
}

func (r *originRig) fail(format string, args ...any) {
	r.ht.Fatalf("after %s: %s", strings.Join(r.done, ", "), fmt.Sprintf(format, args...))
}

// draw has the saves of the next step do one of the first outcomes
func (r *originRig) draw(outcomes int) {
	outcome := hegel.Draw(r.ht, pbt.Spanning(0, outcomes-1))
	r.disk.mu.Lock()
	defer r.disk.mu.Unlock()
	r.disk.next = outcome
}

// survives runs one step of the process and waits for the save it started to return or to stall, reporting false where the save ended the process
func (r *originRig) survives(step func(*Speaker)) bool {
	step(r.process.speaker)
	for {
		r.process.speaker.mu.Lock()
		saving := r.process.speaker.saving
		r.process.speaker.mu.Unlock()
		r.disk.mu.Lock()
		stalled, crashed := r.disk.stalled, r.disk.crashed
		r.disk.mu.Unlock()
		switch {
		case crashed:
			r.process = nil
			return false
		case !saving || stalled:
			return true
		}
		runtime.Gosched()
	}
}

// answer has the disk do outcome for a save it stalled, where there is one
func (r *originRig) answer(outcome int) {
	if !r.stalled() {
		return
	}
	r.survives(func(*Speaker) {
		r.disk.answers <- outcome
		for r.stalled() {
			runtime.Gosched()
		}
	})
}

func (r *originRig) stalled() bool {
	r.disk.mu.Lock()
	defer r.disk.mu.Unlock()
	return r.disk.stalled
}

// end ends the process, a save the disk stalled doing outcome, one of the two that end a process
func (r *originRig) end(outcome int) {
	if r.process != nil {
		r.answer(outcome)
	}
	r.process = nil
	r.disk.mu.Lock()
	defer r.disk.mu.Unlock()
	r.disk.crashed = false
}

// crash draws whether a save the disk stalled had reached it as the process ended
func (r *originRig) crash() int {
	return hegel.Draw(r.ht, pbt.Spanning(saveCrashedBefore, saveCrashedAfter))
}

// start begins the next process from the disk as the client does, which syncs the file it reads and hands SetOrigin what it holds, or nothing where the sync fails
func (r *originRig) start() {
	r.end(r.crash())
	// SetOrigin returns only once its save has, so a stalled one is a start still under way
	r.draw(saveOutcomes)
	disk := r.disk.holds()
	from := Origin{}
	if disk != nil && !r.disk.sync(hegel.Draw(r.ht, pbt.Spanning(0, 1)) == 1) {
		disk = nil
	}
	if disk != nil {
		from = *disk
	}
	speaker, err := New(Config{}, Routes{}, Runtime{}, &netstack.Mesh{Routes: netstack.NewRouteTable()})
	if err != nil {
		r.ht.Fatalf("%v", err)
	}
	speaker.Originate(originPrefix)
	if r.asker != nil {
		r.asker.Close()
	}
	r.asker = netstack.NewPeer("asker", plainSealer, func([][]byte) error { return nil }, nil)
	speaker.AddPeer(r.asker, identity.Identity{})
	r.process = &originProcess{speaker: speaker, neighbor: speaker.neighbors[r.asker.ID]}
	if !r.survives(func(s *Speaker) { s.SetOrigin(from, r.disk.save, "") }) {
		return
	}
	origin, seqno := speaker.Origin()
	if disk == nil {
		if seqno != 1 || len(r.inUse[origin.RouterID]) != 0 {
			r.fail("a start that takes no limit from the disk uses seqno %d under %x, which had %v in use, want 1 under a new router id", seqno, origin.RouterID, r.inUse[origin.RouterID])
		}
		r.use(origin.RouterID, seqno)
		return
	}
	if origin.RouterID != disk.RouterID {
		r.fail("the start advertises router id %x, and the disk held %x", origin.RouterID, disk.RouterID)
	}
	// the limit is on the disk, so its own seqno is the one a start may use before a save succeeds
	want := disk.Limit + 1
	if r.disk.failed {
		want = disk.Limit
	}
	if seqno != want {
		r.fail("a start from %+v uses seqno %d, want %d, its save failing %v", disk, seqno, want, r.disk.failed)
	}
	for _, s := range r.inUse[origin.RouterID] {
		if !before(s, seqno) && (s != seqno || !r.disk.failed) {
			r.fail("a start under %x uses seqno %d after %d was in use, with the disk holding %+v", origin.RouterID, seqno, s, disk)
		}
	}
	r.use(origin.RouterID, seqno)
}

// run runs the speaker again with its context already done, and the run makes its start and returns
func (r *originRig) run() {
	p := r.process
	origin, held := p.speaker.Origin()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if !r.survives(func(s *Speaker) { _ = s.Run(ctx) }) {
		return
	}
	want := held
	if p.ran && held != origin.Limit {
		want++
	}
	p.ran = true
	_, seqno := p.speaker.Origin()
	if seqno != want {
		r.fail("a run moved the seqno from %d to %d, want %d under the limit %d", held, seqno, want, origin.Limit)
	}
	r.use(origin.RouterID, seqno)
}

// use records the seqno in use, which no limit the disk holds for its router id may fall short of, in the file a restart reads or the one a power loss leaves, whatever the saves did
func (r *originRig) use(id [8]byte, seqno uint16) {
	r.inUse[id] = append(r.inUse[id], seqno)
	r.disk.mu.Lock()
	files := map[string]*Origin{"a restart": r.disk.visible, "a power loss": r.disk.synced}
	r.disk.mu.Unlock()
	for after, disk := range files {
		if disk != nil && disk.RouterID == id && before(disk.Limit, seqno) {
			r.fail("seqno %d is in use under %x and the disk holds %+v, so %s now starts at or under it", seqno, id, disk, after)
		}
	}
}

// request delivers one seqno request asking for the seqno in use and ahead more, then builds the update that makes the raise it owes, reporting false where the process ended
func (r *originRig) request(ahead uint16) bool {
	p := r.process
	r.now = r.now.Add(p.speaker.update)
	origin, held := p.speaker.Origin()
	owed := ahead != 0 || p.speaker.raiseOwed.cause != ""
	packet := EncodePacket([]RawTLV{EncodeSeqnoRequest(SeqnoRequest{
		AE: AEIPv6, Prefix: originPrefix, Seqno: held + ahead, HopCount: 64, RouterID: origin.RouterID})})
	survived := r.survives(func(s *Speaker) {
		s.receive(p.neighbor.peer, p.neighbor.addr, packet, r.now, neighborHoldNow())
		s.flushUpdatesAt(r.now)
	})
	want := held
	if owed && held != origin.Limit {
		want++
	}
	_, seqno := p.speaker.Origin()
	if seqno != want {
		r.fail("a request for seqno %d moved the seqno from %d to %d, want %d under the limit %d", held+ahead, held, seqno, want, origin.Limit)
	}
	r.use(origin.RouterID, seqno)
	return survived
}

// toLimit asks until the seqno in use is the limit in force
func (r *originRig) toLimit() {
	for range 2 * seqnoLimitAhead {
		if origin, seqno := r.process.speaker.Origin(); seqno == origin.Limit || !r.request(1) {
			return
		}
	}
}

// for any run of starts, crashes, power losses, runs and seqno requests, each save written, failed, failed with its limit in the file a restart reads and not synced, stalled, or ending the process before or after its write, and each start's sync of the file it read working or not
// a seqno in use is never past a limit the disk holds for its router id, in the file a restart reads or the one a power loss leaves
// the first seqno of each start is past every seqno its router id had in use before, or where the start's own save failed no older than any
// a raise is owed until it is made, and only a seqno at the limit in force holds it back
// a start whose sync works advertises the router id the file holds, and one whose sync fails a new one from seqno 1
func TestSeqnoOutlivesEveryStartAndCrash(t *testing.T) {
	logtest.SetDefault(t, slog.New(slog.DiscardHandler))
	pbt.Check(t, func(ht *hegel.T) {
		r := &originRig{ht: ht, disk: &originDisk{answers: make(chan int)}, inUse: map[[8]byte][]uint16{}, now: time.Now()}
		if hegel.Draw(ht, pbt.Spanning(0, 1)) == 1 {
			held := &Origin{RouterID: originRouterID, Limit: uint16(hegel.Draw(ht, pbt.Spanning(0, 65535)))}
			r.disk.visible, r.disk.synced = held, held
		}
		r.start()
		defer func() {
			r.end(saveCrashedBefore)
			r.asker.Close()
		}()
		for range hegel.Draw(ht, pbt.Spanning(1, originSteps)) {
			move := hegel.Draw(ht, pbt.Spanning(0, originMoves-1))
			if r.process == nil {
				move = originStart
			}
			r.done = append(r.done, originMoveNames[move])
			if move != originStart {
				r.draw(saveOutcomes + 1)
			}
			switch move {
			case originStart:
				r.start()
			case originCrash:
				r.end(r.crash())
			case originRun:
				r.run()
			case originRequests:
				for range hegel.Draw(ht, pbt.Spanning(1, 2*seqnoLimitAhead)) {
					if !r.request(1) {
						break
					}
				}
			case originToLimit:
				r.toLimit()
			case originStale:
				r.request(0)
			case originAnswer:
				r.answer(hegel.Draw(ht, pbt.Spanning(0, saveOutcomes-1)))
			case originPowerLoss:
				r.end(r.crash())
				r.disk.lose()
			}
		}
	})
}
