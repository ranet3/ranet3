// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package babel

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/internal/logtest"
	"ranet3.com/pkgs/ranet3/internal/netstack"
)

type logBuffer struct {
	mu   sync.Mutex
	text strings.Builder
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.text.Write(p)
}

func (b *logBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.text.String()
}

func (b *logBuffer) Reset() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.text.Reset()
}

// stalledLog is a log whose writes all wait for release, as a full disk behind the journal has them wait
// it says once on held that a write waits, and keeps each line it then wrote as its message and attributes
type stalledLog struct {
	slog.Handler
	held, release chan struct{}
	once          sync.Once
	mu            sync.Mutex
	lines         []string
}

func stallLog(t *testing.T) *stalledLog {
	t.Helper()
	log := &stalledLog{Handler: slog.DiscardHandler, held: make(chan struct{}), release: make(chan struct{})}
	logtest.SetDefault(t, slog.New(log))
	return log
}

// a debug line for every packet sent would meet the stall first
func (l *stalledLog) Enabled(_ context.Context, level slog.Level) bool {
	return level >= slog.LevelInfo
}

func (l *stalledLog) Handle(_ context.Context, record slog.Record) error {
	l.once.Do(func() { close(l.held) })
	<-l.release
	line := []string{record.Message}
	record.Attrs(func(attr slog.Attr) bool {
		line = append(line, attr.String())
		return true
	})
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, strings.Join(line, " "))
	return nil
}

func (l *stalledLog) written() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.lines)
}

const (
	// stalledHellos is how many Hellos a running speaker sends while its log stays stalled
	stalledHellos = 10
	// stalledLogWait bounds how long the test waits for them, far past the 10 intervals of 20 ms they take
	stalledLogWait = 30 * time.Second
)

// a log that takes no line holds neither the Hellos of a running speaker nor the packets it reads
// the line that met the stall comes out once the log takes lines again
func TestHellosGoOnWhileTheLogStalls(t *testing.T) {
	log := stallLog(t)
	var receives sync.WaitGroup
	releaseAndWait := sync.OnceFunc(func() {
		close(log.release)
		receives.Wait()
	})
	defer releaseAndWait()
	speaker, neighbor, packets := captureSpeaker(t, Config{Hello: dur(20 * time.Millisecond), Update: dur(time.Minute)})
	runSpeaker(t, speaker)

	malformed := buildPacket(neighbor.addr, multicastGroup, EncodePacket([]RawTLV{EncodeHello(Hello{Seqno: 1, Interval: 100})}))
	malformed[46] ^= 0xff
	receives.Go(func() { speaker.Receive(neighbor.peer, malformed) })
	<-log.held
	packets.reset()
	ack := buildPacket(neighbor.addr, multicastGroup, EncodePacket([]RawTLV{EncodeAckReq(7, 100)}))
	receives.Go(func() { speaker.Receive(neighbor.peer, ack) })

	waitFor(t, stalledLogWait, "a stalled log held the speaker's Hellos or its Ack", func() bool {
		hellos, acks := 0, 0
		for _, raw := range packets.sent() {
			tlvs, err := DecodePacket(raw[ipv6HeaderLen+udpHeaderLen:])
			if err != nil {
				t.Fatal(err)
			}
			for _, tlv := range tlvs {
				switch tlv.Type {
				case TLVHello:
					hellos++
				case TLVAck:
					acks++
				}
			}
		}
		return hellos >= stalledHellos && acks == 1
	})
	if lines := log.written(); len(lines) != 0 {
		t.Errorf("the stalled log took %q, so this proves nothing", lines)
	}
	releaseAndWait()
	speaker.log.settle()
	if !slices.ContainsFunc(log.written(), func(line string) bool { return strings.HasPrefix(line, "babel dropped a malformed packet") }) {
		t.Errorf("once the log took lines again it held %q, want the malformed packet's", log.written())
	}
}

// the lines that wait for a stalled log come out in the order they were said
// the ones past maxWaitingLines are dropped, counted where the log stays stalled, and one line counts them where they would have come
func TestLogQueueKeepsItsOrderAndCountsTheLinesItDrops(t *testing.T) {
	log := stallLog(t)
	queue := &logQueue{}
	queue.say(slog.LevelInfo, "first")
	<-log.held
	const past = 3
	for i := range maxWaitingLines + past {
		queue.say(slog.LevelInfo, "line", "n", i)
	}
	if got := queue.refusedLines(); got != past {
		t.Errorf("with the log stalled the queue counts %d lines dropped, want %d", got, past)
	}
	close(log.release)
	queue.settle()
	queue.say(slog.LevelInfo, "last")
	queue.settle()

	want := []string{"first"}
	for i := range maxWaitingLines {
		want = append(want, fmt.Sprintf("line n=%d", i))
	}
	want = append(want, fmt.Sprintf("babel dropped log lines that waited behind a slow log dropped=%d", past), "last")
	if got := log.written(); !slices.Equal(got, want) {
		t.Errorf("the log holds %d lines ending in %q, want %d ending in %q", len(got), got[max(0, len(got)-3):], len(want), want[len(want)-3:])
	}
}

// a route table full of prefixes and a neighbor that spent its share of origins refuse a route each while the log stalls with its queue full
// their warnings are dropped, and the speaker's stats count both refusals and both lines all the same, before the log takes another line
func TestRefusalsAreCountedWhileTheLogStalls(t *testing.T) {
	speaker, _, _ := captureSpeaker(t, Config{})
	speaker.log.settle()
	log := stallLog(t)
	release := sync.OnceFunc(func() { close(log.release) })
	defer release()
	speaker.log.say(slog.LevelInfo, "first")
	<-log.held
	for range maxWaitingLines {
		speaker.log.say(slog.LevelInfo, "waiting")
	}
	n := &neighborState{peer: &netstack.Peer{ID: "flood"}}
	makeNeighborReachable(n)
	spent, refused := routeKey{dest: netip.MustParsePrefix("2001:db8::/64")}, routeKey{dest: netip.MustParsePrefix("2001:db8:1::/64")}
	adv, now := advertisement{routerID: [8]byte{1}, seqno: 1, metric: 64}, time.Now()
	speaker.mu.Lock()
	rt := speaker.routes
	rt.originsBy[originShare{route: spent, peer: n.peer.ID}] = maxOriginsPerPrefixPerNeighbor
	rt.update(n, spent, adv, time.Hour, now)
	for i := range maxRouteKeys {
		rt.entries[routeKey{dest: netip.PrefixFrom(netip.AddrFrom4([4]byte{192, 0, byte(i >> 8), byte(i)}), 32)}] = &keyEntry{}
	}
	rt.update(n, refused, adv, time.Hour, now)
	speaker.mu.Unlock()

	if stats := speaker.Stats(); stats.PrefixesRefused != 1 || stats.OriginsRefused != 1 || stats.LogDropped != 2 {
		t.Errorf("with the log stalled the stats count %d prefixes and %d origins refused and %d lines dropped, want 1, 1 and their 2 warnings",
			stats.PrefixesRefused, stats.OriginsRefused, stats.LogDropped)
	}
	if lines := log.written(); len(lines) != 0 {
		t.Errorf("the stalled log took %q, so this proves nothing", lines)
	}
	release()
	speaker.log.settle()
}

// flushWatch is how long a flush that waits for a stalled log is watched for returning, far past what one that does not wait takes to return
const flushWatch = 50 * time.Millisecond

// a flush waits while the log holds a line, returns once the log has taken it, and returns at its bound where the log stays stalled
func TestFlushWaitsForTheLogUpToItsBound(t *testing.T) {
	log := stallLog(t)
	queue := &logQueue{}
	queue.say(slog.LevelInfo, "held")
	<-log.held
	queue.flush(time.Millisecond)
	queue.mu.Lock()
	writing := queue.writing
	queue.mu.Unlock()
	if !writing {
		t.Fatal("the flush's bound passed with the log stalled and the writer no longer writing, so this proves nothing")
	}

	flushed := make(chan struct{})
	go func() {
		defer close(flushed)
		queue.flush(time.Hour)
	}()
	select {
	case <-flushed:
		t.Error("a flush returned while the log held a line")
	case <-time.After(flushWatch):
	}
	close(log.release)
	<-flushed
	if got := log.written(); !slices.Equal(got, []string{"held"}) {
		t.Errorf("the flush returned with the log holding %q, want the line it waited for", got)
	}
}
