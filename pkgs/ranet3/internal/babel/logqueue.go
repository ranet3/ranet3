// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package babel

import (
	"context"
	"log/slog"
	"sync"
	"time"
)

// logQueue writes the speaker's log lines in the order they were said, on a goroutine of its own that lives while a line waits
// a write that stalls then holds neither s.mu nor a goroutine that sends or receives
// its zero value is ready
type logQueue struct {
	mu sync.Mutex
	// waiting holds at most maxWaitingLines, and dropped counts the lines refused since it was last taken
	waiting []logLine
	dropped int
	// refused counts every line refused, which Stats reads while the writer stalls
	refused uint64
	writing bool
	// idle is closed once the writer last begun has written every line said before it ends
	idle chan struct{}
}

type logLine struct {
	handler slog.Handler
	record  slog.Record
}

// say queues one line and never waits for a write
// args are read when the line is written, so each is a value nothing changes after the call
func (q *logQueue) say(level slog.Level, msg string, args ...any) {
	handler := slog.Default().Handler()
	if !handler.Enabled(context.Background(), level) {
		return
	}
	record := slog.NewRecord(time.Now(), level, msg, 0)
	record.Add(args...)
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.waiting) == maxWaitingLines {
		q.dropped++
		q.refused++
		return
	}
	q.waiting = append(q.waiting, logLine{handler, record})
	if !q.writing {
		q.writing, q.idle = true, make(chan struct{})
		go q.write()
	}
}

// write writes what waits until nothing does, and after the lines taken with them how many were dropped behind them
func (q *logQueue) write() {
	for {
		q.mu.Lock()
		lines, dropped := q.waiting, q.dropped
		q.waiting, q.dropped = nil, 0
		if len(lines) == 0 {
			q.writing = false
			close(q.idle)
			q.mu.Unlock()
			return
		}
		q.mu.Unlock()
		for _, line := range lines {
			_ = line.handler.Handle(context.Background(), line.record)
		}
		if dropped != 0 {
			slog.Warn("babel dropped log lines that waited behind a slow log", "dropped", dropped)
		}
	}
}

// flush returns once the writer has nothing left to write, or once wait has passed
func (q *logQueue) flush(wait time.Duration) {
	q.mu.Lock()
	writing, idle := q.writing, q.idle
	q.mu.Unlock()
	if !writing {
		return
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-idle:
	case <-timer.C:
	}
}

// refusedLines is how many lines the queue has refused since it began
func (q *logQueue) refusedLines() uint64 {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.refused
}
