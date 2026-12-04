// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"log/slog"
	"sync"
	"time"
)

const (
	cookieReplyBurst       = 32
	cookieRepliesPerSecond = 8
)

// the budget is global so forged source addresses, SPIs and nonces cannot evade it
var cookieReplies = &cookieLimit{tokens: cookieReplyBurst, filled: time.Now()}

type cookieLimit struct {
	mu       sync.Mutex
	tokens   float64
	filled   time.Time
	dropped  uint64
	reported time.Time
}

func (l *cookieLimit) take() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if now.After(l.filled) {
		l.tokens = min(float64(cookieReplyBurst), l.tokens+now.Sub(l.filled).Seconds()*cookieRepliesPerSecond)
	}
	l.filled = now
	if l.tokens >= 1 {
		l.tokens--
		return true
	}
	l.dropped++
	if now.Sub(l.reported) >= statelessHeldReport {
		slog.Warn("ike held back cookie replies", "dropped", l.dropped)
		l.reported = now
	}
	return false
}
