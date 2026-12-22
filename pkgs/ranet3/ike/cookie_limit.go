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
var cookieReplies = newCookieLimit()

func newCookieLimit() *cookieLimit { return &cookieLimit{tokens: cookieReplyBurst, filled: time.Now()} }

// Budget holds what several responders and dials spend together: one sum of half-open SAs, and limits of their own on the COOKIE and the error notifies they send in the clear
// a flood that spends it takes nothing from the sessions outside it, which share the limits of the process
// a nil Budget has no sum and spends the limits of the process
type Budget struct {
	mu       sync.Mutex
	halfOpen int
	cookies  *cookieLimit
	errors   *answerLimit
}

func NewBudget() *Budget {
	return &Budget{cookies: newCookieLimit(), errors: newAnswerLimit(statelessErrorBurst, statelessErrorsPerSecond)}
}

// enter takes a half-open SA into the sum while it holds fewer than limit
func (b *Budget) enter(limit int) bool {
	if b == nil {
		return true
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.halfOpen >= limit {
		return false
	}
	b.halfOpen++
	return true
}

func (b *Budget) leave() {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.halfOpen--
}

func (b *Budget) takeCookie() bool {
	if b == nil {
		return cookieReplies.take()
	}
	return b.cookies.take()
}

func (b *Budget) takeError() bool {
	if b == nil {
		return statelessErrors.take()
	}
	return b.errors.take()
}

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
