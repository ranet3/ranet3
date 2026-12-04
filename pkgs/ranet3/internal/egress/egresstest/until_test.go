// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package egresstest

import (
	"testing"
	"time"
)

func TestUntilKeepsRetriesWithinStepBudget(t *testing.T) {
	var started time.Time
	var pastDeadline bool
	until(func() {
		if started.IsZero() {
			started = time.Now()
		}
	}, func(by time.Time) bool {
		pastDeadline = pastDeadline || by.After(started.Add(stepBudget))
		return false
	})
	if pastDeadline {
		t.Fatal("retried past the step budget")
	}
}
