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

func TestUntilRejectsLateSuccess(t *testing.T) {
	for _, delayed := range []string{"send", "try"} {
		t.Run(delayed, func(t *testing.T) {
			send := func() {}
			try := func(time.Time) bool { return true }
			switch delayed {
			case "send":
				send = func() { time.Sleep(stepBudget) }
			case "try":
				try = func(time.Time) bool {
					time.Sleep(stepBudget)
					return true
				}
			}
			if until(send, try) {
				t.Fatal("accepted success after the step budget")
			}
		})
	}
}
