// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

// blockedStates are the wait reasons runtime.Stack gives a goroutine that goes on only once another one, a timer or the network lets it
// one that sleeps is left out, since nothing says how much of its work is still to come
var blockedStates = []string{"chan receive", "chan send", "select", "IO wait", "semacquire", "sync.Mutex.Lock", "sync.RWMutex.Lock", "sync.RWMutex.RLock", "sync.Cond.Wait", "sync.WaitGroup.Wait"}

// goroutines is the stack of every goroutine, the caller's first
func goroutines() []string {
	stacks := make([]byte, stackDumpSize)
	return strings.Split(string(stacks[:runtime.Stack(stacks, true)]), "\n\n")
}

// settle waits until every goroutine but the caller's is blocked at one moment
// what the test set going has then gone as far as it goes without a timer or a datagram, so what has not happened by then was not on its way
func settle(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(convergeBudget)
	for {
		moving := slices.DeleteFunc(goroutines()[1:], func(goroutine string) bool {
			_, state, _ := strings.Cut(goroutine, "[")
			state = state[:strings.IndexAny(state+"]", ",]")]
			return slices.Contains(blockedStates, state)
		})
		if len(moving) == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("goroutines still moving:\n%s", strings.Join(moving, "\n\n"))
		}
		time.Sleep(time.Millisecond)
	}
}
