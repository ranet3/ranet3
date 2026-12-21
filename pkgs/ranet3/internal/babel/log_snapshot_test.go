// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package babel

import (
	"testing"
	"testing/synctest"
)

func TestLogBufferKeepsSnapshotsAcrossWritesAndResets(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var said logBuffer
		write := func(line string) {
			if n, err := said.Write([]byte(line)); err != nil || n != len(line) {
				t.Errorf("writing %q returned %d, %v, want %d, nil", line, n, err, len(line))
			}
		}

		write("early\n")
		early := said.String()
		write("more\n")
		if got, want := said.String(), "early\nmore\n"; got != want {
			t.Errorf("two writes left %q in the log, want %q", got, want)
		}
		said.Reset()

		go write("late\n")
		go said.Reset()
		during := said.String()
		synctest.Wait()
		after := said.String()

		said.Reset()
		write("final\n")
		if got, want := said.String(), "final\n"; got != want {
			t.Errorf("a write after reset left %q in the log, want %q", got, want)
		}
		if early != "early\n" {
			t.Errorf("the first snapshot was %q, want %q", early, "early\n")
		}
		for _, got := range []string{during, after} {
			if got != "" && got != "late\n" {
				t.Errorf("a concurrent write and reset gave %q, want an empty log or %q", got, "late\n")
			}
		}
	})
}
