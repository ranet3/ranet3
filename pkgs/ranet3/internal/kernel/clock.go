// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

// sleepClock is the clock the capture grace is measured on: time.Now moved ahead by the time the host has spent suspended.
// time.Now's monotonic reading stops while the host sleeps, so a grace measured on it alone starts again at every wake and
// leaves the default into a tun whose sessions died in the sleep for one more grace. babel's speakerClock reads the same pair.
type sleepClock struct {
	// boot counts the time the host spends suspended and mono is the clock of time.Now's monotonic reading
	boot, mono func() time.Duration
	// lead is the longest suspended time now has added, so a delay between the two reads never steps now back
	lead atomic.Int64
}

func newSleepClock() *sleepClock {
	return &sleepClock{boot: func() time.Duration { return clockTime(bootClockID) }, mono: func() time.Duration { return clockTime(monoClockID) }}
}

func (c *sleepClock) now() time.Time {
	wall := time.Now()
	lead := c.boot() - c.mono()
	for {
		added := time.Duration(c.lead.Load())
		if lead <= added {
			return wall.Add(added)
		}
		if c.lead.CompareAndSwap(int64(added), int64(lead)) {
			return wall.Add(lead)
		}
	}
}

func clockTime(id int32) time.Duration {
	var ts unix.Timespec
	if err := unix.ClockGettime(id, &ts); err != nil {
		panic(err)
	}
	return time.Duration(ts.Sec)*time.Second + time.Duration(ts.Nsec)
}
