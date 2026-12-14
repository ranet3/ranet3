// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package babel

import (
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

func bootTime() time.Duration { return clockTime(holdClockID) }

// monoTime reads the clock the monotonic reading of time.Now follows
func monoTime() time.Duration { return clockTime(monoClockID) }

func clockTime(id int32) time.Duration {
	var ts unix.Timespec
	if err := unix.ClockGettime(id, &ts); err != nil {
		panic(err)
	}
	return time.Duration(ts.Sec)*time.Second + time.Duration(ts.Nsec)
}

// holdLead is how far the hold clock runs ahead of monoTime. The hold clock is
// read first, so a delay before the second read can only shorten the lead.
func holdLead() time.Duration {
	hold := neighborHoldNow()
	return hold - monoTime()
}

// startLead is the longest of startLeadReads readings of holdLead at start, the
// one a delay between its two reads shortened least
var startLead = func() time.Duration {
	lead := holdLead()
	for range startLeadReads - 1 {
		lead = max(lead, holdLead())
	}
	return lead
}()

// wallNow is the reading speakerClock moves ahead
var wallNow = time.Now

// speakerClock is the clock a speaker's protocol timers and its run loop's wake
// are set from and checked against. Its now is time.Now moved ahead by the time
// the host has spent suspended since start, in whole suspendSteps, so it is
// time.Now itself until the host first suspends, a test bubble's fake clock
// included, and a route, seqno request or source entry whose time ran out while
// the host slept has expired when it wakes.
type speakerClock struct {
	// lead is the longest suspended time now has added. A delay between
	// holdLead's two reads can make a later reading shorter, and now never adds
	// less than it added before, so it never steps back.
	lead atomic.Int64
}

func (c *speakerClock) now() time.Time {
	now, _ := c.read()
	return now
}

// read is now together with the hold-clock reading it was taken from, so a
// packet or a pass that needs both reads the boot clock once, see
// routeTable.at
func (c *speakerClock) read() (time.Time, time.Duration) {
	wall := wallNow()
	hold := neighborHoldNow()
	return wall.Add(c.applied(max(0, (hold - monoTime() - startLead).Truncate(suspendStep)))), hold
}

// applied records lead and returns the longest lead the clock has added, lead included
func (c *speakerClock) applied(lead time.Duration) time.Duration {
	for {
		added := time.Duration(c.lead.Load())
		if lead <= added || c.lead.CompareAndSwap(int64(added), int64(lead)) {
			return max(lead, added)
		}
	}
}
