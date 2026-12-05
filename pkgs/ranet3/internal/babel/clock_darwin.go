// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package babel

import "golang.org/x/sys/unix"

// monoClockID is mach_absolute_time, the clock of time.Now's monotonic reading
const (
	holdClockID = unix.CLOCK_MONOTONIC_RAW
	monoClockID = unix.CLOCK_UPTIME_RAW
)
