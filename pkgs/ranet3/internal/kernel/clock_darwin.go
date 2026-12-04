// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import "golang.org/x/sys/unix"

// bootClockID is mach_continuous_time, which runs on while the host sleeps, and monoClockID is mach_absolute_time, the clock
// of time.Now's monotonic reading
const (
	bootClockID = unix.CLOCK_MONOTONIC_RAW
	monoClockID = unix.CLOCK_UPTIME_RAW
)
