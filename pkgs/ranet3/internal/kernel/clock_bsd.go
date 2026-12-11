// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build freebsd || openbsd

package kernel

import "golang.org/x/sys/unix"

const (
	bootClockID = unix.CLOCK_MONOTONIC
	monoClockID = unix.CLOCK_MONOTONIC
)
