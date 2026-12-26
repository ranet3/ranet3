// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import "time"

const (
	maxLag      = 10 * time.Millisecond
	flows       = 8
	firstPort   = 32000
	headerSize  = 16
	maxSegments = 32
	maxPairs    = 64
	maxRate     = 10_000_000
	maxSeconds  = 60
	bufferSize  = 8 << 20
	drain       = time.Second
	spin        = 2 * time.Millisecond
)
