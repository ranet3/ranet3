// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package lan

import "time"

const (
	DatagramSize = 128
	Skew         = 120 * time.Second
	EntryLife    = 90 * time.Second
	BackoffLife  = 3600 * time.Second
	HoldoffCap   = 1200 * time.Second
	SparseCap    = 1800 * time.Second
	// QuietLinkCap is the initial cap for links sparse only from silence.
	QuietLinkCap = 600 * time.Second
	ordinaryMin  = 240 * time.Second
	ordinaryMax  = 360 * time.Second
	burstMin     = 20 * time.Millisecond
	burstMax     = 120 * time.Millisecond
)
