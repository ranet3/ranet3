// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package handoff

import "time"

const (
	firstDelay  = 62 * time.Second
	maxDelay    = 1200 * time.Second
	forgetAfter = time.Hour
	stableAfter = 10 * time.Minute
)

const (
	requesterExchanges = 3
	requesterWindow    = 10 * time.Second
	allExchanges       = 32
	allWindow          = time.Second
)
