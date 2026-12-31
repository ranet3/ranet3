// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build (!linux || android) && (!darwin || ios)

package kernel

import (
	"fmt"
	"runtime"
)

// RefuseCaptured refuses a captured steer entry on a build without a reconciler.
func RefuseCaptured(entries []CapturedEntry) error {
	if len(entries) == 0 {
		return nil
	}
	return fmt.Errorf("kernel: cap.segment steer to %s with capture is refused on %s, where this build writes no route into the tun", entries[0].To, runtime.GOOS)
}
