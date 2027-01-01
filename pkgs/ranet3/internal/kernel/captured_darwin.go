// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build darwin && !ios

package kernel

import "fmt"

// RefuseCaptured refuses an entry with a From, which a route cannot tell. The
// loader refuses a To that counts as a default, whose route would go in scoped
// (scopeRoute) and lead bound sockets alone.
func RefuseCaptured(entries []CapturedEntry) error {
	for _, entry := range entries {
		if entry.From.IsValid() {
			return fmt.Errorf("kernel: cap.segment steer from %s to %s with capture is refused on macOS, which routes what this host sends by its destination alone: remove from", entry.From, entry.To)
		}
	}
	return nil
}
