// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build (!linux && !darwin) || android || ios

package kernel

import (
	"fmt"
	"runtime"
)

// RefuseExitMode refuses cap.exit where this build has no exit mode, the BSDs
// and mobile, which have no reconciler at all
func RefuseExitMode(ExitMode) error {
	return fmt.Errorf("kernel: cap.exit is refused on %s, where this build has no exit mode: remove cap.exit, and this host keeps its own default", runtime.GOOS)
}

// RefuseSourced rejects the key on builds without sourced policy rules.
func RefuseSourced(t Table) error {
	if t.Sourced != nil {
		return fmt.Errorf("kernel: cap.table.sourced is refused on %s, where this build writes no policy rules", runtime.GOOS)
	}
	return nil
}

// RefuseFallback rejects modes that require a kill switch on builds without a filter.
func RefuseFallback(mode ExitMode) error {
	if !mode.Refuses() {
		return nil
	}
	if mode.Fallback == "" {
		return fmt.Errorf("kernel: cap.exit fallback is unwritten and defaults to %q, which is refused on %s because this build has no filter to keep the host's traffic off the uplink", FallbackNone, runtime.GOOS)
	}
	return fmt.Errorf("kernel: cap.exit fallback = %q is refused on %s, where this build has no filter to keep the host's traffic off the uplink", mode.Fallback, runtime.GOOS)
}
