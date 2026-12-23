// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"errors"
	"syscall"
	"testing"
)

// /dev/full takes no byte and cannot be cut back, and /dev/null takes every byte and cannot be synced
func TestTrustPublisherAppendTellsOfAFailedCutAndSync(t *testing.T) {
	record := make([]byte, 41)
	if err := appendPublisherFile("/dev/full", record); !errors.Is(err, syscall.ENOSPC) || !errors.Is(err, syscall.EINVAL) {
		t.Errorf("append that neither writes nor cuts back: %v, want both errors", err)
	}
	if err := appendPublisherFile("/dev/null", record); !errors.Is(err, syscall.EINVAL) {
		t.Errorf("append that does not sync: %v", err)
	}
}
