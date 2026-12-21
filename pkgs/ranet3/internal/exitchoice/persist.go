// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package exitchoice

import (
	"time"

	"ranet3.com/pkgs/ranet3/internal/statefile"
)

// Load returns a nil choice, zero time and nil error only for a missing record.
// Callers must serialize Load, Save and End for each state directory.
func Load(dir string) (*Choice, time.Time, error) {
	raw, present, err := readRecord(dir)
	if err != nil || !present {
		return nil, time.Time{}, err
	}
	c, at, err := decodeRecord(raw)
	if err != nil {
		return nil, time.Time{}, err
	}
	return &c, at, nil
}

// Save reports publication. A true result with an error means directory sync failed and durability is unknown.
func Save(dir string, c Choice, at time.Time) (bool, error) {
	raw, err := encodeRecord(c, at)
	if err != nil {
		return false, err
	}
	return saveRecord(dir, raw, statefile.SyncDirectory)
}

// End reports confirmed absence. Only a nil error confirms durability.
// Retrying End syncs the directory even if the record is already absent.
func End(dir string) (bool, error) {
	return endRecord(dir, statefile.SyncDirectory)
}
