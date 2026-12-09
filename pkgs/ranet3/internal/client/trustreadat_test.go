// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// The status read_at of a start is when that start read the store, not when the store was written
func TestStartReadAtIsWhenItReadTheStore(t *testing.T) {
	f := localTrustFixtureOf(t)
	if _, _, err := loadStartTrust(f.cfg, f.dir, syncedTrustStore); err != nil {
		t.Fatal(err)
	}
	written := time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC)
	if err := os.Chtimes(filepath.Join(f.dir, trustStoreName), written, written); err != nil {
		t.Fatal(err)
	}
	before := time.Now().UTC().Truncate(time.Second)
	result, _, err := loadStartTrust(f.cfg, f.dir, syncedTrustStore)
	after := time.Now().UTC()
	if err != nil || result.Held == nil {
		t.Fatalf("restart on the written store: row %s, %v", result.Row, err)
	}
	var status struct {
		ReadAt string `json:"read_at"`
	}
	if err := json.Unmarshal([]byte(statusJSON(t, result, f.cfg)), &status); err != nil {
		t.Fatal(err)
	}
	readAt, err := time.Parse(time.RFC3339, status.ReadAt)
	if err != nil || readAt.Before(before) || readAt.After(after) {
		t.Fatalf("read_at %q of a restart between %s and %s on a store written at %s: %v", status.ReadAt, before, after, written, err)
	}
}
