// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package nftables

import (
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Done stays open through read errors and closes on Close
func TestMonitorDoneClosesOnceItStopsReading(t *testing.T) {
	f := feedMonitor(t)
	if _, missed := f.answer(t, monitorRead{err: unix.ENOBUFS}); !missed {
		t.Fatal("an overflow woke no loss")
	}
	if _, missed := f.answer(t, monitorRead{err: unix.EIO}); !missed {
		t.Fatal("a read error woke no loss")
	}
	select {
	case <-f.Done():
		t.Fatal("Done closed while the monitor reads on past a read error")
	default:
	}
	f.closing.Store(true)
	f.answers <- monitorRead{err: os.ErrClosed}
	select {
	case <-f.Done():
	case <-time.After(monitorWait):
		t.Fatal("Done stayed open after close")
	}
}
