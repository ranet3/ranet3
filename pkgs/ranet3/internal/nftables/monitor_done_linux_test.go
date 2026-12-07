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

// Reading turns false at a read error, before its loss wakes Missed, stays
// false with Done open while the subscription fails again and until the rejoin,
// which wakes Missed and moves its count, and is false from Close
func TestMonitorIsNotReadingFromAReadErrorUntilItRejoins(t *testing.T) {
	f := feedMonitor(t)
	before, reading := f.Reading()
	if !reading {
		t.Fatal("a monitor that joined is not reading")
	}
	failed, waiting, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
	attempts := 0
	f.reopen = func() error {
		if attempts++; attempts == 1 {
			close(failed)
			return unix.ENOMEM
		}
		close(waiting)
		select {
		case <-release:
			return nil
		case <-f.stop:
			return os.ErrClosed
		}
	}
	f.answers <- monitorRead{err: unix.EIO}
	select {
	case <-f.Missed():
	case <-time.After(monitorWait):
		t.Fatal("the read error woke no loss")
	}
	if _, reading := f.Reading(); reading {
		t.Fatal("the monitor reads on once its read error woke the loss")
	}
	for _, step := range []struct {
		signal <-chan struct{}
		what   string
	}{{failed, "subscribe again"}, {waiting, "subscribe again after the failure"}} {
		select {
		case <-step.signal:
		case <-time.After(monitorWait):
			t.Fatalf("the monitor did not %s", step.what)
		}
	}
	select {
	case <-f.Done():
		t.Fatal("Done closed while the monitor rejoins")
	default:
	}
	if _, reading := f.Reading(); reading {
		t.Fatal("the monitor reads while its subscription is down")
	}
	close(release)
	f.next(t)
	if after, reading := f.Reading(); !reading || after == before || !woke(f.Missed()) {
		t.Fatalf("the rejoined monitor reads %t with its count gone from %d to %d, or woke no readback of the gap", reading, before, after)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if _, reading := f.Reading(); reading {
		t.Fatal("a closed monitor reads")
	}
}

// Reading turns false at a loss, before it wakes Missed, stays false while
// the monitor reads what the queue held behind it, and turns true with its
// count moved at the read that finds the queue empty and reads the handles
// again
func TestMonitorIsNotReadingFromALossUntilItsEndReadsTheHandles(t *testing.T) {
	deletion := transaction(otherPort, 3, deleted...)
	cut := deletion[len(deletion)-1].datagram
	for _, loss := range []struct {
		name string
		read monitorRead
	}{
		{"an overflow", monitorRead{err: unix.ENOBUFS}},
		{"a datagram cut short", monitorRead{datagram: cut[:len(cut)-1]}},
	} {
		t.Run(loss.name, func(t *testing.T) {
			f := feedMonitor(t)
			before, reading := f.Reading()
			if !reading {
				t.Fatal("a monitor that joined is not reading")
			}
			if _, missed := f.answer(t, loss.read); !missed {
				t.Fatal("the loss woke no readback")
			}
			if _, reading := f.Reading(); reading {
				t.Fatal("the monitor reads on after a loss")
			}
			f.answer(t, deletion[0])
			if _, reading := f.Reading(); reading {
				t.Fatal("the monitor reads on while its queue holds what followed the loss")
			}
			_, missed := f.answer(t, drained)
			if after, reading := f.Reading(); !reading || after == before || !missed {
				t.Fatalf("after the read that ended the loss the monitor reads %t with its count gone from %d to %d, and woke a readback %t", reading, before, after, missed)
			}
		})
	}
}
