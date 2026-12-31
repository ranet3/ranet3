// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package control

import (
	"fmt"
	"net/netip"
)

// CaptureState says where the host's sends to a captured steer entry go.
type CaptureState string

const (
	// CaptureOn has them take the entry's path.
	CaptureOn CaptureState = "captured"
	// CaptureRefused has the tun refuse them, since a segment of the path has no
	// route of its own.
	CaptureRefused CaptureState = "refused"
	// CaptureLeaving has the tun go on steering by an entry taken out, until it
	// is through with the packets the kernel sent it for that.
	CaptureLeaving CaptureState = "leaving"
	// CaptureStopped is an entry of a node whose steering is stopped.
	CaptureStopped CaptureState = "stopped"
	// CaptureOff leaves them to the host's own routes.
	CaptureOff CaptureState = "not captured"
	// CaptureUnknown says that the host's routes could not be read, or that no
	// running reconciler has judged the entry.
	CaptureUnknown CaptureState = "unknown"
)

// CapturedEntry is a cap.segment steer entry with capture, or one taken out
// that is still leaving. Source is the outer source its path sends from, and
// Reason says why the state is no CaptureOn. Longer counts the routes of
// the host's own to a part of To, main's on linux, which go ahead of the entry.
type CapturedEntry struct {
	From   netip.Prefix `json:"from,omitzero"`
	To     netip.Prefix `json:"to"`
	Source netip.Addr   `json:"source"`
	State  CaptureState `json:"state"`
	Reason string       `json:"reason,omitempty"`
	Longer int          `json:"longer,omitempty"`
}

func capturedLine(e CapturedEntry) string {
	line := fmt.Sprintf("%s is %s", selectorText(SteerPolicy{From: e.From, To: e.To}), e.State)
	if e.Reason != "" {
		line += ", " + reloadLineBreaks.Replace(e.Reason)
	}
	switch e.Longer {
	case 0:
	case 1:
		line += ", 1 longer route of the host goes first"
	default:
		line += fmt.Sprintf(", %d longer routes of the host go first", e.Longer)
	}
	return line + ", sent from " + e.Source.String()
}
