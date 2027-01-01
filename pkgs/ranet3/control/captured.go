// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package control

import (
	"fmt"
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

// Capture is the capture of one steer entry. Reason says why State is no
// CaptureOn. Longer counts the routes of the host's own to a part of the
// entry's To, main's on linux, which go ahead of the entry.
type Capture struct {
	State  CaptureState `json:"state"`
	Reason string       `json:"reason,omitempty"`
	Longer int          `json:"longer,omitempty"`
}

// CaptureSummary counts the steer entries whose capture is CaptureOn, and names
// each other one with its state
type CaptureSummary struct {
	Captured   int      `json:"captured"`
	Exceptions []string `json:"exceptions,omitempty"`
}

// SummarizeCapture is the summary of policies, nil where none has capture
func SummarizeCapture(policies []SteerPolicy) *CaptureSummary {
	var out *CaptureSummary
	for _, policy := range policies {
		if policy.Capture == nil {
			continue
		}
		if out == nil {
			out = &CaptureSummary{}
		}
		if policy.Capture.State == CaptureOn {
			out.Captured++
		} else {
			out.Exceptions = append(out.Exceptions, selectorText(policy)+" is "+captureText(policy.Capture))
		}
	}
	return out
}

// captureText is c as a cell of a table, a dash for an entry without capture
func captureText(c *Capture) string {
	if c == nil {
		return "-"
	}
	text := string(c.State)
	if c.Reason != "" {
		text += ", " + reloadLineBreaks.Replace(c.Reason)
	}
	switch c.Longer {
	case 0:
	case 1:
		text += ", 1 longer route of the host goes first"
	default:
		text += fmt.Sprintf(", %d longer routes of the host go first", c.Longer)
	}
	return text
}
