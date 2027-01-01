// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package control

import (
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"
)

// PathDebugSegments reports local segments, cap.segment steer entries, the
// current exit path if any, steering overhead and segment counters.
const PathDebugSegments = PathDebug + "segments"

func init() {
	debugRead(PathDebugSegments, "segments", SegmentsSource.DebugSegments)
}

// SegmentsSource is a Source that reads its cap.segment
type SegmentsSource interface {
	DebugSegments() SegmentsInfo
}

// SegmentsInfo lists local segments in SID order and always includes the
// counters. Steering is absent when the table has neither an explicit entry
// nor an exit path.
type SegmentsInfo struct {
	Segments []LocalSegment  `json:"segments,omitempty"`
	Steering *Steering       `json:"steering,omitempty"`
	Counters SegmentCounters `json:"counters"`
}

// LocalSegment is one SID this node answers for, its delivery and allow list
// where it is an End.DT46, and Egress where it delivers to the exit
type LocalSegment struct {
	SID      netip.Addr     `json:"sid"`
	Behavior string         `json:"behavior"`
	Deliver  string         `json:"deliver,omitempty"`
	Allow    []netip.Prefix `json:"allow,omitempty"`
	Egress   *SegmentEgress `json:"egress,omitempty"`
}

// SegmentEgress is an egress segment's part of the exit: whether the egress
// SIDs are announced, and the families the mesh hands to the exit through them
type SegmentEgress struct {
	Served bool     `json:"served"`
	Ready  []string `json:"ready,omitempty"`
}

// Steering describes the mesh's current steering table. The cap.segment steer
// entries appear in Policies in configuration order, and behind them each one
// with capture that is taken out and still leaving. Enabled applies only to the
// table's entries. A stop leaves ExitPath, the table's optional default, in
// effect. Overhead is the number of bytes the table's longest list adds to a
// packet.
type Steering struct {
	Enabled  bool          `json:"enabled"`
	Overhead int           `json:"overhead"`
	Policies []SteerPolicy `json:"policies"`
	ExitPath *SteerPolicy  `json:"exit_path,omitempty"`
}

// SteerPolicy gives the outer source, the SIDs in packet order and the bytes
// added to a packet. An entry can omit From or To. The exit path omits both.
// Capture is set in Steering's Policies alone, and absent without capture.
type SteerPolicy struct {
	From     netip.Prefix `json:"from,omitzero"`
	To       netip.Prefix `json:"to,omitzero"`
	Source   netip.Addr   `json:"source"`
	Path     []netip.Addr `json:"path"`
	Overhead int          `json:"overhead"`
	Capture  *Capture     `json:"capture,omitempty"`
}

// Segments reads cap.segment with its policies and counters
func (c *Client) Segments() (SegmentsInfo, error) { return read[SegmentsInfo](c, PathDebugSegments) }

func RenderSegments(w io.Writer, info SegmentsInfo) {
	if len(info.Segments) == 0 && info.Steering == nil {
		fmt.Fprintln(w, "No local segment and no steering policy")
	}
	var rows [][]string
	for _, segment := range info.Segments {
		rows = append(rows, []string{"Segment", segmentText(segment)})
	}
	if s := info.Steering; s != nil {
		state := "on"
		if !s.Enabled {
			state = "stopped"
		}
		rows = append(rows, []string{"Steering", fmt.Sprintf("%s, %d B of overhead for the longest segment list", state, s.Overhead)})
		if p := s.ExitPath; p != nil {
			rows = append(rows, []string{"Exit path", fmt.Sprintf("%s from %s, %d B, on whether or not steering is stopped", pathText(*p), p.Source, p.Overhead)})
		}
	}
	c := info.Counters
	handled := fmt.Sprintf("%d forwarded, %d delivered, %d dropped, %d answered, %d egressed, %d refused, %d not ready",
		c.Forwarded, c.Delivered, c.Dropped, c.Answered, c.Egressed, c.Refused, c.NotReady)
	if c.ECNUnused > 0 {
		handled += fmt.Sprintf(", %d "+ecnUnusedWords, c.ECNUnused)
	}
	counters := [][]string{
		{"Counters", handled},
		{"Steered", fmt.Sprintf("%d steered, %d too large to encapsulate, %d with no route to their first segment", c.Steered, c.Unsteered, c.Unrouted)},
	}
	s := info.Steering
	if s == nil || len(s.Policies) == 0 {
		pairs(w, append(rows, counters...))
		return
	}
	pairs(w, rows)
	header := []string{"Selects", "Source", "Path", "Overhead"}
	captures := slices.ContainsFunc(s.Policies, func(policy SteerPolicy) bool { return policy.Capture != nil })
	if captures {
		header = append(header, "Capture")
	}
	policies := make([][]string, 0, len(s.Policies))
	for _, policy := range s.Policies {
		row := []string{selectorText(policy), policy.Source.String(), pathText(policy), fmt.Sprintf("%d B", policy.Overhead)}
		if captures {
			row = append(row, captureText(policy.Capture))
		}
		policies = append(policies, row)
	}
	indented(w, func(w io.Writer) { table(w, header, policies) })
	pairs(w, counters)
}

// segmentText is a segment as the file spells it, then an egress segment's
// part of the exit
func segmentText(s LocalSegment) string {
	parts := []string{s.SID.String(), s.Behavior}
	if s.Deliver != "" {
		parts = append(parts, "deliver "+s.Deliver)
	}
	if len(s.Allow) > 0 {
		allow := make([]string, 0, len(s.Allow))
		for _, prefix := range s.Allow {
			allow = append(allow, prefix.String())
		}
		parts = append(parts, "allow "+strings.Join(allow, " "))
	}
	text := strings.Join(parts, " ")
	if e := s.Egress; e != nil {
		served := "served"
		if !e.Served {
			served = "not served"
		}
		ready := "ready for none"
		if len(e.Ready) > 0 {
			ready = "ready for " + strings.Join(e.Ready, " ")
		}
		text += ", " + served + ", " + ready
	}
	return text
}

// selectorText is a policy's selector as the file spells it
func selectorText(p SteerPolicy) string {
	var parts []string
	if p.From.IsValid() {
		parts = append(parts, "from "+p.From.String())
	}
	if p.To.IsValid() {
		parts = append(parts, "to "+p.To.String())
	}
	return strings.Join(parts, " ")
}

func pathText(p SteerPolicy) string {
	path := make([]string, 0, len(p.Path))
	for _, segment := range p.Path {
		path = append(path, segment.String())
	}
	return strings.Join(path, " ")
}
