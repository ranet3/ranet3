// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"slices"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/srv6"
)

// DebugSegments reports the mesh's local segments, steering policies and
// counters. A stop leaves explicit policies visible and the exit path unchanged.
func (c *Client) DebugSegments() control.SegmentsInfo {
	info := control.SegmentsInfo{Counters: control.SegmentCounters(c.Mesh.SegmentCounters())}
	egress := c.segmentEgress()
	for _, segment := range c.Mesh.Segments().Segments() {
		info.Segments = append(info.Segments, localSegment(segment, egress))
	}
	table := c.Mesh.Steering()
	policies, path := table.Policies(), table.Default()
	if len(policies) != 0 || path != nil {
		steering := &control.Steering{Enabled: c.Mesh.SteeringEnabled(), Overhead: table.Overhead()}
		for _, policy := range policies {
			steering.Policies = append(steering.Policies, steerPolicyOf(policy))
		}
		if path != nil {
			policy := steerPolicyOf(*path)
			policy.Path = slices.Clone(path.Path)
			steering.ExitPath = &policy
		}
		info.Steering = steering
	}
	return info
}

// segmentEgress is an egress segment's part of the exit now: whether the
// egress SIDs are served, and the families the mesh hands to the exit
func (c *Client) segmentEgress() control.SegmentEgress {
	return control.SegmentEgress{Served: c.egressServes.Load(), Ready: readyFamilies(c.Mesh.EgressReady())}
}

// localSegment is segment on the wire, with egress where it delivers to the
// exit
func localSegment(segment srv6.Segment, egress control.SegmentEgress) control.LocalSegment {
	local := control.LocalSegment{SID: segment.SID.Addr, Behavior: segment.Behavior.String()}
	if segment.Behavior == srv6.BehaviorEndDT46 {
		local.Deliver = segment.Deliver.String()
	}
	for _, prefix := range segment.Allow {
		local.Allow = append(local.Allow, prefix.Prefix)
	}
	if segment.Deliver == srv6.DeliverEgress {
		local.Egress = &egress
	}
	return local
}

// steerPolicyOf is policy on the wire
func steerPolicyOf(policy srv6.Policy) control.SteerPolicy {
	return control.SteerPolicy{From: policy.From, To: policy.To, Source: policy.Source, Path: policy.Path, Overhead: policy.Overhead()}
}
