// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"net/netip"
	"reflect"
	"slices"
	"testing"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/schema"
	"ranet3.com/pkgs/ranet3/srv6"
)

// The segments view reads each local segment, an egress one with whether its
// SID is served and the families the mesh egresses, each steering policy with
// its selector, stopped or not, the exit path, which a stop leaves on,
// and the counters ranet3 status reports
func TestDebugSegmentsReadsTheSegmentsAndSteeringTheMeshHolds(t *testing.T) {
	c := writable(t)
	table, err := srv6.NewLocalTable([]srv6.Segment{
		{SID: schema.MustAddr("3fff:b:0:200::1"), Behavior: srv6.BehaviorEnd},
		egressSegment("3fff:b:0:200::2", "3fff:a::/32"),
	}, []schema.Prefix{schema.MustPrefix("3fff::/16")})
	if err != nil {
		t.Fatal(err)
	}
	c.Mesh.SetSegments(table)
	c.SetEgressReady(false, true, true)
	got := c.DebugSegments()
	sid := func(s string) netip.Addr { return netip.MustParseAddr(s) }
	want := control.SegmentsInfo{
		Segments: []control.LocalSegment{
			{SID: sid("3fff:b:0:200::1"), Behavior: "End"},
			{SID: sid("3fff:b:0:200::2"), Behavior: "End.DT46", Deliver: "egress", Allow: []netip.Prefix{netip.MustParsePrefix("3fff:a::/32")},
				Egress: &control.SegmentEgress{Served: true, Ready: []string{"ipv6"}}},
		},
		Steering: &control.Steering{Enabled: true, Overhead: srv6.Overhead(1), Policies: []control.SteerPolicy{
			{To: netip.MustParsePrefix("3fff:1::/48"), Source: sid("3fff:b:0:100::1"), Path: []netip.Addr{sid("3fff:b:0:206::1")}, Overhead: srv6.Overhead(1)},
		}},
		Counters: control.SegmentCounters(c.Mesh.SegmentCounters()),
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("the segments view reads\n%+v\nwant\n%+v", got, want)
	}
	c.Mesh.SetSteeringEnabled(false)
	c.SetEgressReady(false, true, false)
	if got := c.DebugSegments(); got.Steering == nil || got.Steering.Enabled ||
		len(got.Segments) < 2 || got.Segments[1].Egress == nil || got.Segments[1].Egress.Served {
		t.Errorf("with steering stopped and egress SIDs unserved, got steering %+v and segments %+v", got.Steering, got.Segments)
	}
	steered := c.Mesh.Steering()
	c.Mesh.SetSegments(nil)
	c.Mesh.SetSteering(nil)
	if got := c.DebugSegments(); got.Segments != nil || got.Steering != nil {
		t.Errorf("a node with no segment and no policy reads %+v", got)
	}

	// A refusal replaces the exit path without removing explicit entries.
	path := []netip.Addr{sid("3fff:b:0:406::1"), sid("3fff:b:0:206::1")}
	exitPath := &control.SteerPolicy{Source: sid("3fff:b:0:100::1"), Path: path, Overhead: srv6.Overhead(2)}
	exitPath.Path = slices.Clone(path)
	pathOnly, err := (*srv6.SteerTable)(nil).WithDefault(exitPath.Source, path)
	if err != nil {
		t.Fatal(err)
	}
	combined, err := steered.WithDefault(exitPath.Source, path)
	if err != nil {
		t.Fatal(err)
	}
	for _, enabled := range []bool{true, false} {
		entries := *want.Steering
		entries.Enabled = enabled
		exit := control.Steering{Enabled: enabled, Overhead: exitPath.Overhead, ExitPath: exitPath}
		both := exit
		both.Policies = entries.Policies

		for _, tc := range []struct {
			name  string
			table *srv6.SteerTable
			want  *control.Steering
		}{
			{"no policy", nil, nil},
			{"explicit policy", steered, &entries},
			{"exit path alone", pathOnly, &exit},
			{"exit path beside a policy", combined, &both},
			{"refusal alone", pathOnly.WithRefusal(), nil},
			{"refusal beside a policy", combined.WithRefusal(), &entries},
		} {
			c.Mesh.SetSteering(tc.table)
			c.Mesh.SetSteeringEnabled(enabled)
			got := c.DebugSegments().Steering
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("%s with steering enabled %v reads %+v, want %+v", tc.name, enabled, got, tc.want)
				continue
			}
			if got == nil || got.ExitPath == nil {
				continue
			}

			clear(got.ExitPath.Path)
			if live := tc.table.Default(); live == nil || !slices.Equal(live.Path, exitPath.Path) {
				t.Errorf("clearing the reported %s changed the mesh path to %+v", tc.name, live)
			}
			if again := c.DebugSegments().Steering; !reflect.DeepEqual(again, tc.want) {
				t.Errorf("after clearing the reported %s, steering reads %+v, want %+v", tc.name, again, tc.want)
			}
		}
	}
}
