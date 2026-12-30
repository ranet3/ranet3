// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/schema"
	"ranet3.com/pkgs/ranet3/srv6"
)

func prepareExitMatrixAddr(last byte) netip.Addr {
	return netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 15: last})
}

func prepareExitMatrixConfig(file *exitchoice.File) *config.Config {
	return &config.Config{
		Link:    config.Link{MTU: uint16(srv6.MinimumIPv6MTU + srv6.Overhead(3))},
		Overlay: []schema.Prefix{{Prefix: netip.PrefixFrom(prepareExitMatrixAddr(0), 64)}},
		Cap: config.Caps{
			Exit: file,
			Table: &kernel.Table{
				Proto: 99,
				Addresses: []schema.Prefix{
					{Prefix: netip.PrefixFrom(prepareExitMatrixAddr(9), 128)},
					{Prefix: netip.PrefixFrom(prepareExitMatrixAddr(1), 128)},
				},
			},
		},
	}
}

type prepareExitMatrixWant struct {
	resolution exitchoice.Resolution
	mode       *kernel.ExitMode
	source     netip.Addr
	decline    bool
	refuse     bool
	overhead   int
}

func TestPrepareExitMatrix(t *testing.T) {
	source := prepareExitMatrixAddr(9)
	a, b := prepareExitMatrixAddr(2), prepareExitMatrixAddr(3)
	c, d := prepareExitMatrixAddr(4), prepareExitMatrixAddr(5)
	paths := map[string][]schema.Addr{
		"east":   {{Addr: a}},
		"west":   {{Addr: d}, {Addr: b}},
		"unused": {{Addr: c}, {Addr: b}, {Addr: a}},
	}
	east, automatic, fallback := "east", "auto", "none"
	f0 := prepareExitMatrixConfig(nil)
	f1 := prepareExitMatrixConfig(&exitchoice.File{Paths: paths})
	f2 := prepareExitMatrixConfig(&exitchoice.File{Paths: paths, Default: &east, Fallback: &fallback})
	f3 := prepareExitMatrixConfig(&exitchoice.File{Paths: paths, Default: &automatic})

	mode := &kernel.ExitMode{Fallback: kernel.FallbackNone}
	off := prepareExitMatrixWant{resolution: exitchoice.Resolution{State: "off"}}
	none := prepareExitMatrixWant{resolution: exitchoice.Resolution{State: "none"}}
	auto := prepareExitMatrixWant{resolution: exitchoice.Resolution{State: "auto"}, mode: mode}
	filePath := prepareExitMatrixWant{
		resolution: exitchoice.Resolution{State: "path", Name: "east", SIDs: []netip.Addr{a}},
		mode:       mode, source: source, overhead: srv6.Overhead(1),
	}
	savedPath := prepareExitMatrixWant{
		resolution: exitchoice.Resolution{State: "path", Name: "west", SIDs: []netip.Addr{d, b}},
		mode:       mode, source: source, overhead: srv6.Overhead(2),
	}
	list := prepareExitMatrixWant{
		resolution: exitchoice.Resolution{State: "list", SIDs: []netip.Addr{c, a}},
		mode:       mode, source: source, overhead: srv6.Overhead(2),
	}
	gone := prepareExitMatrixWant{
		resolution: exitchoice.Resolution{State: "held", Reason: "path no longer defined"},
		mode:       mode, decline: true, refuse: true,
	}
	refused := prepareExitMatrixWant{
		resolution: exitchoice.Resolution{State: "held", Reason: "path no longer valid"},
		mode:       mode, decline: true, refuse: true,
	}
	invalid := prepareExitMatrixWant{
		resolution: exitchoice.Resolution{State: "held", Reason: "invalid choice"},
		mode:       mode, decline: true, refuse: true,
	}
	unreadable := prepareExitMatrixWant{
		resolution: exitchoice.Resolution{State: "held", Reason: "unreadable choice"},
		mode:       mode, decline: true, refuse: true,
	}

	named := &exitchoice.Choice{Kind: "path", Name: "west"}
	malformed := &exitchoice.Choice{Kind: "auto", Name: "west"}
	readErr := errors.New("cannot read choice")
	for _, row := range []struct {
		name           string
		saved          *exitchoice.Choice
		readErr        error
		f0, f1, f2, f3 prepareExitMatrixWant
	}{
		{"missing", nil, nil, off, none, filePath, auto},
		{"clear", &exitchoice.Choice{Kind: "clear"}, nil, off, none, none, none},
		{"named", named, nil, off, savedPath, savedPath, savedPath},
		{"gone", &exitchoice.Choice{Kind: "path", Name: "gone"}, nil, off, gone, gone, gone},
		{"list", &exitchoice.Choice{Kind: "list", SIDs: []netip.Addr{c, a}}, nil, off, list, list, list},
		{"refused", &exitchoice.Choice{Kind: "list", SIDs: []netip.Addr{d, b, a, c}}, nil, off, refused, refused, refused},
		{"auto", &exitchoice.Choice{Kind: "auto"}, nil, off, auto, auto, auto},
		{"malformed", malformed, nil, off, invalid, invalid, invalid},
		{"duplicate", &exitchoice.Choice{Kind: "list", SIDs: []netip.Addr{a, a}}, nil, off, invalid, invalid, invalid},
		{"unreadable", nil, readErr, off, unreadable, unreadable, unreadable},
		{"saved-and-error", named, readErr, off, unreadable, unreadable, unreadable},
		{"malformed-and-error", malformed, readErr, off, unreadable, unreadable, unreadable},
	} {
		for _, file := range []struct {
			name string
			cfg  *config.Config
			want prepareExitMatrixWant
		}{
			{"no-table", &config.Config{}, row.f0},
			{"F0", f0, row.f0},
			{"F1", f1, row.f1},
			{"F2", f2, row.f2},
			{"F3", f3, row.f3},
		} {
			t.Run(file.name+"/"+row.name, func(t *testing.T) {
				checkPrepareExitMatrix(t, file.cfg, row.saved, row.readErr, file.want)
			})
		}
	}
}

func TestPrepareExitMatrixChanges(t *testing.T) {
	source := prepareExitMatrixAddr(9)
	a, b, c := prepareExitMatrixAddr(2), prepareExitMatrixAddr(3), prepareExitMatrixAddr(4)
	automatic, uplink := "auto", "uplink"
	file := exitchoice.File{Default: &automatic, Fallback: &uplink, Forward: []string{"z*", "a*"}}
	first, replacement := file, file
	first.Paths = map[string][]schema.Addr{"west": {{Addr: b}, {Addr: a}}}
	replacement.Paths = map[string][]schema.Addr{"west": {{Addr: c}, {Addr: b}}}
	absent := prepareExitMatrixConfig(&file)
	noSource := prepareExitMatrixConfig(&file)
	noSource.Cap.Table.Addresses = nil
	small := prepareExitMatrixConfig(&file)
	small.Link.MTU = uint16(srv6.MinimumIPv6MTU + srv6.Overhead(2) - 1)

	named := &exitchoice.Choice{Kind: "path", Name: "west"}
	list := &exitchoice.Choice{Kind: "list", SIDs: []netip.Addr{c, a}}
	mode := &kernel.ExitMode{Fallback: kernel.FallbackUplink, Forward: []string{"z*", "a*"}}
	stale := prepareExitMatrixWant{
		resolution: exitchoice.Resolution{State: "held", Reason: "path no longer valid"},
		mode:       mode, decline: true, refuse: true,
	}
	for _, tc := range []struct {
		name  string
		cfg   *config.Config
		saved *exitchoice.Choice
		want  prepareExitMatrixWant
	}{
		{"original", prepareExitMatrixConfig(&first), named, prepareExitMatrixWant{
			resolution: exitchoice.Resolution{State: "path", Name: "west", SIDs: []netip.Addr{b, a}},
			mode:       mode, source: source, overhead: srv6.Overhead(2),
		}},
		{"held", absent, named, prepareExitMatrixWant{
			resolution: exitchoice.Resolution{State: "held", Reason: "path no longer defined"},
			mode:       mode, decline: true, refuse: true,
		}},
		{"returned", prepareExitMatrixConfig(&replacement), named, prepareExitMatrixWant{
			resolution: exitchoice.Resolution{State: "path", Name: "west", SIDs: []netip.Addr{c, b}},
			mode:       mode, source: source, overhead: srv6.Overhead(2),
		}},
		{"valid-list", absent, list, prepareExitMatrixWant{
			resolution: exitchoice.Resolution{State: "list", SIDs: []netip.Addr{c, a}},
			mode:       mode, source: source, overhead: srv6.Overhead(2),
		}},
		{"lost-source", noSource, list, stale},
		{"reduced-mtu", small, list, stale},
		{"clear", absent, &exitchoice.Choice{Kind: "clear"}, prepareExitMatrixWant{
			resolution: exitchoice.Resolution{State: "none"},
		}},
		{"automatic", absent, nil, prepareExitMatrixWant{
			resolution: exitchoice.Resolution{State: "auto"}, mode: mode,
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkPrepareExitMatrix(t, tc.cfg, tc.saved, nil, tc.want)
		})
	}
}

// steersAs reports two steering tables of the same entries and the same default
func steersAs(a, b *srv6.SteerTable) bool {
	return sameSteeringDefault(a, b) && slices.Equal(a.Entries(), b.Entries())
}

// a node with no exit chosen asks the kernel and the tun for what it asks for without cap.exit, whatever the block says beside that, under
// cap.table.sourced as well
func TestExitNoneAsksForWhatNoBlockDoes(t *testing.T) {
	const change = 17
	steered := func(file *exitchoice.File, sourced *kernel.Sourced) *config.Config {
		cfg := prepareExitMatrixConfig(file)
		table := *cfg.Cap.Table
		table.Sourced = sourced
		cfg.Cap.Table = &table
		cfg.Cap.Segment = &srv6.Segments{Source: schema.Addr{Addr: prepareExitMatrixAddr(9)}, Steer: []srv6.Steer{{
			From: schema.PrefixFrom(netip.PrefixFrom(prepareExitMatrixAddr(9), 128)),
			To:   schema.PrefixFrom(netip.PrefixFrom(prepareExitMatrixAddr(32), 128)),
			Via:  []schema.Addr{{Addr: prepareExitMatrixAddr(6)}},
		}}}
		return cfg
	}
	paths := map[string][]schema.Addr{"east": {{Addr: prepareExitMatrixAddr(2)}}}
	cleared := &exitchoice.Choice{Kind: "clear"}
	for _, tc := range []struct {
		name  string
		file  exitchoice.File
		saved *exitchoice.Choice
	}{
		{"an empty block", exitchoice.File{}, nil},
		{"paths without a default", exitchoice.File{Paths: paths, Forward: []string{"a*"}, Inbound: []string{"22/tcp"}}, nil},
		{"fallback uplink without a default", exitchoice.File{Paths: paths, Fallback: new("uplink")}, nil},
		{"a saved clear without a default", exitchoice.File{Paths: paths}, cleared},
		{"a saved clear against a path by default", exitchoice.File{Paths: paths, Default: new("east"), Fallback: new("none")}, cleared},
		{"a saved clear against auto by default", exitchoice.File{Paths: paths, Default: new("auto")}, cleared},
	} {
		for name, sourced := range map[string]*kernel.Sourced{"": nil, " under a sourced key": {}} {
			t.Run(tc.name+name, func(t *testing.T) {
				without, err := prepareExit(steered(nil, sourced), nil, nil, change)
				if err != nil {
					t.Fatal(err)
				}
				got, err := prepareExit(steered(&tc.file, sourced), tc.saved, nil, change)
				if err != nil {
					t.Fatal(err)
				}
				if got.resolution.State != "none" {
					t.Fatalf("resolved to %+v, want none", got.resolution)
				}
				if !reflect.DeepEqual(got.table, without.table) {
					t.Errorf("asks the kernel for %+v, want %+v as without the block", got.table, without.table)
				}
				if !steersAs(got.steering, without.steering) {
					t.Errorf("asks the tun for %+v, want %+v as without the block", got.steering, without.steering)
				}
				if !sameRequest(without, got) || !sameRequest(got, without) {
					t.Error("counts as another request than the one without the block")
				}
			})
		}
	}
}

func checkPrepareExitMatrix(t *testing.T, cfg *config.Config, saved *exitchoice.Choice, readErr error, want prepareExitMatrixWant) {
	t.Helper()
	written := cfg.WrittenTable()
	for _, change := range []struct {
		name string
		id   uint64
	}{
		{"zero", 0},
		{"high", 1<<63 | 17},
	} {
		t.Run(change.name, func(t *testing.T) {
			var table *kernel.Table
			if written != nil {
				expected := written.WithExit(want.mode, want.source, want.resolution.SIDs, want.decline, change.id)
				table = &expected
			}
			got, err := prepareExit(cfg, saved, readErr, change.id)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got.resolution, want.resolution) {
				t.Errorf("resolution = %+v, want %+v", got.resolution, want.resolution)
			}
			if got.table != nil && !reflect.DeepEqual(got.table.Mode(), want.mode) {
				t.Errorf("mode = %+v, want %+v", got.table.Mode(), want.mode)
			}
			if !reflect.DeepEqual(got.table, table) {
				t.Errorf("effective table = %+v, want %+v", got.table, table)
			}
			if got.local != nil {
				t.Error("unexpected local segments")
			}
			if refuse := got.steering.RefusesDefault(); refuse != want.refuse {
				t.Errorf("RefusesDefault = %t, want %t", refuse, want.refuse)
			}
			policy := got.steering.Default()
			if want.resolution.SIDs == nil {
				if policy != nil {
					t.Errorf("unexpected steering default %v", policy)
				}
			} else if policy == nil {
				t.Error("missing steering default")
			} else if policy.Source != want.source || !reflect.DeepEqual(policy.Path, want.resolution.SIDs) {
				t.Errorf("steering default = %v via %v, want %v via %v", policy.Source, policy.Path, want.source, want.resolution.SIDs)
			}
			if overhead := got.steering.Overhead(); overhead != want.overhead {
				t.Errorf("overhead = %d, want %d", overhead, want.overhead)
			}
		})
	}
}

func TestPrepareExitMatrixInvalidPaths(t *testing.T) {
	a, b := prepareExitMatrixAddr(2), prepareExitMatrixAddr(3)
	c, d := prepareExitMatrixAddr(4), prepareExitMatrixAddr(5)
	east := "east"
	repeated := []schema.Addr{{Addr: b}, {Addr: b}}
	tooLong := []schema.Addr{{Addr: d}, {Addr: c}, {Addr: b}, {Addr: a}}
	for _, tc := range []struct {
		name    string
		unused  []schema.Addr
		saved   *exitchoice.Choice
		readErr error
		reason  string
	}{
		{"valid-default", repeated, nil, nil, "exit path repeats segment"},
		{"clear", tooLong, &exitchoice.Choice{Kind: "clear"}, nil, "link.mtu"},
		{"read-error", repeated, &exitchoice.Choice{Kind: "auto"}, errors.New("cannot read choice"), "exit path repeats segment"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := prepareExitMatrixConfig(&exitchoice.File{
				Default: &east,
				Paths: map[string][]schema.Addr{
					"east":   {{Addr: a}},
					"unused": tc.unused,
				},
			})
			got, err := prepareExit(cfg, tc.saved, tc.readErr, 1<<63|17)
			want := "cap.exit.paths[\"unused\"]: " + tc.reason
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("error = %v, want %q", err, want)
			}
			if !reflect.DeepEqual(got, exitSelection{}) {
				t.Errorf("selection on error = %+v, want zero", got)
			}
		})
	}
}
