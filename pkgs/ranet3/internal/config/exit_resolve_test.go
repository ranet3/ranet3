// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package config

import (
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/schema"
	"ranet3.com/pkgs/ranet3/srv6"
)

func TestResolveExit(t *testing.T) {
	addr := func(suffix byte) netip.Addr {
		return netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 15: suffix})
	}
	local, first, last := addr(3), addr(6), addr(4)
	valid := []netip.Addr{first, last}
	config := func() *Config {
		c := new(Config)
		c.Link.MTU = uint16(srv6.MinimumIPv6MTU + srv6.Overhead(len(valid)))
		c.Overlay = []schema.Prefix{{Prefix: netip.PrefixFrom(addr(0), 122)}}
		c.Cap.Segment = &srv6.Segments{
			Source: schema.AddrFrom(addr(1)),
			Local:  []srv6.Segment{{SID: schema.AddrFrom(local), Behavior: srv6.BehaviorEnd}},
		}
		return c
	}
	type input struct {
		c       *Config
		file    *exitchoice.File
		saved   *exitchoice.Choice
		readErr error
	}
	run := func(name string, fixture func() input, wantErr string, want exitchoice.Resolution) {
		t.Run(name, func(t *testing.T) {
			in, before := fixture(), fixture()
			unchanged := func(operation string) {
				t.Helper()
				if !reflect.DeepEqual(in.c, before.c) {
					t.Fatalf("%s changed the configuration", operation)
				}
				if !reflect.DeepEqual(in.file, before.file) {
					t.Fatalf("%s changed the file", operation)
				}
				if !reflect.DeepEqual(in.saved, before.saved) {
					t.Fatalf("%s changed the saved choice", operation)
				}
			}
			resolve := func() exitchoice.Resolution {
				t.Helper()
				got, err := in.c.ResolveExit(in.file, in.saved, in.readErr)
				unchanged("ResolveExit")
				if wantErr == "" {
					if err != nil {
						t.Fatalf("ResolveExit returned %v", err)
					}
				} else if err == nil || err.Error() != wantErr {
					t.Fatalf("ResolveExit returned %v, want %q", err, wantErr)
				}
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("ResolveExit returned %+v, want %+v", got, want)
				}
				return got
			}

			got := resolve()
			if got.SIDs != nil {
				again := resolve()
				clear(got.SIDs)
				unchanged("clearing the resolved SIDs")
				if !slices.Equal(again.SIDs, want.SIDs) {
					t.Error("clearing one result changed the other")
				}
			}
		})
	}

	named := func() input {
		path := []schema.Addr{schema.AddrFrom(first), schema.AddrFrom(last)}
		file := &exitchoice.File{Paths: map[string][]schema.Addr{"Main": path}, Default: new("Main")}
		return input{c: config(), file: file}
	}
	cleared := func() input {
		in := named()
		in.saved = &exitchoice.Choice{Kind: "clear"}
		return in
	}
	unreadable := func() input {
		in := named()
		in.readErr = errors.New("cannot read choice")
		return in
	}
	savedList := func() input {
		in := named()
		in.saved = &exitchoice.Choice{Kind: "list", SIDs: []netip.Addr{last, first}}
		return in
	}
	invalidList := func() input {
		in := savedList()
		in.saved.SIDs[1] = last
		return in
	}
	linkErr := "kernel: cap.exit forward holds an empty entry, which names no link"
	pathErr := fmt.Sprintf(`cap.exit.paths["Spare"]: exit path cannot start or end at local segment %s`, local)
	for _, tt := range []struct {
		name    string
		fixture func() input
		want    exitchoice.Resolution
	}{
		{"no record with default", named, exitchoice.Resolution{State: "path", Name: "Main", SIDs: valid}},
		{"clear", cleared, exitchoice.Resolution{State: "none"}},
		{"saved list", savedList, exitchoice.Resolution{State: "list", SIDs: []netip.Addr{last, first}}},
		{"invalid saved list", invalidList, exitchoice.Resolution{State: "held", Reason: "invalid choice"}},
		{"unreadable choice", unreadable, exitchoice.Resolution{State: "held", Reason: "unreadable choice"}},
	} {
		run(tt.name, tt.fixture, "", tt.want)
		run("invalid forward/"+tt.name, func() input {
			in := tt.fixture()
			in.file.Forward = []string{"z*", ""}
			return in
		}, linkErr, exitchoice.Resolution{})
		run("valid forward/"+tt.name, func() input {
			in := tt.fixture()
			in.file.Forward = []string{"z1*", "a?"}
			return in
		}, "", tt.want)
		run("invalid unselected path/"+tt.name, func() input {
			in := tt.fixture()
			in.file.Paths["Spare"] = []schema.Addr{schema.AddrFrom(first), schema.AddrFrom(local)}
			return in
		}, pathErr, exitchoice.Resolution{})
	}

	run("no block with read error", func() input {
		in := unreadable()
		in.file = nil
		return in
	}, "", exitchoice.Resolution{State: "off"})
	run("no record or default", func() input {
		in := named()
		in.file.Default = nil
		return in
	}, "", exitchoice.Resolution{State: "none"})
	withoutDefault := func() input {
		in := named()
		in.file.Default = nil
		in.file.Forward = []string{"z1*", "a?"}
		in.file.Fallback = new("uplink")
		return in
	}
	run("uplink without default", withoutDefault, "", exitchoice.Resolution{State: "none"})
	run("saved path without default", func() input {
		in := withoutDefault()
		in.saved = &exitchoice.Choice{Kind: "path", Name: "Main"}
		return in
	}, "", exitchoice.Resolution{State: "path", Name: "Main", SIDs: valid})
	for _, saved := range []*exitchoice.Choice{nil, {Kind: "path", Name: "Main"}, {Kind: "clear"}} {
		run(fmt.Sprintf("written none without default, saved %+v", saved), func() input {
			in := withoutDefault()
			in.file.Fallback = new("none")
			in.saved = saved
			return in
		}, noneNeedsDefault, exitchoice.Resolution{})
	}
	run("auto default with uplink", func() input {
		file := &exitchoice.File{Default: new("auto"), Fallback: new("uplink")}
		return input{c: config(), file: file}
	}, "", exitchoice.Resolution{State: "auto"})
	run("saved path overrides named default", func() input {
		in := named()
		in.file.Paths["main"] = []schema.Addr{schema.AddrFrom(last), schema.AddrFrom(first)}
		in.saved = &exitchoice.Choice{Kind: "path", Name: "main"}
		return in
	}, "", exitchoice.Resolution{State: "path", Name: "main", SIDs: []netip.Addr{last, first}})
	run("saved auto overrides named default", func() input {
		in := named()
		in.saved = &exitchoice.Choice{Kind: "auto"}
		return in
	}, "", exitchoice.Resolution{State: "auto"})
	run("missing saved path with default", func() input {
		in := named()
		in.saved = &exitchoice.Choice{Kind: "path", Name: "Missing"}
		return in
	}, "", exitchoice.Resolution{State: "held", Reason: "path no longer defined"})

	list := func() input {
		file := &exitchoice.File{Default: new("auto")}
		saved := &exitchoice.Choice{Kind: "list", SIDs: slices.Clone(valid)}
		return input{c: config(), file: file, saved: saved}
	}
	held := exitchoice.Resolution{State: "held", Reason: "path no longer valid"}
	run("saved list at minimum MTU", list, "", exitchoice.Resolution{State: "list", SIDs: valid})
	run("saved list without source", func() input {
		in := list()
		in.c.Cap.Segment.Source = schema.Addr{}
		return in
	}, "", held)
	run("saved list one byte short", func() input {
		in := list()
		in.c.Link.MTU--
		return in
	}, "", held)
}
