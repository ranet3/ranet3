// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package config

import (
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/schema"
	"ranet3.com/pkgs/ranet3/srv6"
)

func TestExitAdmission(t *testing.T) {
	addr := func(suffix byte) netip.Addr {
		return netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 15: suffix})
	}
	local, first, last := addr(3), addr(6), addr(4)
	config := func(mtu uint16) *Config {
		c := new(Config)
		c.Link.MTU = mtu
		c.Overlay = []schema.Prefix{{Prefix: netip.PrefixFrom(addr(0), 122)}}
		c.Cap.Segment = &srv6.Segments{
			Source: schema.AddrFrom(addr(1)),
			Local:  []srv6.Segment{{SID: schema.AddrFrom(local), Behavior: srv6.BehaviorEnd}},
		}
		return c
	}
	type input struct {
		c      *Config
		file   *exitchoice.File
		choice exitchoice.Choice
	}
	run := func(name string, fixture func() input, fileErr, requestErr string, want exitchoice.Resolution) {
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
				if !reflect.DeepEqual(in.choice, before.choice) {
					t.Fatalf("%s changed the choice", operation)
				}
			}

			err := in.c.checkExitFile(in.file)
			unchanged("checkExitFile")
			if fileErr != "" {
				if err == nil || err.Error() != fileErr {
					t.Fatalf("checkExitFile returned %v, want %q", err, fileErr)
				}
				got, err := in.c.ResolveExit(in.file, &in.choice, nil)
				unchanged("ResolveExit")
				if err == nil || err.Error() != fileErr || !reflect.DeepEqual(got, exitchoice.Resolution{}) {
					t.Fatalf("ResolveExit returned %+v and %v, want zero resolution and %q", got, err, fileErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}

			err = in.c.CheckExitRequest(in.file, in.choice, false)
			unchanged("CheckExitRequest")
			if requestErr == "" {
				if err != nil {
					t.Errorf("CheckExitRequest returned %v", err)
				}
			} else if err == nil || err.Error() != requestErr {
				t.Errorf("CheckExitRequest returned %v, want %q", err, requestErr)
			}

			got, err := in.c.ResolveExit(in.file, &in.choice, nil)
			unchanged("ResolveExit")
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Fatalf("ResolveExit returned %+v and %v, want %+v and no error", got, err, want)
			}
			if got.SIDs != nil {
				again, err := in.c.ResolveExit(in.file, &in.choice, nil)
				unchanged("second ResolveExit")
				if err != nil || !reflect.DeepEqual(again, want) {
					t.Fatalf("second ResolveExit returned %+v and %v, want %+v and no error", again, err, want)
				}
				clear(got.SIDs)
				unchanged("clearing the resolved SIDs")
				if !slices.Equal(again.SIDs, want.SIDs) {
					t.Error("clearing one result changed the other")
				}
			}
		})
	}

	valid := []netip.Addr{first, last}
	minimum := uint16(srv6.MinimumIPv6MTU + srv6.Overhead(len(valid)))
	mtuErr := "link.mtu is 1359 bytes, but this exit path requires at least 1360 bytes"
	localErr := fmt.Sprintf("exit path cannot start or end at local segment %s", local)
	for _, tt := range []struct {
		name       string
		mtu        uint16
		sids       []netip.Addr
		pathErr    string
		requestErr string
		held       string
	}{
		{"minimum MTU", minimum, valid, "", "", ""},
		{"one byte short", minimum - 1, valid, mtuErr, mtuErr, "path no longer valid"},
		{"local endpoint", minimum, []netip.Addr{first, local}, localErr, localErr, "path no longer valid"},
		{
			"duplicate SID", minimum, []netip.Addr{first, first},
			fmt.Sprintf("exit path repeats segment %s", first),
			"sids[2] duplicates sids[1]", "invalid choice",
		},
	} {
		named := func() input {
			path := []schema.Addr{schema.AddrFrom(tt.sids[0]), schema.AddrFrom(tt.sids[1])}
			file := &exitchoice.File{Paths: map[string][]schema.Addr{"Main": path}, Default: new("Main")}
			return input{config(tt.mtu), file, exitchoice.Choice{Kind: "path", Name: "Main"}}
		}
		unlisted := func() input {
			file := &exitchoice.File{Default: new("auto")}
			return input{config(tt.mtu), file, exitchoice.Choice{Kind: "list", SIDs: slices.Clone(tt.sids)}}
		}

		var fileErr string
		if tt.pathErr != "" {
			fileErr = `cap.exit.paths["Main"]: ` + tt.pathErr
		}
		run(tt.name+"/named", named, fileErr, "", exitchoice.Resolution{State: "path", Name: "Main", SIDs: tt.sids})
		want := exitchoice.Resolution{State: "list", SIDs: tt.sids}
		if tt.held != "" {
			want = exitchoice.Resolution{State: "held", Reason: tt.held}
		}
		run(tt.name+"/unlisted", unlisted, "", tt.requestErr, want)
	}
}
