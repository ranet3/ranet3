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

func TestCheckExitRequest(t *testing.T) {
	addr := func(suffix byte) netip.Addr {
		return netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 15: suffix})
	}
	local, first, last := addr(3), addr(6), addr(4)
	config := func() *Config {
		c := new(Config)
		c.Link.MTU = 1500
		c.Overlay = []schema.Prefix{{Prefix: netip.PrefixFrom(addr(0), 122)}}
		c.Cap.Segment = &srv6.Segments{
			Source: schema.AddrFrom(addr(1)),
			Local:  []srv6.Segment{{SID: schema.AddrFrom(local), Behavior: srv6.BehaviorEnd}},
		}
		return c
	}
	missing := func() *exitchoice.File { return nil }
	noDefault := func() *exitchoice.File { return &exitchoice.File{} }
	current := func() *exitchoice.File {
		return &exitchoice.File{
			Paths:   map[string][]schema.Addr{"Main": {schema.AddrFrom(first), schema.AddrFrom(last)}},
			Default: new("Main"),
		}
	}
	invalid := func() *exitchoice.File {
		file := current()
		file.Paths["Other"] = []schema.Addr{schema.AddrFrom(local), schema.AddrFrom(last)}
		return file
	}

	invalidForward := func() *exitchoice.File {
		file := current()
		file.Forward = []string{"z*", ""}
		return file
	}
	validForward := func() *exitchoice.File {
		file := current()
		file.Forward = []string{"z1*", "a?"}
		return file
	}
	withoutDefault := func() *exitchoice.File {
		file := validForward()
		file.Default = nil
		file.Fallback = new("uplink")
		return file
	}
	autoDefault := func() *exitchoice.File {
		return &exitchoice.File{Default: new("auto"), Fallback: new("uplink")}
	}

	zero := exitchoice.Choice{}
	listChoice := exitchoice.Choice{Kind: "list", SIDs: []netip.Addr{last, first}}
	linkErr := "kernel: cap.exit forward holds an empty entry, which names no link"
	clearChoice := exitchoice.Choice{Kind: "clear"}
	wrongCase := exitchoice.Choice{Kind: "path", Name: "main"}
	localErr := fmt.Sprintf("exit path cannot start or end at local segment %s", local)
	fileErr := `cap.exit.paths["Other"]: ` + localErr
	for _, tt := range []struct {
		name       string
		file       func() *exitchoice.File
		choice     exitchoice.Choice
		useDefault bool
		wantErr    string
	}{
		{"clear without block", missing, clearChoice, false, "missing exit block"},
		{"clear with invalid unselected path", invalid, clearChoice, false, fileErr},
		{"file error precedes request error", invalid, wrongCase, false, fileErr},
		{"clear with invalid forward", invalidForward, clearChoice, false, linkErr},
		{"default with invalid forward", invalidForward, zero, true, linkErr},
		{"wrong case with invalid forward", invalidForward, wrongCase, false, linkErr},
		{"list with invalid forward", invalidForward, listChoice, false, linkErr},
		{"clear with valid forward", validForward, clearChoice, false, ""},
		{"default with valid forward", validForward, zero, true, ""},
		{"wrong case with valid forward", validForward, wrongCase, false, `path "main": undefined path`},
		{"list with valid forward", validForward, listChoice, false, ""},
		{"uplink without default", withoutDefault, zero, true, "no exit default configured"},
		{"exact name without default", withoutDefault, exitchoice.Choice{Kind: "path", Name: "Main"}, false, ""},
		{"auto default with uplink", autoDefault, zero, true, ""},
		{"clear without default", noDefault, clearChoice, false, ""},
		{"missing default", noDefault, zero, true, "no exit default configured"},
		{"current default", current, zero, true, ""},
		{"default with invalid file", invalid, zero, true, fileErr},
		{"default with clear", current, clearChoice, true, "default does not take a choice"},
		{"default with name", current, exitchoice.Choice{Name: "Main"}, true, "default does not take a choice"},
		{"default with empty SIDs", current, exitchoice.Choice{SIDs: []netip.Addr{}}, true, "default does not take a choice"},
		{"exact name", current, exitchoice.Choice{Kind: "path", Name: "Main"}, false, ""},
		{"wrong case", current, wrongCase, false, `path "main": undefined path`},
		{"local waypoint", current, exitchoice.Choice{Kind: "list", SIDs: []netip.Addr{first, local, last}}, false, ""},
		{"local first", current, exitchoice.Choice{Kind: "list", SIDs: []netip.Addr{local, first, last}}, false, localErr},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c, file, choice := config(), tt.file(), tt.choice
			choice.SIDs = slices.Clone(tt.choice.SIDs)
			err := c.CheckExitRequest(file, choice, tt.useDefault)
			if !reflect.DeepEqual(c, config()) {
				t.Error("CheckExitRequest changed the configuration")
			}
			if !reflect.DeepEqual(file, tt.file()) {
				t.Error("CheckExitRequest changed the file")
			}
			if !reflect.DeepEqual(choice, tt.choice) {
				t.Error("CheckExitRequest changed the choice")
			}
			if tt.wantErr == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || err.Error() != tt.wantErr {
				t.Fatalf("CheckExitRequest returned %v, want %q", err, tt.wantErr)
			}
		})
	}
}
