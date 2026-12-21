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
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/schema"
	"ranet3.com/pkgs/ranet3/srv6"
)

func exitSourceAddr(subnet, host byte) netip.Addr {
	return netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 7: subnet, 15: host})
}

func TestExitSource(t *testing.T) {
	host := func(addr netip.Addr) schema.Prefix {
		return schema.Prefix{Prefix: netip.PrefixFrom(addr, addr.BitLen())}
	}
	var none netip.Addr
	explicit := exitSourceAddr(1, 1)
	first, second := exitSourceAddr(1, 3), exitSourceAddr(1, 2)
	outside := exitSourceAddr(2, 1)
	v4 := netip.AddrFrom4([4]byte{192, 0, 2, 1})
	mapped := netip.AddrFrom16(v4.As16())
	overlay := []schema.Prefix{
		host(v4), host(mapped),
		{Prefix: netip.PrefixFrom(exitSourceAddr(1, 0), 64)},
	}
	base := Config{Overlay: overlay}
	for _, addr := range []netip.Addr{v4, mapped} {
		if !base.inOverlay(addr) {
			t.Fatalf("overlay does not contain %s", addr)
		}
	}
	ineligible := []schema.Prefix{{}, host(outside), host(v4), host(mapped)}
	table := &kernel.Table{Addresses: append(ineligible, host(first), host(second))}
	waypoint, exit := exitSourceAddr(1, 5), exitSourceAddr(1, 4)

	const unusableSource = "srv6: tunnel source %s cannot address a segment routed packet"
	const missingSource = "exit path needs cap.segment source or an IPv6 cap.table address inside overlay"
	for _, tt := range []struct {
		name    string
		source  netip.Addr
		table   *kernel.Table
		want    netip.Addr
		wantErr string
	}{
		{"explicit before table", explicit, table, explicit, ""},
		{"explicit without table", explicit, nil, explicit, ""},
		{"first eligible table address", none, table, first, ""},
		{"reversed table addresses", none, &kernel.Table{Addresses: []schema.Prefix{host(second), host(first)}}, second, ""},
		{"explicit outside overlay", outside, table, outside, fmt.Sprintf("exit path source %s lies outside overlay", outside)},
		{"explicit IPv4", v4, table, v4, fmt.Sprintf(unusableSource, v4)},
		{"explicit mapped IPv4", mapped, table, mapped, fmt.Sprintf(unusableSource, mapped)},
		{"no eligible address", none, &kernel.Table{Addresses: ineligible}, none, missingSource},
		{"empty table", none, &kernel.Table{}, none, missingSource},
		{"missing table", none, nil, none, missingSource},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := base
			c.Link.MTU = 1500
			c.Cap.Table = tt.table
			if tt.source.IsValid() {
				c.Cap.Segment = &srv6.Segments{Source: schema.Addr{Addr: tt.source}}
			}
			var written []schema.Prefix
			if tt.table != nil {
				written = slices.Clone(tt.table.Addresses)
			}
			path := []netip.Addr{waypoint, exit}
			checkSource := func() {
				t.Helper()
				if got := c.ExitSource(); got != tt.want {
					t.Errorf("ExitSource() = %v, want %v", got, tt.want)
				}
				err := c.checkExitPath(slices.Clone(path))
				if tt.wantErr == "" {
					if err != nil {
						t.Errorf("checkExitPath() failed: %v", err)
					}
				} else if err == nil || err.Error() != tt.wantErr {
					t.Errorf("checkExitPath() = %v, want %q", err, tt.wantErr)
				}
			}
			checkSource()
			name := "Main"
			c.Cap.Exit = &exitchoice.File{
				Paths:   map[string][]schema.Addr{"Main": {{Addr: waypoint}, {Addr: exit}}},
				Default: &name,
			}
			checkSource()
			fileErr := c.checkExitFile(c.Cap.Exit)
			got, err := c.ResolveExit(c.Cap.Exit, nil, nil)
			if tt.table != nil && !slices.Equal(tt.table.Addresses, written) {
				t.Errorf("table addresses changed from %v to %v", written, tt.table.Addresses)
			}
			if tt.wantErr != "" {
				want := "cap.exit.paths[\"Main\"]: " + tt.wantErr
				if fileErr == nil || fileErr.Error() != want {
					t.Errorf("checkExitFile() = %v, want %q", fileErr, want)
				}
				if err == nil || err.Error() != want || !reflect.DeepEqual(got, exitchoice.Resolution{}) {
					t.Errorf("ResolveExit() = (%+v, %v), want no selection and %q", got, err, want)
				}
				return
			}
			if fileErr != nil {
				t.Errorf("checkExitFile() failed: %v", fileErr)
			}
			want := exitchoice.Resolution{State: "path", Name: "Main", SIDs: path}
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Errorf("ResolveExit() = (%+v, %v), want %+v", got, err, want)
			}
		})
	}
}

func TestExitSourceWithoutSelectedPath(t *testing.T) {
	source := exitSourceAddr(1, 1)
	var c Config
	c.Overlay = []schema.Prefix{{Prefix: netip.PrefixFrom(exitSourceAddr(1, 0), 64)}}
	c.Link.MTU = 1500
	c.Cap.Segment = &srv6.Segments{Source: schema.Addr{Addr: source}}
	paths := map[string][]schema.Addr{"Main": {{Addr: exitSourceAddr(1, 4)}}}
	name, auto := "Main", "auto"
	for _, tt := range []struct {
		name  string
		file  *exitchoice.File
		saved *exitchoice.Choice
		state string
	}{
		{"absent", nil, nil, "off"},
		{"empty block", &exitchoice.File{}, nil, "none"},
		{"empty paths", &exitchoice.File{Paths: map[string][]schema.Addr{}}, nil, "none"},
		{"unused path", &exitchoice.File{Paths: paths}, nil, "none"},
		{"automatic", &exitchoice.File{Paths: paths, Default: &auto}, nil, "auto"},
		{"cleared default", &exitchoice.File{Paths: paths, Default: &name}, &exitchoice.Choice{Kind: "clear"}, "none"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c.Cap.Exit = tt.file
			if got := c.ExitSource(); got != source {
				t.Errorf("ExitSource() = %v, want %v", got, source)
			}
			got, err := c.ResolveExit(c.Cap.Exit, tt.saved, nil)
			if err != nil || !reflect.DeepEqual(got, exitchoice.Resolution{State: tt.state}) {
				t.Errorf("ResolveExit() = (%+v, %v), want %s without a path", got, err, tt.state)
			}
		})
	}
}
