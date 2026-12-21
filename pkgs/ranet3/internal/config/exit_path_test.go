// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package config

import (
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/schema"
	"ranet3.com/pkgs/ranet3/srv6"
)

func TestCheckExitPath(t *testing.T) {
	addr := func(suffix byte) netip.Addr {
		return netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 15: suffix})
	}
	source, end, dt46 := addr(1), addr(3), addr(2)
	first, middle, last := addr(6), addr(5), addr(4)
	outside := addr(64)
	minimum := func(n int) uint16 {
		return uint16(1280 + 40 + 8 + 16*n)
	}
	config := func() *Config {
		c := new(Config)
		c.Link.MTU = 9000
		c.Overlay = []schema.Prefix{{Prefix: netip.PrefixFrom(addr(0), 122)}}
		c.Cap.Segment = &srv6.Segments{
			Source: schema.Addr{Addr: source},
			Local: []srv6.Segment{
				{SID: schema.Addr{Addr: end}, Behavior: srv6.BehaviorEnd},
				{SID: schema.Addr{Addr: dt46}, Behavior: srv6.BehaviorEndDT46},
			},
		}
		return c
	}
	run := func(name string, path []netip.Addr, wantErr bool, setup func(*Config)) {
		t.Run(name, func(t *testing.T) {
			c, before := config(), config()
			if setup != nil {
				setup(c)
				setup(before)
			}
			input := slices.Clone(path)
			err := c.checkExitPath(input)
			if !slices.Equal(input, path) {
				t.Errorf("checkExitPath changed %v to %v", path, input)
			}
			if !reflect.DeepEqual(c, before) {
				t.Error("checkExitPath changed the configuration")
			}
			if (err != nil) != wantErr {
				t.Errorf("checkExitPath(%v) returned %v, want error %t", path, err, wantErr)
			}
			if err != nil {
				msg := strings.ToLower(err.Error())
				if strings.Contains(msg, "cap.exit") || strings.Contains(msg, "saved") {
					t.Errorf("checkExitPath named a caller in %q", err)
				}
			}
		})
	}

	long := make([]netip.Addr, srv6.MaxSegments+1)
	for i := range long {
		long[i] = addr(byte(8 + i))
	}
	run("nil path", nil, true, nil)
	run("empty path", []netip.Addr{}, true, nil)
	run("too many segments", long, true, nil)
	var defaults Config
	defaultMTU := defaults.Link.SessionMTU()
	for n := 1; n <= srv6.MaxSegments; n++ {
		path, mtu := long[:n], minimum(n)
		run(fmt.Sprintf("length %d/minimum MTU", n), path, false, func(c *Config) {
			c.Link.MTU = mtu
		})
		run(fmt.Sprintf("length %d/one byte short", n), path, true, func(c *Config) {
			c.Link.MTU = mtu - 1
		})
		run(fmt.Sprintf("length %d/default MTU", n), path, defaultMTU < int(mtu), func(c *Config) {
			c.Link.MTU = 0
		})
	}

	run("adjacent duplicate", []netip.Addr{first, first}, true, nil)
	run("repeated endpoint", []netip.Addr{first, middle, first}, true, nil)
	run("repeated waypoint", []netip.Addr{first, middle, end, middle, last}, true, nil)
	run("unusable first SID", []netip.Addr{{}, last}, true, nil)
	run("unusable waypoint", []netip.Addr{first, {}, last}, true, nil)
	run("unusable last SID", []netip.Addr{first, {}}, true, nil)
	run("local SID alone", []netip.Addr{end}, true, nil)
	run("local End first", []netip.Addr{end, last}, true, nil)
	run("local End last", []netip.Addr{first, end}, true, nil)
	run("local End waypoint", []netip.Addr{first, end, last}, false, nil)
	run("local End.DT46 waypoint", []netip.Addr{first, dt46, last}, true, nil)
	run("local End before End.DT46", []netip.Addr{first, end, dt46, last}, true, nil)

	one := []netip.Addr{last}
	t.Run("IPv4 only overlay", func(t *testing.T) {
		v4 := config()
		v4.Overlay = []schema.Prefix{{Prefix: netip.PrefixFrom(netip.IPv4Unspecified(), 0)}}
		if err := v4.checkExitPath(one); err == nil || !strings.Contains(err.Error(), "IPv6 prefix") {
			t.Errorf("IPv4-only overlay returned %v, want missing IPv6 prefix", err)
		}
	})
	run("missing IPv6 overlay", one, true, func(c *Config) {
		c.Overlay = nil
	})
	run("missing source", one, true, func(c *Config) {
		c.Cap.Segment.Source = schema.Addr{}
	})
	run("source outside overlay", one, true, func(c *Config) {
		c.Cap.Segment.Source = schema.Addr{Addr: outside}
	})
	run("source in second prefix", one, false, func(c *Config) {
		c.Cap.Segment.Source = schema.Addr{Addr: outside}
		c.Overlay = append(c.Overlay, schema.Prefix{Prefix: netip.PrefixFrom(outside, 122)})
	})
	run("remote SID outside overlay", []netip.Addr{outside}, false, nil)

	configured := func(path ...netip.Addr) *exitchoice.File {
		name := "Main"
		sids := make([]schema.Addr, len(path))
		for i, sid := range path {
			sids[i] = schema.Addr{Addr: sid}
		}
		return &exitchoice.File{Paths: map[string][]schema.Addr{name: sids}, Default: &name}
	}
	run("empty exit block", one, false, func(c *Config) {
		c.Cap.Exit = &exitchoice.File{}
	})
	run("repeated configured SID", one, false, func(c *Config) {
		c.Cap.Exit = configured(first, first)
	})
	run("empty supplied path with valid default", nil, true, func(c *Config) {
		c.Cap.Exit = configured(last)
	})
	run("duplicate supplied SID with valid default", []netip.Addr{first, middle, first}, true, func(c *Config) {
		c.Cap.Exit = configured(last)
	})
	run("only supplied path fits", one, false, func(c *Config) {
		c.Cap.Exit = configured(first, middle)
		c.Link.MTU = minimum(1)
	})
	run("only configured path fits", []netip.Addr{first, middle}, true, func(c *Config) {
		c.Cap.Exit = configured(last)
		c.Link.MTU = minimum(1)
	})

	t.Run("saved list and unused path MTU", func(t *testing.T) {
		c := config()
		c.Cap.Exit = configured(last)
		path := []netip.Addr{first, middle}
		saved := exitchoice.Choice{Kind: "list", SIDs: slices.Clone(path)}
		mtu := minimum(len(path))
		c.Link.MTU = mtu
		checkList := func(want []netip.Addr) {
			t.Helper()
			if err := c.checkExitFile(c.Cap.Exit); err != nil {
				t.Fatal(err)
			}
			if err := c.CheckExitRequest(c.Cap.Exit, saved, false); err != nil {
				t.Fatal(err)
			}
			got, err := c.ResolveExit(c.Cap.Exit, &saved, nil)
			if err != nil || !reflect.DeepEqual(got, exitchoice.Resolution{State: "list", SIDs: want}) {
				t.Fatalf("ResolveExit() = (%+v, %v), want list %v", got, err, want)
			}
		}
		checkList(path)
		c.Link.MTU = mtu - 1
		want := fmt.Sprintf("link.mtu is %d bytes, but this exit path requires at least %d bytes", mtu-1, mtu)
		if err := c.CheckExitRequest(c.Cap.Exit, saved, false); err == nil || err.Error() != want {
			t.Errorf("CheckExitRequest() = %v, want %q", err, want)
		}
		got, err := c.ResolveExit(c.Cap.Exit, &saved, nil)
		if err != nil || !reflect.DeepEqual(got, exitchoice.Resolution{State: "held", Reason: "path no longer valid"}) {
			t.Errorf("ResolveExit() = (%+v, %v), want held for invalid path", got, err)
		}
		c.Link.MTU = mtu
		checkList(path)

		c.Cap.Exit.Paths["Spare"] = []schema.Addr{{Addr: first}, {Addr: middle}}
		saved.SIDs = []netip.Addr{outside}
		checkList([]netip.Addr{outside})
		c.Link.MTU = mtu - 1
		want = "cap.exit.paths[\"Spare\"]: " + want
		if err := c.checkExitFile(c.Cap.Exit); err == nil || err.Error() != want {
			t.Errorf("checkExitFile() = %v, want %q", err, want)
		}
		got, err = c.ResolveExit(c.Cap.Exit, &saved, nil)
		if err == nil || err.Error() != want || !reflect.DeepEqual(got, exitchoice.Resolution{}) {
			t.Errorf("ResolveExit() = (%+v, %v), want no selection and %q", got, err, want)
		}
		c.Link.MTU = mtu
		checkList([]netip.Addr{outside})
	})
}
