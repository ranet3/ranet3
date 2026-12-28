// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package config

import (
	"fmt"
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/schema"
	"ranet3.com/pkgs/ranet3/srv6"
)

func TestCheckExitFile(t *testing.T) {
	addr := func(suffix byte) schema.Addr {
		return schema.Addr{Addr: netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 15: suffix})}
	}
	local, first, middle, last := addr(3), addr(6), addr(5), addr(4)
	valid := []schema.Addr{first, last}
	config := func() *Config {
		c := new(Config)
		c.Link.MTU = uint16(srv6.MinimumIPv6MTU + srv6.Overhead(len(valid)))
		c.Overlay = []schema.Prefix{{Prefix: netip.PrefixFrom(addr(0).Addr, 122)}}
		c.Cap.Segment = &srv6.Segments{
			Source: addr(1),
			Local:  []srv6.Segment{{SID: local, Behavior: srv6.BehaviorEnd}},
		}
		return c
	}
	file := func(def *string, name string, path []schema.Addr) *exitchoice.File {
		return &exitchoice.File{
			Paths:   map[string][]schema.Addr{"Main": valid, name: path},
			Default: def,
		}
	}
	badNames := file(new("missing"), "bad/name", valid)
	badNames.Paths["A"] = nil
	badPaths := file(new("Main"), "alpha", nil)
	badPaths.Paths["beta"] = []schema.Addr{first, middle, last}
	badPaths.Paths["Zulu"] = []schema.Addr{local, last}

	cloneFile := func(src *exitchoice.File) *exitchoice.File {
		if src == nil {
			return nil
		}
		dst := *src
		dst.Paths = maps.Clone(src.Paths)
		for name, path := range src.Paths {
			dst.Paths[name] = slices.Clone(path)
		}
		if src.Default != nil {
			dst.Default = new(*src.Default)
		}
		dst.Forward = slices.Clone(src.Forward)
		dst.Inbound = slices.Clone(src.Inbound)
		dst.LAN = slices.Clone(src.LAN)
		if src.Fallback != nil {
			dst.Fallback = new(*src.Fallback)
		}
		return &dst
	}
	check := func(t *testing.T, setup func() *Config, file *exitchoice.File) error {
		t.Helper()
		c, input := setup(), cloneFile(file)
		err := c.checkExitFile(input)
		if !reflect.DeepEqual(input, file) {
			t.Error("checkExitFile changed the file")
		}
		if !reflect.DeepEqual(c, setup()) {
			t.Error("checkExitFile changed the config")
		}
		return err
	}

	for _, tt := range []struct {
		name string
		file *exitchoice.File
		want []string
	}{
		{"absent", nil, nil},
		{"empty", &exitchoice.File{}, nil},
		{"unset default", file(nil, "spare", valid), nil},
		{"auto without paths", &exitchoice.File{Default: new("auto")}, nil},
		{"auto", file(new("auto"), "spare", valid), nil},
		{"exact mixed case", file(new("Main"), "spare", valid), nil},
		{"case variant", file(new("Auto"), "Auto", valid), nil},
		{"undefined Auto", file(new("Auto"), "spare", valid), []string{"cap.exit", `default "Auto"`}},
		{"reserved name", file(nil, "direct", valid), []string{"cap.exit", `path "direct"`}},
		{"reserved auto", file(new("auto"), "auto", valid), []string{"cap.exit", `path "auto"`}},
		{"empty name", file(nil, "", valid), []string{"cap.exit", `path ""`}},
		{"malformed name", file(nil, "bad/name", valid), []string{"cap.exit", `path "bad/name"`}},
		{"empty default", file(new(""), "spare", valid), []string{"cap.exit", `default ""`}},
		{"missing default", file(new("missing"), "spare", valid), []string{"cap.exit", `default "missing"`}},
		{"wrong case", file(new("main"), "spare", valid), []string{"cap.exit", `default "main"`}},
		{"names before default and paths", badNames, []string{"cap.exit", `path "bad/name"`}},
		{"default before paths", file(new("missing"), "A", nil), []string{"cap.exit", `default "missing"`}},
		{"unset with nil list", file(nil, "spare", nil), []string{"cap.exit.paths", `"spare"`}},
		{"auto with empty list", file(new("auto"), "spare", []schema.Addr{}), []string{"cap.exit.paths", `"spare"`}},
		{"selected empty list", file(new("spare"), "spare", []schema.Addr{}), []string{"cap.exit.paths", `"spare"`}},
		{"unselected empty list", file(new("Main"), "spare", []schema.Addr{}), []string{"cap.exit.paths", `"spare"`}},
		{
			"unselected local start",
			file(new("Main"), "spare", []schema.Addr{local, last}),
			[]string{"cap.exit.paths", `"spare"`, "local segment"},
		},
		{
			"unselected local end",
			file(new("Main"), "spare", []schema.Addr{first, local}),
			[]string{"cap.exit.paths", `"spare"`, "local segment"},
		},
		{
			"unselected local waypoint exceeds MTU",
			file(new("Main"), "spare", []schema.Addr{first, local, last}),
			[]string{"cap.exit.paths", `"spare"`, "link.mtu"},
		},
		{
			"unselected path exceeds MTU",
			file(new("Main"), "spare", []schema.Addr{first, middle, last}),
			[]string{"cap.exit.paths", `"spare"`, "link.mtu"},
		},
		{"sorted paths", badPaths, []string{"cap.exit.paths", `"Zulu"`, "local segment"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			err := check(t, config, tt.file)
			if tt.want == nil {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil {
				t.Fatalf("checkExitFile succeeded, want error containing %q", tt.want)
			}
			for _, part := range tt.want {
				if !strings.Contains(err.Error(), part) {
					t.Errorf("error %q does not contain %q", err, part)
				}
			}
		})
	}

	oversized := make([]schema.Addr, srv6.MaxSegments+1)
	for i := range oversized {
		oversized[i] = addr(byte(i + 7))
	}
	checkOversized := func(t *testing.T, setup func() *Config, input *exitchoice.File) {
		t.Helper()
		want := fmt.Sprintf(`cap.exit.paths["spare"]: srv6: %d segments is more than the %d this node will build`, len(oversized), srv6.MaxSegments)
		if err := check(t, setup, input); err == nil || err.Error() != want {
			t.Fatalf("checkExitFile returned %v, want %q", err, want)
		}
	}
	t.Run("unselected path exceeds segment limit", func(t *testing.T) {
		checkOversized(t, config, file(new("Main"), "spare", oversized))
	})
	t.Run("segment limit before IPv6 overlay", func(t *testing.T) {
		noOverlay := func() *Config {
			c := config()
			c.Overlay = nil
			return c
		}
		checkOversized(t, noOverlay, &exitchoice.File{Paths: map[string][]schema.Addr{"spare": oversized}})
	})
	t.Run("path at segment limit", func(t *testing.T) {
		mtu := uint16(srv6.MinimumIPv6MTU + srv6.Overhead(srv6.MaxSegments))
		atLimit := func() *Config {
			c := config()
			c.Link.MTU = mtu
			return c
		}
		input := &exitchoice.File{Paths: map[string][]schema.Addr{"spare": oversized[:srv6.MaxSegments]}}
		if err := check(t, atLimit, input); err != nil {
			t.Fatal(err)
		}
		mtu--
		if err := check(t, atLimit, input); err == nil || !strings.Contains(err.Error(), `cap.exit.paths["spare"]: link.mtu`) {
			t.Fatalf("checkExitFile returned %v, want link.mtu error for spare", err)
		}
	})

	complete := func() *exitchoice.File {
		return &exitchoice.File{
			Paths:    map[string][]schema.Addr{"Main": {first, last}},
			Default:  new("Main"),
			Forward:  []string{"z7*", "a?"},
			Inbound:  []string{"8000-8009/udp", "443/tcp"},
			LAN:      []schema.Prefix{schema.MustPrefix("2001:db8:2::/64"), schema.MustPrefix("192.0.2.128/25")},
			Fallback: new("none"),
		}
	}
	t.Run("independent file copy", func(t *testing.T) {
		shared := func() *exitchoice.File {
			f := complete()
			f.Paths["spare"] = f.Paths["Main"]
			return f
		}
		src, want := shared(), shared()
		dst := cloneFile(src)
		if !reflect.DeepEqual(dst, want) {
			t.Fatal("file copy lost a field")
		}
		*dst.Default = "auto"
		*dst.Fallback = "uplink"
		dst.Forward[0] = "changed"
		dst.Inbound[0] = "80/tcp"
		dst.LAN[0] = schema.Prefix{}
		dst.Paths["Main"][0] = local
		if dst.Paths["spare"][0].Addr != first.Addr {
			t.Error("copied paths share a slice")
		}
		dst.Paths["spare"][1] = middle
		dst.Paths["extra"] = nil
		if !reflect.DeepEqual(src, want) {
			t.Error("changing the copy changed the original file")
		}
	})

	checkMode := func(t *testing.T, f *exitchoice.File, fallback kernel.Fallback, refuses bool) {
		t.Helper()
		if err := check(t, config, f); err != nil {
			t.Fatal(err)
		}
		input := cloneFile(f)
		mode, err := exitPolicy(input)
		if !reflect.DeepEqual(input, f) {
			t.Error("exitPolicy changed the file")
		}
		if err != nil {
			t.Fatal(err)
		}
		want := kernel.ExitMode{Forward: f.Forward, Inbound: f.Inbound, LAN: f.LAN, Fallback: fallback}
		if !reflect.DeepEqual(mode, want) {
			t.Errorf("exitPolicy returned %+v, want %+v", mode, want)
		}
		if got := mode.Refuses(); got != refuses {
			t.Errorf("Refuses returned %t, want %t", got, refuses)
		}
	}
	checkError := func(t *testing.T, f *exitchoice.File, want string) {
		t.Helper()
		if err := check(t, config, f); err == nil || err.Error() != want {
			t.Fatalf("checkExitFile returned %v, want %q", err, want)
		}
	}

	const (
		empty    = "cap.exit: fallback is empty"
		spelling = `kernel: cap.exit fallback " None " is neither "uplink" nor "none"`
		services = `kernel: cap.exit inbound lists the services that answer beyond the LAN while fallback = "none" refuses the rest, and fallback is not "none": write fallback = "none" and default, or remove inbound`
		networks = `kernel: cap.exit lan lists the connected networks that count as the LAN while fallback = "none" refuses the rest, and fallback is not "none": write fallback = "none" and default, or remove lan`
		prefix   = "kernel: cap.exit lan entry 1 is not a prefix"
		port     = `kernel: cap.exit inbound "0/udp" names port 0, which no service listens on`
		link     = "kernel: cap.exit forward holds an empty entry, which names no link"
		path     = `cap.exit.paths["spare"]: exit path cannot start or end at local segment 2001:db8::3`
	)
	all := complete()
	for _, tt := range []struct {
		name    string
		def     *string
		inbound []string
		lan     []schema.Prefix
		uplink  string
	}{
		{"no lists", nil, nil, nil, ""},
		{"inbound", nil, all.Inbound, nil, services},
		{"lan", nil, nil, all.LAN, networks},
		{"both", nil, all.Inbound, all.LAN, services},
		{"auto without paths", new("auto"), nil, nil, ""},
	} {
		t.Run("fallback/"+tt.name, func(t *testing.T) {
			policy := func(fallback *string) *exitchoice.File {
				return &exitchoice.File{Default: tt.def, Inbound: tt.inbound, LAN: tt.lan, Fallback: fallback}
			}
			checkMode(t, policy(nil), kernel.FallbackNone, true)
			if tt.def == nil {
				checkError(t, policy(new("none")), noneNeedsDefault)
			} else {
				checkMode(t, policy(new("none")), kernel.FallbackNone, true)
			}
			if tt.uplink == "" {
				checkMode(t, policy(new("uplink")), kernel.FallbackUplink, false)
			} else {
				checkError(t, policy(new("uplink")), tt.uplink)
			}
			checkError(t, policy(new("")), empty)
			checkError(t, policy(new(" None ")), spelling)
		})
	}
	t.Run("named default without fallback", func(t *testing.T) {
		checkMode(t, &exitchoice.File{Paths: all.Paths, Default: new("Main")}, kernel.FallbackNone, true)
	})
	t.Run("named path with policy", func(t *testing.T) {
		checkMode(t, complete(), kernel.FallbackNone, true)
	})
	t.Run("uplink with forward", func(t *testing.T) {
		checkMode(t, &exitchoice.File{Forward: all.Forward, Fallback: new("uplink")}, kernel.FallbackUplink, false)
	})
	t.Run("empty policy lists", func(t *testing.T) {
		f := &exitchoice.File{Forward: []string{}, Inbound: []string{}, LAN: []schema.Prefix{}}
		checkMode(t, f, kernel.FallbackNone, true)
	})
	t.Run("masked default prefixes", func(t *testing.T) {
		f := &exitchoice.File{LAN: []schema.Prefix{schema.MustPrefix("::/0"), schema.MustPrefix("0.0.0.0/0")}}
		checkMode(t, f, kernel.FallbackNone, true)
	})

	main := map[string][]schema.Addr{"Main": valid}
	spare := map[string][]schema.Addr{"Main": valid, "spare": {first, local}}
	badInbound := []string{"443/tcp", "0/udp"}
	badLAN := []schema.Prefix{{}}
	for _, tt := range []struct {
		name     string
		paths    map[string][]schema.Addr
		def      *string
		fallback *string
		inbound  []string
		lan      []schema.Prefix
		want     string
	}{
		{"spare before empty fallback", spare, new("Main"), new(""), badInbound, badLAN, path},
		{"spare before spelling", spare, new("Main"), new(" None "), badInbound, badLAN, path},
		{"empty fallback before lists", main, new("Main"), new(""), badInbound, badLAN, empty},
		{"spelling before lists", main, new("Main"), new(" None "), badInbound, badLAN, spelling},
		{"inbound before lan", nil, nil, new("uplink"), badInbound, badLAN, services},
		{"lan before prefix", nil, nil, new("uplink"), nil, badLAN, networks},
		{"prefix before port", nil, nil, nil, badInbound, badLAN, prefix},
		{"port before link", nil, nil, new("none"), badInbound, nil, port},
		{"link after services", nil, nil, nil, all.Inbound, nil, link},
	} {
		t.Run(tt.name, func(t *testing.T) {
			checkError(t, &exitchoice.File{
				Paths:    tt.paths,
				Default:  tt.def,
				Fallback: tt.fallback,
				Inbound:  tt.inbound,
				LAN:      tt.lan,
				Forward:  []string{"z*", ""},
			}, tt.want)
		})
	}

	for _, tt := range []struct {
		name string
		file *exitchoice.File
		want string
	}{
		{
			"bad name before empty fallback",
			&exitchoice.File{Paths: map[string][]schema.Addr{"bad/name": valid}, Fallback: new("")},
			`cap.exit: path "bad/name": invalid character in name`,
		},
		{
			"undefined default before empty fallback",
			&exitchoice.File{Default: new("missing"), Fallback: new("")},
			`cap.exit: default "missing": undefined path`,
		},
		{"none beside paths alone", &exitchoice.File{Paths: main, Fallback: new("none")}, noneNeedsDefault},
		{
			"uppercase fallback",
			&exitchoice.File{Fallback: new("UPLINK")},
			`kernel: cap.exit fallback "UPLINK" is neither "uplink" nor "none"`,
		},
		{
			"unknown fallback",
			&exitchoice.File{Fallback: new("other")},
			`kernel: cap.exit fallback "other" is neither "uplink" nor "none"`,
		},
		{"empty link", &exitchoice.File{Forward: []string{""}}, link},
		{
			"malformed pattern",
			&exitchoice.File{Forward: []string{"["}},
			`kernel: cap.exit forward "[": syntax error in pattern`,
		},
		{
			"loopback",
			&exitchoice.File{Forward: []string{kernel.Loopback}},
			"kernel: cap.exit forward " + kernel.Loopback + " is the loopback link, whose traffic is the host's own and follows the mode already",
		},
		{"port zero", &exitchoice.File{Inbound: []string{"0/udp"}}, port},
		{
			"descending range",
			&exitchoice.File{Inbound: []string{"8009-8000/udp"}},
			`kernel: cap.exit inbound "8009-8000/udp" runs from 8009 down to 8000: write the lower port first`,
		},
		{
			"unknown protocol",
			&exitchoice.File{Inbound: []string{"80/sctp"}},
			`kernel: cap.exit inbound "80/sctp" names the protocol "sctp", where inbound takes tcp or udp`,
		},
		{
			"duplicate service",
			&exitchoice.File{Inbound: []string{"80/tcp", "80-80/tcp"}},
			`kernel: cap.exit inbound "80/tcp" is written twice, the second time as "80-80/tcp"`,
		},
		{"invalid prefix", &exitchoice.File{LAN: badLAN}, prefix},
		{
			"host bits",
			&exitchoice.File{LAN: []schema.Prefix{schema.MustPrefix("2001:db8::1/64")}},
			"kernel: cap.exit lan 2001:db8::1/64 has bits set below its prefix length",
		},
		{
			"mapped IPv4",
			&exitchoice.File{LAN: []schema.Prefix{schema.MustPrefix("::ffff:192.0.2.0/120")}},
			"kernel: cap.exit lan ::ffff:192.0.2.0/120 is an IPv4 prefix written as IPv6, so write it as 192.0.2.0/24",
		},
		{
			"duplicate prefix",
			&exitchoice.File{LAN: []schema.Prefix{schema.MustPrefix("192.0.2.128/25"), schema.MustPrefix("192.0.2.128/25")}},
			"kernel: cap.exit lan 192.0.2.128/25 is written twice",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			checkError(t, tt.file, tt.want)
		})
	}
}
