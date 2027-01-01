// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build darwin && !ios

package client

import (
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/babel"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/egress"
	"ranet3.com/pkgs/ranet3/schema"
	"ranet3.com/pkgs/ranet3/srv6"
)

// A route leads by the destination alone, and leads what this host forwards as well, so a Mac refuses an entry with a source and one in
// a family it forwards, at the start and at a reload alike
func TestCaptureIsRefusedHereWhereARouteCannotLeadIt(t *testing.T) {
	const from = "kernel: cap.segment steer from 192.0.2.2/32 to 198.51.100.0/24 with capture is refused on macOS, which routes what this host sends by its destination alone: remove from"
	forwards := func(to, family string) string {
		return "config: cap.segment steer to " + to + " has capture and this host forwards " + family + ", and on macOS a forwarded packet follows the entry into the tun, which drops a source this node does not own: turn that forwarding off, or remove capture"
	}
	start := func(old *config.Config) {
		macExitStart(old)
		old.Cap.Route = &babel.Routes{Announce: announce("192.0.2.2/32")}
	}
	for _, c := range []struct {
		name     string
		from, to string
		v4, v6   *bool
		want     string
	}{
		{"a source", "192.0.2.2/32", "198.51.100.0/24", nil, nil, from},
		{"IPv4 forwarded", "", "198.51.100.0/24", new(true), new(false), forwards("198.51.100.0/24", "IPv4")},
		{"IPv6 forwarded", "", "2001:db8:c::/48", new(false), new(true), forwards("2001:db8:c::/48", "IPv6")},
		{"the other family forwarded", "", "198.51.100.0/24", new(false), new(true), ""},
		{"nothing forwarded", "", "2001:db8:c::/48", new(false), new(false), ""},
		{"no setting read", "", "198.51.100.0/24", nil, nil, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			hostForwards(t, func() (*bool, *bool) { return c.v4, c.v6 })
			entry := srv6.Steer{To: schema.MustPrefix(c.to), Via: []schema.Addr{schema.MustAddr("3fff:b:0:206::1")}, Capture: true}
			if c.from != "" {
				entry.From = schema.MustPrefix(c.from)
			}
			segments := &srv6.Segments{Source: schema.MustAddr("3fff::2"), Steer: []srv6.Steer{entry}}

			cfg, privateKey, document := runtimeFixture(t)
			start(cfg)
			cfg.Cap.Segment = segments
			dir := signedRuntimeFixture(t, cfg, privateKey, document)
			result, err := LoadTrust(cfg, dir, nil, nil, nil)
			reason := result.Failure
			if err != nil {
				reason = err.Error()
			}
			if result.Applies != (c.want == "") || c.want != "" && reason != c.want {
				t.Errorf("the start was answered with %+v, %v, want the refusal %q", result, err, c.want)
			}

			node, path, _, _ := reloadOf(t, start)
			segmentsOf(t, node)
			next := *node.config()
			next.Cap.Segment = segments
			writeConfig(t, path, &next)
			change := uint64(0)
			if err = node.ReloadFrom(path); c.want == "" {
				change = 1
				if err != nil {
					t.Errorf("the reload was refused with %v", err)
				}
			} else if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("the reload was answered with %v, want the refusal %q", err, c.want)
			}
			if got := node.capturedNow().Change; got != change {
				t.Errorf("behind the reload the list is change %d, want %d", got, change)
			}
		})
	}
}

// A Mac that is an exit is refused the entry a Linux exit takes, and a Mac that is none takes it
func TestCaptureIsRefusedOnAnExitHere(t *testing.T) {
	const refused = "config: this node is an exit (cap.egress advertises 0.0.0.0/0), and cap.segment steer to 198.51.100.0/24 has capture, which is refused on an exit on macOS, where a route takes every socket by its destination alone, so what this host's services answer to sessions from outside would follow the entry: remove capture, or stop offering the exit"
	hostForwards(t, func() (*bool, *bool) { return new(false), new(false) })
	var cfg config.Config
	macExitStart(&cfg)
	cfg.Cap.Segment = &srv6.Segments{Source: schema.MustAddr("3fff::2"), Steer: []srv6.Steer{
		{To: schema.MustPrefix("198.51.100.0/24"), Via: []schema.Addr{schema.MustAddr("3fff:b:0:206::1")}, Capture: true}}}
	if err := refuseCapturedHere(&cfg); err != nil {
		t.Errorf("an entry on a node that is no exit was refused with %v", err)
	}
	cfg.Cap.Egress = &egress.Egress{Advertise: []schema.Prefix{schema.MustPrefix("0.0.0.0/0")}}
	if err := refuseCapturedHere(&cfg); err == nil || err.Error() != refused {
		t.Errorf("an entry on an exit was refused with %v, want %q", err, refused)
	}
}
