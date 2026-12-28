// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package main

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/client"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/egress"
	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/sadr"
	"ranet3.com/pkgs/ranet3/schema"
	"ranet3.com/pkgs/ranet3/srv6"
)

func startupTableFiles(t *testing.T, caps string, withTable bool) *daemonFiles {
	t.Helper()
	f := writeDaemonFiles(t, caps)
	data, err := os.ReadFile(f.opts.configPath)
	if err != nil {
		t.Fatal(err)
	}
	body := string(data)
	if !withTable {
		head, _, ok := strings.Cut(body, "\ncap:\n")
		if !ok {
			t.Fatal("the daemon fixture has no cap block")
		}
		body = head + "\ncap: {}\n"
	}
	link := fmt.Sprintf("\nlink:\n  mtu: %d\n", srv6.MinimumIPv6MTU+srv6.Overhead(2))
	body = strings.Replace(body, "\nlink:\n", link, 1)
	if err := os.WriteFile(f.opts.configPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

func checkStartupRuntime(t *testing.T, node *client.Client, rt kernel.Runtime) {
	t.Helper()
	if rt.Interface != daemonTUN {
		t.Errorf("kernel got interface %q, want %s", rt.Interface, daemonTUN)
	}
	if !reflect.DeepEqual(rt.Overlay, daemonOverlay) {
		t.Errorf("kernel got overlay %v, want %v", rt.Overlay, daemonOverlay)
	}

	want := node.KernelRuntime()
	if want.Switch != nil {
		t.Error("the node's runtime names an owner of the kill switch, which the daemon alone has")
	}
	want.Switch = rt.Switch // compared with the daemon's own once that is built
	gotFields, wantFields := reflect.ValueOf(rt), reflect.ValueOf(want)
	for i := 0; i < gotFields.NumField(); i++ {
		field := gotFields.Type().Field(i)
		if !field.IsExported() {
			continue
		}
		got, expected := gotFields.Field(i), wantFields.Field(i)
		if got.Kind() == reflect.Func {
			if got.IsNil() != expected.IsNil() {
				t.Errorf("kernel callback %s differs in presence from the node's", field.Name)
			}
		} else if !reflect.DeepEqual(got.Interface(), expected.Interface()) {
			t.Errorf("kernel runtime field %s differs from the node's", field.Name)
		}
	}
	if rt.Sessions == nil || rt.Sessions() != node.LiveSessions() {
		t.Error("kernel session count differs from the node's")
	}
	sid := netip.MustParseAddr("3fff:a::10")
	if rt.LocalSID == nil || rt.LocalSID(sid) != node.Mesh.Segments().Holds(sid) {
		t.Error("kernel local SID lookup differs from the mesh's")
	}
}

func checkStartupRouteSource(t *testing.T, node *client.Client, source kernel.RouteSource) {
	t.Helper()
	if _, ok := source.(kernel.InstalledSink); !ok {
		t.Errorf("kernel got route source %T without the border filter's installed route sink", source)
		return
	}
	lan := netip.MustParsePrefix("2001:db8:76:9::/64")
	node.Mesh.Routes.Set(netip.Prefix{}, lan, &netstack.Peer{ID: "example/router"})
	defer node.Mesh.Routes.Remove(netip.Prefix{}, lan)
	if !slices.ContainsFunc(source.Snapshot(), func(r sadr.Route[*netstack.Peer]) bool { return r.Destination == lan }) {
		t.Errorf("kernel route source missed %s after the mesh acquired it", lan)
	}
}

func TestDaemonHandsKernelTheStartupTable(t *testing.T) {
	claimNamespace(t)
	written := kernel.Table{
		Addresses: []schema.Prefix{schema.MustPrefix("203.0.113.10/32"), schema.MustPrefix("3fff:a::10/128")},
	}
	source := netip.MustParseAddr("3fff:a::10")
	sid := source.As16()
	sid[14]++
	sid[15] = 9
	first := netip.AddrFrom16(sid)
	sid[15] = 2
	last := netip.AddrFrom16(sid)

	// Keep the LAN outside the fixture's /36 overlay.
	outside := source.As16()
	outside[4] ^= 0x80
	lan := netip.PrefixFrom(netip.AddrFrom16(outside), 64).Masked()
	named := fmt.Sprintf(`
  exit:
    paths:
      west: ["%s", "%s"]
    default: west
    forward: ["docker*", "br-*"]
    inbound: ["443/tcp", "53/udp"]
    lan: ["%s"]
`, first, last, lan)
	off := written.WithExit(nil, netip.Addr{}, nil, false, 1)
	none := written.WithExit(nil, netip.Addr{}, nil, true, 1)
	path := written.WithExit(&kernel.ExitMode{
		Fallback: kernel.FallbackNone,
		Forward:  []string{"docker*", "br-*"},
		Inbound:  []string{"443/tcp", "53/udp"},
		LAN:      []schema.Prefix{{Prefix: lan}},
	}, source, []netip.Addr{first, last}, false, 1)
	auto := written.WithExit(&kernel.ExitMode{Fallback: kernel.FallbackNone}, netip.Addr{}, nil, false, 1)
	uplink := written.WithExit(&kernel.ExitMode{Fallback: kernel.FallbackUplink}, netip.Addr{}, nil, false, 1)
	if reflect.DeepEqual(off, written) || reflect.DeepEqual(none, off) {
		t.Fatal("the written, stamped and declining tables must be distinct")
	}

	for _, tc := range []struct {
		name, caps string
		want       *kernel.Table
		withEgress bool
		refuses    bool
		fail       bool
	}{
		{name: "no table"},
		{name: "off", want: &off},
		{name: "inactive", caps: "  exit:\n    fallback: none\n", want: &none},
		{name: "inactive uplink", caps: "  exit:\n    fallback: uplink\n", want: &none},
		{name: "named", caps: named, want: &path, withEgress: true, refuses: true},
		{name: "auto", caps: "  exit:\n    default: auto\n    fallback: none\n", want: &auto, refuses: true},
		{name: "auto uplink", caps: "  exit:\n    default: auto\n    fallback: uplink\n", want: &uplink},
		{name: "kernel failure", caps: named, want: &path, withEgress: true, refuses: true, fail: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			caps := tc.caps
			if tc.withEgress {
				caps += exitCaps
			}
			f := startupTableFiles(t, caps, tc.want != nil)
			s := production
			var node *client.Client
			s.node = func(cfg *config.Config, dir string, bus *events.Bus) (*client.Client, error) {
				var err error
				node, err = production.node(cfg, dir, bus)
				base := cfg.WrittenTable()
				if (base == nil) != (tc.want == nil) || base != nil && !reflect.DeepEqual(*base, written) {
					t.Errorf("unexpected written table after node construction, got %+v", base)
				}
				return node, err
			}
			var exitBuilt bool
			s.exit = func(cfg *config.Config, c *client.Client, bus *events.Bus) (egress.Exit, error) {
				exit, err := production.exit(cfg, c, bus)
				exitBuilt = err == nil && exit != nil
				return exit, err
			}
			refused := errors.New("kernel refused the captured startup table")
			var calls int
			var built *kernel.Reconciler
			var switched *kernel.SwitchOwner
			s.kernel = func(table kernel.Table, rt kernel.Runtime, routes kernel.RouteSource) (*kernel.Reconciler, error) {
				calls++
				if calls != 1 || tc.want == nil || node == nil {
					return nil, errors.New("unexpected kernel construction")
				}
				if exitBuilt != tc.withEgress {
					t.Errorf("egress built before kernel %t, want %t", exitBuilt, tc.withEgress)
				}
				if tc.withEgress && !slices.Contains(rt.Advertised, netip.MustParsePrefix("198.51.100.0/24")) {
					t.Error("kernel runtime lost the egress advertisement")
				}
				if reflect.DeepEqual(table, written) {
					t.Error("kernel received the unstamped written table")
				}
				if !reflect.DeepEqual(table.Mode(), tc.want.Mode()) {
					t.Errorf("kernel got mode %+v, want %+v", table.Mode(), tc.want.Mode())
				}
				if !reflect.DeepEqual(table, *tc.want) {
					t.Errorf("kernel got startup table %+v, want %+v", table, *tc.want)
				}
				switched = rt.Switch
				if switched == nil {
					t.Error("kernel got no owner of the kill switch")
				}
				checkStartupRuntime(t, node, rt)
				checkStartupRouteSource(t, node, routes)
				if tc.fail {
					return nil, refused
				}
				var err error
				built, err = production.kernel(table, rt, routes)
				return built, err
			}

			was := before(t)
			d, err := assemble(f.opts, s, make(chan struct{}))
			if tc.fail {
				if d != nil || !errors.Is(err, refused) {
					t.Errorf("kernel refusal returned a daemon %t and error %v, want the captured refusal alone", d != nil, err)
				}
			} else if err != nil || d == nil {
				t.Errorf("daemon assembly failed with %v", err)
			} else {
				if d.node == nil || d.node != node {
					t.Error("daemon lost the constructed node")
				}
				if d.routes != built || (d.routes != nil) != (tc.want != nil) {
					t.Error("daemon retained the wrong reconciler for its startup table")
				}
				if tc.want != nil && switched != d.switched {
					t.Error("kernel got another owner of the kill switch than the daemon's")
				}
				if d.initialSourced || d.initialRefusal != tc.refuses {
					t.Errorf("daemon captured sourced %t and refusal %t, want false and %t", d.initialSourced, d.initialRefusal, tc.refuses)
				}
			}
			if d != nil && d.close() {
				t.Error("closing the assembled daemon failed")
			}
			leftNothing(t, f, was)
			wantCalls := 0
			if tc.want != nil {
				wantCalls = 1
			}
			if calls != wantCalls {
				t.Errorf("kernel constructor ran %d times, want %d", calls, wantCalls)
			}
			if dials := f.dials.Load(); dials != 0 {
				t.Errorf("daemon assembly sent %d datagrams", dials)
			}
		})
	}
}
