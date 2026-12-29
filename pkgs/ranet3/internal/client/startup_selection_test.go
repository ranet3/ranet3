// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"net/netip"
	"reflect"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/schema"
	"ranet3.com/pkgs/ranet3/srv6"
)

func TestStartupSelectionThroughTrust(t *testing.T) {
	addr := prepareExitMatrixAddr
	west := "west"
	path := prepareExitMatrixConfig(&exitchoice.File{
		Default: &west,
		Paths: map[string][]schema.Addr{
			"west":   {{Addr: addr(5)}, {Addr: addr(3)}},
			"unused": {{Addr: addr(4)}, {Addr: addr(3)}, {Addr: addr(2)}},
		},
	})
	written := kernel.Table{
		Proto: 99,
		Addresses: []schema.Prefix{
			{Prefix: netip.PrefixFrom(addr(9), 128)},
			{Prefix: netip.PrefixFrom(addr(1), 128)},
		},
	}
	plain := written.WithExit(nil, netip.Addr{}, nil, false, 1)
	active := written.WithExit(&kernel.ExitMode{Fallback: kernel.FallbackNone}, addr(9), []netip.Addr{addr(5), addr(3)}, false, 1)

	_, direct, err := (srv6.Segments{}).Tables(path.Overlay)
	if err != nil {
		t.Fatal(err)
	}
	viaWest, err := direct.WithDefault(addr(9), []netip.Addr{addr(5), addr(3)})
	if err != nil {
		t.Fatal(err)
	}

	for _, test := range []struct {
		name       string
		caps       config.Caps
		resolution exitchoice.Resolution
		table      *kernel.Table
		steering   *srv6.SteerTable
		change     uint64
		overhead   int
	}{
		{
			name: "no table", resolution: exitchoice.Resolution{State: "off"}, steering: direct,
		},
		{
			name: "plain", caps: prepareExitMatrixConfig(nil).Cap,
			resolution: exitchoice.Resolution{State: "off"}, table: &plain, steering: direct, change: 1,
		},
		{
			name: "ordered path", caps: path.Cap,
			resolution: exitchoice.Resolution{State: "path", Name: "west", SIDs: []netip.Addr{addr(5), addr(3)}},
			table:      &active, steering: viaWest, change: 1, overhead: srv6.Overhead(2),
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg, privateKey, document := runtimeFixture(t)
			cfg.Cap, cfg.Overlay, cfg.Link.MTU = test.caps, path.Overlay, path.Link.MTU
			requested, _, err := prepareStartup(cfg, "")
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(requested.table, test.table) {
				t.Fatalf("prepared startup table = %#v, want %#v", requested.table, test.table)
			}
			wantMTU := int(cfg.Link.MTU) - test.overhead
			if mtu, err := steeredMTU(cfg.Link.SessionMTU(), requested.steering); err != nil || mtu != wantMTU {
				t.Fatalf("startup device MTU = %d, error %v, want %d", mtu, err, wantMTU)
			}

			index := trust(t, document)
			signer := testSigner(privateKey)
			mesh := netstack.NewRoutesOnly()
			// so that no rule of this machine counts as one an exit left
			mesh.Created = true
			mesh.SetSegments(requested.local)
			mesh.SetSteering(requested.steering)
			supplied := mesh.Steering()
			c, err := newClient(cfg, requested, signer, index, mesh, nil, events.New())
			if err != nil {
				t.Fatal(err)
			}
			captured := mesh.Steering()
			// A start waits for a report, and with an exit asked for it refuses a default until then.
			waits := test.table != nil
			refuses := waits && test.resolution.State != "off"
			if refuses {
				test.steering = test.steering.WithRefusal()
			}
			hub, network := c.hub, c.network
			t.Cleanup(func() {
				c.ExitStopped()
				c.Close()
				c.peers.Wait()
				_ = hub.Close()
				if network != nil {
					_ = network.Close()
				}
				mesh.Close()
			})

			check := func(stage string) {
				t.Helper()
				view := c.serving.Load()
				if view == nil || view.cfg != cfg || view.index != index {
					t.Fatalf("%s lost the serving configuration or trust index", stage)
				}
				c.reloadMu.Lock()
				budget, pending := c.tunBudget, c.steeringPending
				c.reloadMu.Unlock()
				if budget != wantMTU || pending != waits {
					t.Fatalf("%s tunBudget = %d, steeringPending = %t, want %d, %t", stage, budget, pending, wantMTU, waits)
				}
				if c.exitChange != test.change {
					t.Fatalf("%s exit change = %d, want %d", stage, c.exitChange, test.change)
				}
				if !reflect.DeepEqual(c.requested.resolution, test.resolution) {
					t.Fatalf("%s requested resolution = %#v, want %#v", stage, c.requested.resolution, test.resolution)
				}
				if c.requested.table != requested.table || !reflect.DeepEqual(c.requested.table, test.table) {
					t.Fatalf("%s lost the prepared table, got %#v, want %#v", stage, c.requested.table, test.table)
				}
				if c.requested.local != requested.local || c.requested.steering != requested.steering {
					t.Fatalf("%s replaced the requested local or steering table", stage)
				}
				if c.Mesh != mesh || mesh.Steering() != captured || supplied != requested.steering || !refuses && captured != supplied {
					t.Fatalf("%s lost the steering installed before construction", stage)
				}
				if !reflect.DeepEqual(captured, test.steering) {
					t.Fatalf("%s mesh steering = %#v, want %#v", stage, captured, test.steering)
				}
				if c.sessions.steering != captured {
					t.Fatalf("%s sessions did not capture the supplied mesh steering", stage)
				}
				table, err := c.StartupTable()
				if err != nil || table != requested.table {
					t.Fatalf("%s StartupTable returned %p and %v, want the prepared table %p without error", stage, table, err, requested.table)
				}
				if test.table != nil && !reflect.DeepEqual(cfg.Cap.Table, &written) {
					t.Fatalf("%s changed the written table to %#v", stage, cfg.Cap.Table)
				}
			}

			check("construction")
			first := c.serving.Load()
			held := new(TrustHeld)
			c.setInitialTrust(cfg, "", TrustResult{Applies: true, Prepared: held, Index: index})
			initial := c.serving.Load()
			if initial == nil || initial == first || initial.held != held || !initial.result.Applies {
				t.Fatal("initial trust did not publish the prepared snapshot")
			}
			check("initial trust")

			c.reloadMu.Lock()
			c.refusedTrust(TrustResult{})
			c.reloadMu.Unlock()
			replaced := c.serving.Load()
			if replaced == nil || replaced == initial || replaced.held != held || replaced.result.Applies {
				t.Fatal("trust refusal did not replace the result and retain the held snapshot")
			}
			check("trust refusal")
		})
	}
}

func TestStartupKeepsSuppliedMeshWhenRestoringPort(t *testing.T) {
	cfg, privateKey, document := runtimeFixture(t)
	cfg.Link.Port = 13000
	cfg.Cap.Table = &kernel.Table{Proto: 99}
	addr := prepareExitMatrixAddr
	cfg.Overlay = []schema.Prefix{{Prefix: netip.PrefixFrom(addr(0), 64)}}
	local, steering, err := cfg.Segments().Tables(cfg.Overlay)
	if err != nil {
		t.Fatal(err)
	}
	steering, err = steering.WithDefault(addr(9), []netip.Addr{addr(2)})
	if err != nil {
		t.Fatal(err)
	}
	mesh := netstack.NewRoutesOnly()
	// No exit of an earlier process can have led into such a tun, so the start leaves its steering alone.
	mesh.Created = true
	mesh.SetSegments(local)
	mesh.SetSteering(steering)
	c := buildTestClient(t, cfg, privateKey, document, mesh, events.New())
	if c.config() != cfg || c.config().Link.Port != 13000 {
		t.Fatal("restoring the configured port lost the original configuration")
	}
	if c.Mesh != mesh || mesh.Steering() != steering || c.sessions.steering != steering {
		t.Fatal("the plain configuration displaced the caller's steering")
	}
	want := kernel.Table{Proto: 99}.WithExit(nil, netip.Addr{}, nil, false, 1)
	if c.exitChange != 1 || !reflect.DeepEqual(c.requested.resolution, exitchoice.Resolution{State: "off"}) || !reflect.DeepEqual(c.requested.table, &want) {
		t.Fatal("restoring the configured port lost the stamped plain selection")
	}
	if got, err := c.StartupTable(); err != nil || got != c.requested.table {
		t.Fatalf("restoring the configured port returned startup table %p and error %v, want %p without error", got, err, c.requested.table)
	}
}

func TestStartupTableRejectsIncompleteSelection(t *testing.T) {
	absent := &config.Config{}
	present := &config.Config{Cap: config.Caps{Table: &kernel.Table{Proto: 99}}}
	stamped := kernel.Table{Proto: 99}.WithExit(nil, netip.Addr{}, nil, false, 1)
	off := exitchoice.Resolution{State: "off"}
	for _, test := range []struct {
		name      string
		cfg       *config.Config
		requested exitSelection
		change    uint64
	}{
		{"before publication", nil, exitSelection{}, 0},
		{"published without initialization", absent, exitSelection{}, 0},
		{"published written table without initialization", present, exitSelection{}, 0},
		{"published stamp without resolution", present, exitSelection{table: &stamped}, 1},
		{"written table only", present, exitSelection{resolution: off}, 0},
		{"requested table only", absent, exitSelection{resolution: off, table: &stamped}, 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			c := &Client{requested: test.requested, exitChange: test.change}
			if test.cfg != nil {
				setServingConfig(c, test.cfg)
			}
			if got, err := c.StartupTable(); err == nil || got != nil {
				t.Fatalf("StartupTable accepted %s, got %#v and %v, want nil and an error", test.name, got, err)
			}
		})
	}
}

func TestPrepareStartupReturnsPathError(t *testing.T) {
	west := "west"
	cfg := prepareExitMatrixConfig(&exitchoice.File{Default: &west, Paths: map[string][]schema.Addr{"west": nil}})
	if got, _, err := prepareStartup(cfg, ""); err == nil || !reflect.DeepEqual(got, exitSelection{}) {
		t.Fatalf("startup with an empty selected path returned %#v and %v, want no selection and an error", got, err)
	}
}
