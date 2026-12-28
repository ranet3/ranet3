// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package client

import (
	"errors"
	"math"
	"net/netip"
	"reflect"
	"slices"
	"testing"

	"hegel.dev/go/hegel"

	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/pbt"
	"ranet3.com/pkgs/ranet3/schema"
	"ranet3.com/pkgs/ranet3/srv6"
)

type exitSelectionProjection struct {
	resolution exitchoice.Resolution
	mode       *kernel.ExitMode
	source     netip.Addr
	decline    bool
	refuse     bool
}

func (want exitSelectionProjection) check(ht *hegel.T, got exitSelection, base kernel.Table, entry srv6.Policy, change uint64) {
	r := want.resolution
	if !reflect.DeepEqual(got.resolution, r) {
		ht.Fatalf("change %d resolved to %+v, want %+v", change, got.resolution, r)
	}
	if got.table == nil {
		ht.Fatalf("%s change %d lost the written table", r.State, change)
	}
	if mode := got.table.Mode(); !reflect.DeepEqual(mode, want.mode) {
		ht.Fatalf("%s change %d has mode %+v, want %+v", r.State, change, mode, want.mode)
	}
	table := base.WithExit(want.mode, want.source, r.SIDs, want.decline, change)
	if !reflect.DeepEqual(got.table, &table) {
		ht.Fatalf("%s change %d has table %+v, want %+v", r.State, change, got.table, &table)
	}
	if got.local != nil {
		ht.Fatalf("%s change %d added local segments", r.State, change)
	}
	if refuse := got.steering.RefusesDefault(); refuse != want.refuse {
		ht.Fatalf("%s change %d refuses default %v, want %v", r.State, change, refuse, want.refuse)
	}
	def := got.steering.Default()
	if len(r.SIDs) == 0 {
		if def != nil {
			ht.Fatalf("%s change %d added default %v", r.State, change, def)
		}
	} else if def == nil || def.Source != want.source || !slices.Equal(def.Path, r.SIDs) {
		ht.Fatalf("%s change %d has default %+v, want source %s via %v", r.State, change, def, want.source, r.SIDs)
	}
	p := got.steering.Lookup(entry.From.Addr(), entry.To.Addr())
	if p == nil || p.From != entry.From || p.To != entry.To || p.Source != entry.Source || !slices.Equal(p.Path, entry.Path) {
		ht.Fatalf("%s change %d has explicit steering %+v, want %+v", r.State, change, p, entry)
	}
	overhead := 40 + 8 + 16*max(len(entry.Path), len(r.SIDs))
	if n := got.steering.Overhead(); n != overhead {
		ht.Fatalf("%s change %d has overhead %d, want %d", r.State, change, n, overhead)
	}
}

func TestExitSelectionProjection(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		subnet := hegel.Draw(ht, hegel.Integers(uint16(0), uint16(math.MaxUint16)))
		addr := func(network, host byte) netip.Addr {
			return netip.AddrFrom16([16]byte{0x20, 1, 0x0d, 0xb8, byte(subnet >> 8), byte(subnet), 7: network, 15: host})
		}
		prefix := func(network byte) schema.Prefix {
			return schema.PrefixFrom(netip.PrefixFrom(addr(network, 0), 64))
		}
		hops := func(start byte, n int) []netip.Addr {
			path := make([]netip.Addr, n)
			for i := range path {
				path[i] = addr(0, start+byte(i))
			}
			path[0], path[1] = path[1], path[0]
			return path
		}
		via := func(path []netip.Addr) []schema.Addr {
			out := make([]schema.Addr, len(path))
			for i, sid := range path {
				out[i] = schema.Addr{Addr: sid}
			}
			return out
		}

		limit := min(6, srv6.MaxSegments)
		name := hegel.Draw(ht, hegel.SampledFrom([]string{"east", "west"}))
		named := hops(16, hegel.Draw(ht, hegel.Integers(2, limit-1)))
		list := hops(32, hegel.Draw(ht, hegel.Integers(2, limit-1)))
		long := hops(48, limit)
		saved := &exitchoice.Choice{Kind: "list", SIDs: slices.Clone(list)}
		changes := []uint64{0, 1, math.MaxUint32, 1 << 32, 1<<32 + 1, 1 << 63, math.MaxUint64,
			hegel.Draw(ht, hegel.Integers(uint64(0), uint64(math.MaxUint64)))}

		first, block, override := addr(0, 9), addr(0, 5), addr(0, 1)
		base := kernel.Table{Proto: 99, Addresses: []schema.Prefix{
			schema.PrefixFrom(netip.PrefixFrom(first, 128)),
			schema.PrefixFrom(netip.PrefixFrom(block, 128)),
			schema.PrefixFrom(netip.PrefixFrom(override, 128)),
		}}
		table := base
		table.Addresses = slices.Clone(base.Addresses)
		entry := srv6.Policy{
			From: netip.PrefixFrom(first, 128), To: netip.PrefixFrom(addr(1, 1), 128),
			Source: override, Path: hops(64, 2),
		}
		steer := srv6.Steer{
			From: schema.PrefixFrom(entry.From), To: schema.PrefixFrom(entry.To),
			Source: schema.Addr{Addr: override}, Via: via(entry.Path),
		}
		strict := kernel.ExitMode{
			Fallback: "none", Forward: []string{"z*", "a*"},
			Inbound: []string{"9090/tcp", "8080/tcp"}, LAN: []schema.Prefix{prefix(3), prefix(2)},
		}
		open := kernel.ExitMode{Fallback: "uplink", Forward: []string{"z*", "a*"}}
		none, uplink, other, auto := "none", "uplink", "other", "auto"
		for _, policy := range []struct {
			fallback *string
			mode     *kernel.ExitMode
		}{{nil, &strict}, {&none, &strict}, {&uplink, &open}} {
			file := func(def *string) *exitchoice.File {
				return &exitchoice.File{
					Default: def, Paths: map[string][]schema.Addr{name: via(named), other: via(long)},
					Fallback: policy.fallback, Forward: slices.Clone(policy.mode.Forward),
					Inbound: slices.Clone(policy.mode.Inbound), LAN: slices.Clone(policy.mode.LAN),
				}
			}
			f1, f2, f3 := file(nil), file(&other), file(&auto)
			for _, source := range []struct {
				configured schema.Addr
				want       netip.Addr
			}{{schema.Addr{}, first}, {schema.Addr{Addr: block}, block}} {
				segments := &srv6.Segments{Source: source.configured, Steer: []srv6.Steer{steer}}
				check := func(f *exitchoice.File, choice *exitchoice.Choice, readErr error, want exitSelectionProjection) {
					cfg := config.Config{
						Link: config.Link{MTU: 1500}, Overlay: []schema.Prefix{prefix(0)},
						Cap: config.Caps{Table: &table, Segment: segments, Exit: f},
					}
					for _, change := range changes {
						got, err := prepareExit(&cfg, choice, readErr, change)
						if err != nil {
							ht.Fatalf("%s change %d failed with %v", want.resolution.State, change, err)
						}
						want.check(ht, got, base, entry, change)
					}
				}

				direct := exitSelectionProjection{resolution: exitchoice.Resolution{State: "none"}, decline: true, refuse: true}
				automatic := exitSelectionProjection{resolution: exitchoice.Resolution{State: "auto"}, mode: policy.mode}
				check(nil, saved, nil, exitSelectionProjection{resolution: exitchoice.Resolution{State: "off"}})
				// a written "none" is refused without a default
				if policy.fallback != &none {
					check(f1, nil, nil, direct)
				}
				check(f3, nil, nil, automatic)
				check(f2, &exitchoice.Choice{Kind: "clear"}, nil, direct)
				check(f2, &exitchoice.Choice{Kind: "auto"}, nil, automatic)
				check(f2, nil, nil, exitSelectionProjection{
					resolution: exitchoice.Resolution{State: "path", Name: other, SIDs: long},
					mode:       policy.mode, source: source.want, decline: false,
				})
				check(f2, &exitchoice.Choice{Kind: "path", Name: name}, nil, exitSelectionProjection{
					resolution: exitchoice.Resolution{State: "path", Name: name, SIDs: named},
					mode:       policy.mode, source: source.want, decline: false,
				})
				check(f2, saved, nil, exitSelectionProjection{
					resolution: exitchoice.Resolution{State: "list", SIDs: list},
					mode:       policy.mode, source: source.want, decline: false,
				})
				check(f2, &exitchoice.Choice{Kind: "path", Name: "gone"}, nil, exitSelectionProjection{
					resolution: exitchoice.Resolution{State: "held", Reason: "path no longer defined"},
					mode:       policy.mode, decline: true, refuse: true,
				})
				check(f2, saved, errors.New("read failed"), exitSelectionProjection{
					resolution: exitchoice.Resolution{State: "held", Reason: "unreadable choice"},
					mode:       policy.mode, decline: true, refuse: true,
				})
			}
		}
	})
}
