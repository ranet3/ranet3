// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package exitchoice

import (
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"testing"

	"hegel.dev/go/hegel"
	"ranet3.com/pkgs/ranet3/internal/pbt"
	"ranet3.com/pkgs/ranet3/schema"
	"ranet3.com/pkgs/ranet3/srv6"
)

func TestResolveModel(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		alphabet := "abcdefghijklmnopqrstuvwxyz0123456789._-"
		suffix := make([]byte, hegel.Draw(ht, hegel.Integers(1, maxNameBytes-2)))
		for i := range suffix {
			suffix[i] = alphabet[hegel.Draw(ht, hegel.Integers(0, len(alphabet)-1))]
		}
		e, n, missing := "ex"+string(suffix), "Ex"+string(suffix), "eX"+string(suffix)
		auto := "auto"

		drawSIDs := func(group byte, size int) []netip.Addr {
			shift := 1
			if size > 2 {
				shift = hegel.Draw(ht, hegel.Integers(1, size-1))
			}
			addr := [16]byte{0x20, 0x01, 0x0d, 0xb8, group, byte(size)}
			sids := make([]netip.Addr, size)
			for i := range sids {
				addr[6] = byte((i + shift) % size)
				addr[15] = byte(hegel.Draw(ht, hegel.Integers(0, 255)))
				sids[i] = netip.AddrFrom16(addr)
			}
			return sids
		}
		configured := func(sids []netip.Addr) []schema.Addr {
			path := make([]schema.Addr, len(sids))
			for i, sid := range sids {
				path[i] = schema.Addr{Addr: sid}
			}
			return path
		}

		count := hegel.Draw(ht, hegel.Integers(2, srv6.MaxSegments-1))
		for _, size := range []struct{ e, n, raw int }{
			{1, count, srv6.MaxSegments},
			{count, srv6.MaxSegments, 1},
			{srv6.MaxSegments, 1, count},
		} {
			eSIDs, nSIDs, raw := drawSIDs(1, size.e), drawSIDs(2, size.n), drawSIDs(3, size.raw)
			paths := map[string][]schema.Addr{e: configured(eSIDs), n: configured(nSIDs)}
			list := &Choice{Kind: "list", SIDs: slices.Clone(raw)}
			choices := [...]struct {
				name     string
				saved    *Choice
				readErr  error
				checkErr error
			}{
				{"none", nil, nil, nil},
				{"clear", &Choice{Kind: "clear"}, nil, nil},
				{"named", &Choice{Kind: "path", Name: n}, nil, nil},
				{"gone", &Choice{Kind: "path", Name: missing}, nil, nil},
				{"passing", list, nil, nil},
				{"refused", list, nil, errors.New("validation detail")},
				{"auto", &Choice{Kind: "auto"}, nil, nil},
				{"unreadable", list, errors.New("read detail"), nil},
			}

			type outcome struct {
				result Resolution
				checks int
			}
			type row [len(choices)]outcome
			off := outcome{Resolution{State: "off"}, 0}
			none := outcome{Resolution{State: "none"}, 0}
			pathE := outcome{Resolution{State: "path", Name: e, SIDs: eSIDs}, 0}
			pathN := outcome{Resolution{State: "path", Name: n, SIDs: nSIDs}, 0}
			gone := outcome{Resolution{State: "held", Reason: "path no longer defined"}, 0}
			passing := outcome{Resolution{State: "list", SIDs: raw}, 1}
			refused := outcome{Resolution{State: "held", Reason: "path no longer valid"}, 1}
			automatic := outcome{Resolution{State: "auto"}, 0}
			unreadable := outcome{Resolution{State: "held", Reason: "unreadable choice"}, 0}

			for f, tt := range []struct {
				file *File
				want row
			}{
				{nil, row{off, off, off, off, off, off, off, off}},
				{&File{Paths: paths}, row{none, none, pathN, gone, passing, refused, automatic, unreadable}},
				{&File{Paths: paths, Default: &e}, row{pathE, none, pathN, gone, passing, refused, automatic, unreadable}},
				{&File{Paths: paths, Default: &auto}, row{automatic, none, pathN, gone, passing, refused, automatic, unreadable}},
			} {
				for i, c := range choices {
					checks := 0
					got, err := Resolve(tt.file, c.saved, c.readErr, func(sids []netip.Addr) error {
						checks++
						if !slices.Equal(sids, raw) {
							ht.Fatalf("F%d %s check got %v, want %v", f, c.name, sids, raw)
						}
						return c.checkErr
					})
					want := tt.want[i]
					if err != nil || !reflect.DeepEqual(got, want.result) {
						ht.Fatalf("F%d %s got %+v and %v, want %+v without error", f, c.name, got, err, want.result)
					}
					if checks != want.checks {
						ht.Fatalf("F%d %s ran %d checks, want %d", f, c.name, checks, want.checks)
					}
				}
			}
		}
	})
}
