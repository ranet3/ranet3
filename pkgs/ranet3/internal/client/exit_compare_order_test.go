// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"reflect"
	"slices"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/schema"
)

func TestCompareExitOrder(t *testing.T) {
	a := schema.Addr{Addr: prepareExitMatrixAddr(2)}
	b := schema.Addr{Addr: prepareExitMatrixAddr(3)}
	c := schema.Addr{Addr: prepareExitMatrixAddr(4)}
	d := schema.Addr{Addr: prepareExitMatrixAddr(5)}
	file := func() *exitchoice.File {
		return &exitchoice.File{
			Default: new("east"),
			Paths: map[string][]schema.Addr{
				"east":  {a},
				"west":  {b, c},
				"spare": {c, b},
			},
		}
	}

	unused := file()
	unused.Paths["west"][1] = d
	swapped := file()
	paths := swapped.Paths
	paths["west"], paths["spare"] = paths["spare"], paths["west"]
	inactive, edited := file(), file()
	inactive.Default, edited.Default = nil, nil
	edited.Paths["east"][0] = d
	explicit := file()
	explicit.Fallback = new("none")

	for _, tc := range []struct {
		name          string
		before, after *exitchoice.File
		state         string
		same          bool
	}{
		{"unused path edit", file(), unused, "path", false},
		{"swapped unused paths", file(), swapped, "path", false},
		{"inactive path edit", inactive, edited, "none", false},
		{"explicit default fallback", file(), explicit, "path", true},
		{"unchanged exit", file(), file(), "path", true},
		{"absent exit", nil, nil, "off", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := prepareExitMatrixConfig(tc.before)
			after := prepareExitMatrixConfig(tc.after)
			after.Cap.Table.Localize = true
			after.Link.MTU += 64

			from, err := prepareExit(before, nil, nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			to, err := prepareExit(after, nil, nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			if from.resolution.State != tc.state || !reflect.DeepEqual(from.resolution, to.resolution) {
				t.Fatalf("want unchanged %s selection, got %v and %v", tc.state, from.resolution, to.resolution)
			}
			if !reflect.DeepEqual(from.steering, to.steering) {
				t.Fatal("steering changed")
			}

			want := []string{"cap.table", "link.mtu"}
			if !tc.same {
				want = []string{"cap.table", "cap.exit", "link.mtu"}
			}
			check := func(direction string, old, next *config.Config) {
				t.Helper()
				if got := sameExitFile(old, next); got != tc.same {
					t.Errorf("%s sameExitFile() = %t, want %t", direction, got, tc.same)
				}
				if got := changedCapabilities(old, next); !slices.Equal(got, want) {
					t.Errorf("%s changedCapabilities() = %q, want %q", direction, got, want)
				}
			}
			check("forward", before, after)
			check("reverse", after, before)
		})
	}
}
