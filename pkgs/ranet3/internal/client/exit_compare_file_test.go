// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"maps"
	"reflect"
	"slices"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/schema"
)

func TestCompareExitFile(t *testing.T) {
	a := schema.Addr{Addr: prepareExitMatrixAddr(2)}
	b := schema.Addr{Addr: prepareExitMatrixAddr(3)}
	c := schema.Addr{Addr: prepareExitMatrixAddr(4)}
	d := schema.Addr{Addr: prepareExitMatrixAddr(5)}

	type paths = map[string][]schema.Addr
	all := func() paths {
		return paths{"east": {a}, "west": {a}, "unused": {c, b, d}}
	}
	active := func(p paths) *exitchoice.File {
		return &exitchoice.File{Default: new("east"), Paths: p}
	}

	base := active(all())

	for _, tc := range []struct {
		name      string
		old, next *exitchoice.File
		same      bool
	}{
		{"absent", nil, nil, true},
		{"presence", nil, &exitchoice.File{}, false},
		{"empty map", &exitchoice.File{}, &exitchoice.File{Paths: paths{}}, true},
		{"auto default", &exitchoice.File{}, &exitchoice.File{Default: new("auto")}, false},
		{"inactive paths", &exitchoice.File{}, &exitchoice.File{Paths: all()}, false},
		{"map order", base, active(paths{"unused": {c, b, d}, "west": {a}, "east": {a}}), true},
		{"default removed", base, &exitchoice.File{Paths: all()}, false},
		{"default alias", base, &exitchoice.File{Default: new("west"), Paths: all()}, false},
		{"selected SID", base, active(paths{"east": {b}, "west": {a}, "unused": {c, b, d}}), false},
		{"unused alias removed", base, active(paths{"east": {a}, "unused": {c, b, d}}), false},
		{"unused alias renamed", base, active(paths{"east": {a}, "spare": {a}, "unused": {c, b, d}}), false},
		{"unused middle SID", base, active(paths{"east": {a}, "west": {a}, "unused": {c, a, d}}), false},
		{"unused path shortened", base, active(paths{"east": {a}, "west": {a}, "unused": {c, b}}), false},
		{"unused SID order", base, active(paths{"east": {a}, "west": {a}, "unused": {b, c, d}}), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var want []string
			if !tc.same {
				want = []string{"cap.exit"}
			}
			check := func(before, after *exitchoice.File) {
				t.Helper()
				old := prepareExitMatrixConfig(compareExitFileCopy(before))
				next := prepareExitMatrixConfig(compareExitFileCopy(after))
				if got := sameExitFile(old, next); got != tc.same {
					t.Errorf("sameExitFile() = %t, want %t", got, tc.same)
				}
				if got := changedCapabilities(old, next); !reflect.DeepEqual(got, want) {
					t.Errorf("changedCapabilities() = %#v, want %#v", got, want)
				}
				if !reflect.DeepEqual(old.Cap.Exit, before) || !reflect.DeepEqual(next.Cap.Exit, after) {
					t.Error("comparison changed an exit file")
				}
			}
			check(tc.old, tc.next)
			check(tc.next, tc.old)
		})
	}
}

func compareExitFileCopy(file *exitchoice.File) *exitchoice.File {
	if file == nil {
		return nil
	}
	f := *file
	if file.Default != nil {
		f.Default = new(*file.Default)
	}
	f.Paths = maps.Clone(file.Paths)
	for name, path := range f.Paths {
		f.Paths[name] = slices.Clone(path)
	}
	return &f
}
