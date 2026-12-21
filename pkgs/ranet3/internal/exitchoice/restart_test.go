// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package exitchoice

import (
	"bytes"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/schema"
)

func TestResolveStoredChoice(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "exit")
	at := time.Unix(1, 0).UTC()
	sid := func(n byte) netip.Addr {
		return netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 15: n})
	}
	file := func(selected ...schema.Addr) *File {
		name := "base"
		paths := map[string][]schema.Addr{"base": {{Addr: sid(1)}}}
		if len(selected) != 0 {
			paths["selected"] = selected
		}
		return &File{Paths: paths, Default: &name}
	}
	read := func() []byte {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	save := func(c Choice) []byte {
		t.Helper()
		if ok, err := Save(dir, c, at); err != nil || !ok {
			t.Fatalf("Save(%s) = %t, %v", c.Kind, ok, err)
		}
		return read()
	}
	check := func([]netip.Addr) error { return nil }
	restore := func(f *File, stored *Choice, data []byte, want Resolution) Resolution {
		t.Helper()
		saved, when, readErr := Load(dir)
		var wantTime time.Time
		if stored != nil {
			wantTime = at
		}
		wantErr := stored == nil && data != nil
		if (readErr != nil) != wantErr || !when.Equal(wantTime) || !reflect.DeepEqual(saved, stored) {
			t.Fatalf("Load() = %+v, %v, %v, want %+v, %v, error %t", saved, when, readErr, stored, wantTime, wantErr)
		}
		got, err := Resolve(f, saved, readErr, check)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("Resolve() = %+v, %v, want %+v", got, err, want)
		}
		if !reflect.DeepEqual(saved, stored) {
			t.Fatalf("Resolve changed the loaded choice from %+v to %+v", stored, saved)
		}
		if data == nil {
			if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("stat after End returned %v, want missing record", err)
			}
		} else if !bytes.Equal(read(), data) {
			t.Fatal("restoring the choice changed the record")
		}
		return got
	}

	named := Choice{Kind: "path", Name: "selected"}
	data := save(named)
	first := restore(file(schema.Addr{Addr: sid(2)}), &named, data,
		Resolution{State: "path", Name: "selected", SIDs: []netip.Addr{sid(2)}})
	second := restore(file(schema.Addr{Addr: sid(3)}), &named, data,
		Resolution{State: "path", Name: "selected", SIDs: []netip.Addr{sid(3)}})
	restore(file(), &named, data, Resolution{State: "held", Reason: "path no longer defined"})

	direct := Choice{Kind: "clear"}
	data = save(direct)
	restore(file(), &direct, data, Resolution{State: "none"})
	restore(file(), &direct, data, Resolution{State: "none"})
	if ok, err := End(dir); err != nil || !ok {
		t.Fatalf("End() = %t, %v", ok, err)
	}
	base := restore(file(), nil, nil, Resolution{State: "path", Name: "base", SIDs: []netip.Addr{sid(1)}})

	broken := []byte("{")
	if err := os.WriteFile(path, broken, 0o600); err != nil {
		t.Fatal(err)
	}
	restore(file(), nil, broken, Resolution{State: "held", Reason: "unreadable choice"})

	list := Choice{Kind: "list", SIDs: []netip.Addr{sid(5), sid(4)}}
	data = save(list)
	raw := restore(file(), &list, data, Resolution{State: "list", SIDs: []netip.Addr{sid(5), sid(4)}})
	check = func(sids []netip.Addr) error {
		if len(sids) > 1 {
			return errors.New("path exceeds MTU")
		}
		return nil
	}
	restore(file(), &list, data, Resolution{State: "held", Reason: "path no longer valid"})

	if !slices.Equal(first.SIDs, []netip.Addr{sid(2)}) || !slices.Equal(second.SIDs, []netip.Addr{sid(3)}) ||
		!slices.Equal(base.SIDs, []netip.Addr{sid(1)}) || !slices.Equal(raw.SIDs, []netip.Addr{sid(5), sid(4)}) {
		t.Fatal("a later choice changed previously returned SIDs")
	}
}
