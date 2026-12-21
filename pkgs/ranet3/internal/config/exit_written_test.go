// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package config

import (
	"net/netip"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/schema"
)

func TestWrittenTableWithoutExit(t *testing.T) {
	var c Config
	if c.WrittenTable() != nil {
		t.Error("WrittenTable returned a table without cap.table")
	}
}

func TestWrittenTableWithNamedDefault(t *testing.T) {
	addr := netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 15: 1})
	prefix := netip.PrefixFrom(addr, 128)
	table := &kernel.Table{
		Addresses: []schema.Prefix{{Prefix: prefix}},
		Localize:  true,
	}
	var c Config
	c.Overlay = []schema.Prefix{{Prefix: netip.PrefixFrom(addr, 64).Masked()}}
	c.Cap.Table = table
	c.Cap.Exit = &exitchoice.File{
		Paths:   map[string][]schema.Addr{"Main": {{Addr: addr.Next()}}},
		Default: new("Main"),
	}

	mode, err := c.ExitPolicy()
	if err != nil || mode == nil || mode.Fallback != kernel.FallbackNone {
		t.Fatalf("ExitPolicy returned %+v, %v, want fallback none and no error", mode, err)
	}
	got := c.WrittenTable()
	if got == nil {
		t.Fatal("WrittenTable lost cap.table")
	}
	if got == table {
		t.Error("WrittenTable returned cap.table itself")
	}
	if !got.Localize {
		t.Error("WrittenTable lost Localize")
	}
	if len(got.Addresses) != 1 || got.Addresses[0].Prefix != prefix {
		t.Errorf("WrittenTable addresses are %v, want [%v]", got.Addresses, prefix)
	}
	if assigned := got.Assigned(nil); len(assigned) != 1 || assigned[0] != prefix {
		t.Errorf("WrittenTable assigned %v, want [%v]", assigned, prefix)
	}
	if got.Mode() != nil || table.Mode() != nil {
		t.Error("the named default activated an exit before the client selected it")
	}
}
