// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package nftables

import (
	"os"
	"testing"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/netnstest"
)

// A table keeps its handle through a chain made in it and a flag set on it, and
// one deleted and made again under its name, in one transaction or two, has
// another. Where the family has no such table the handle is 0, whatever another
// family holds.
func TestNftablesTableMadeAgainHasAnotherHandle(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	netnstest.EnterEmptyLoopbackDown(t)
	conn := dial(t)
	after := func(what string, requests ...Request) uint64 {
		t.Helper()
		if err := conn.Batch(requests); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		handle, err := TableHandle(conn, unix.NFPROTO_INET, Table)
		if err != nil {
			t.Fatal(err)
		}
		return handle
	}
	if got := after("a table of another family", NewTable(unix.NFPROTO_IPV4, Table)); got != 0 {
		t.Fatalf("with no inet table the handle is %d, want 0", got)
	}
	made := after("the table", NewTable(unix.NFPROTO_INET, Table))
	if made == 0 {
		t.Fatal("the table made has no handle")
	}
	dormant := AdoptTable(unix.NFPROTO_INET, Table)
	dormant.Body = PutAttrBE32(dormant.Body, unix.NFTA_TABLE_FLAGS, unix.NFT_TABLE_F_DORMANT)
	if got := after("a chain and the flag dormant", Chain{Table: Table, Name: "mine", Hook: NoHook}.Create(unix.NFPROTO_INET), dormant); got != made {
		t.Errorf("a chain and a flag moved the handle from %d to %d", made, got)
	}
	again := after("the table deleted and made again", DeleteTable(unix.NFPROTO_INET, Table), NewTable(unix.NFPROTO_INET, Table))
	if again == 0 || again == made {
		t.Errorf("the table made again in one transaction has the handle %d, want another than %d", again, made)
	}
	if got := after("the table deleted", DeleteTable(unix.NFPROTO_INET, Table)); got != 0 {
		t.Errorf("the table deleted has the handle %d, want 0", got)
	}
	if got := after("the table", NewTable(unix.NFPROTO_INET, Table)); got == 0 || got == made || got == again {
		t.Errorf("the table made again later has the handle %d, want another than %d and %d", got, made, again)
	}
}
