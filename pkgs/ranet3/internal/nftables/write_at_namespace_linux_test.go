// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package nftables

import (
	"errors"
	"os"
	"slices"
	"testing"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/netnstest"
)

// A write at a generation is refused whole with ERESTART behind any other
// transaction, one that touches another table alone among them, and counts no
// hold. At the generation in force it commits and holds the table.
func TestNftablesWriteAtAGenerationIsRefusedBehindAnyTransaction(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	netnstest.EnterEmptyLoopbackDown(t)
	conn, another := dial(t), dial(t)
	var h Hold
	t.Cleanup(h.Release)
	if err := another.Batch([]Request{NewTable(unix.NFPROTO_INET, Table)}); err != nil {
		t.Fatal(err)
	}
	generation, err := conn.Generation()
	if err != nil {
		t.Fatal(err)
	}
	if err := another.Batch([]Request{NewTable(unix.NFPROTO_INET, "elsewhere")}); err != nil {
		t.Fatal(err)
	}
	requests := []Request{Chain{Table: Table, Name: "mine", Hook: NoHook}.Create(unix.NFPROTO_INET)}
	if err := h.WriteAt(conn, requests, generation); !errors.Is(err, unix.ERESTART) {
		t.Fatalf("the write behind another transaction answered %v, want %v", err, unix.ERESTART)
	}
	if got := held(t, conn); len(got) != 0 {
		t.Fatalf("the refused write left the chains %q", got)
	}
	if h.ns != (namespace{}) {
		t.Fatal("the refused write holds the table")
	}
	if err := h.WriteAt(conn, requests, generation+1); err != nil {
		t.Fatalf("the write at the generation in force: %v", err)
	}
	if got := held(t, conn); !slices.Equal(got, []string{"mine"}) {
		t.Fatalf("the write left the chains %q, want its own", got)
	}
	if h.ns == (namespace{}) {
		t.Fatal("the write that committed does not hold the table")
	}
}
