// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package nftables

import (
	"errors"
	"testing"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/netnstest"
)

// Wake clears a dormant table's flag only after a write the host took, or
// one whose answers the socket lost, and only where the owner's read, which
// is handed the table's flags with the dormant one cleared, names no fault.
// It reads nothing after a write the host refused, nor of a table no longer
// dormant, and hands back the write's result in every case.
func TestWakeClearsTheDormantFlagOnceTheOwnersReadNamesNoFault(t *testing.T) {
	netnstest.EnterEmpty(t)
	conn := dial(t)
	refused, lost := &Refused{Request: 1, Err: unix.EBUSY}, &CommitUnknown{Err: unix.ENOBUFS}
	for _, c := range []struct {
		name string
		// flags is the table's before Wake
		flags   uint32
		written error
		fault   string
		// read is whether Wake calls the read, and dormant whether the table
		// is dormant after it
		read, dormant bool
	}{
		{"a taken write that reads back as written", unix.NFT_TABLE_F_DORMANT, nil, "", true, false},
		{"a write whose answers were lost that reads back as written", unix.NFT_TABLE_F_DORMANT, lost, "", true, false},
		{"a taken write that reads back otherwise", unix.NFT_TABLE_F_DORMANT, nil, "its chain forward is missing", true, true},
		{"a write whose answers were lost that reads back otherwise", unix.NFT_TABLE_F_DORMANT, lost, "its set flows4 is missing", true, true},
		{"a refused write", unix.NFT_TABLE_F_DORMANT, refused, "", false, true},
		{"a table no longer dormant", 0, nil, "", false, false},
	} {
		flagged := AdoptTable(unix.NFPROTO_INET, Table)
		flagged.Body = PutAttrBE32(flagged.Body, unix.NFTA_TABLE_FLAGS, c.flags)
		if err := conn.Batch([]Request{NewTable(unix.NFPROTO_INET, Table), flagged}); err != nil {
			t.Fatalf("%s: make the table with flags %#x: %v", c.name, c.flags, err)
		}
		var read bool
		err := Wake(conn, unix.NFPROTO_INET, c.written, func(tables map[uint8]uint32) (string, error) {
			read = true
			if flags, held := tables[unix.NFPROTO_INET]; !held || flags != 0 {
				t.Errorf("%s: the read is handed the table with flags %#x (held %v), want it held with none", c.name, flags, held)
			}
			return c.fault, nil
		})
		if !errors.Is(err, c.written) || c.written == nil && err != nil {
			t.Errorf("%s: Wake returned %v, want the write's %v", c.name, err, c.written)
		}
		if read != c.read {
			t.Errorf("%s: Wake read the owner's contents %v, want %v", c.name, read, c.read)
		}
		tables, err := Tables(conn, Table)
		if err != nil {
			t.Fatal(err)
		}
		if dormant := Dormant(tables, unix.NFPROTO_INET); dormant != c.dormant {
			t.Errorf("%s: the table carries flags %#x after Wake, dormant %v, want %v", c.name, tables[unix.NFPROTO_INET], dormant, c.dormant)
		}
		if err := conn.Batch([]Request{DeleteTable(unix.NFPROTO_INET, Table)}); err != nil {
			t.Fatal(err)
		}
	}
}
