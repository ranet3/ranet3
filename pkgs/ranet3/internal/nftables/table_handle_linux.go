// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package nftables

import (
	"encoding/binary"
	"fmt"

	"golang.org/x/sys/unix"
)

// TableHandle is the handle of proto's table name, 0 where there is none. The
// kernel counts the handle up at each table it makes and keeps it through every
// change to the table, so a table deleted and made again under its name has
// another (nf_tables_newtable in nf_tables_api.c).
func TableHandle(conn *Conn, proto uint8, name string) (uint64, error) {
	replies, err := conn.Dump(Command(unix.NFT_MSG_GETTABLE), PutNfgenmsg(nil, proto))
	if err != nil {
		return 0, fmt.Errorf("nftables: dump tables: %w", err)
	}
	for _, reply := range replies {
		var table string
		var handle uint64
		for kind, value := range reply.Attributes(SizeofNfgenmsg) {
			switch {
			case kind == unix.NFTA_TABLE_NAME:
				table = unix.ByteSliceToString(value)
			case kind == tableHandle && len(value) == 8:
				handle = binary.BigEndian.Uint64(value)
			}
		}
		if table == name {
			return handle, nil
		}
	}
	return 0, nil
}
