// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package nftables

import (
	"encoding/binary"
	"fmt"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/netlink"
)

const (
	// tableOwner is NFT_TABLE_F_OWNER, which x/sys/unix does not define. Linux 5.12 added it and a kernel before it refuses it with EINVAL
	tableOwner = 0x2
	// tableOwnerPort is NFTA_TABLE_OWNER, the port of the socket that owns a table
	tableOwnerPort = 7
)

// OwnTable makes the table name in the nf_tables family proto, which the socket
// that sends it then owns, and fails where a table of that name is there. The
// kernel refuses every other socket's request on it with EPERM, leaves it out
// of another socket's flush of the ruleset, and deletes it as its socket closes
// (nft_table_lookup, nft_flush and nft_rcv_nl_event in nf_tables_api.c).
func OwnTable(proto uint8, name string) Request {
	table := tableRequest(unix.NFT_MSG_NEWTABLE, unix.NLM_F_CREATE|unix.NLM_F_EXCL, proto, name)
	table.Body = PutAttrBE32(table.Body, unix.NFTA_TABLE_FLAGS, tableOwner)
	return table
}

// Ownership is a table as a dump finds it: whether it is there, whether a
// socket owns it, and whether that socket is the one that dumped it
type Ownership struct{ Held, Owned, Ours bool }

// TableOwnership reads who owns the table name in the nf_tables family proto
func TableOwnership(conn *Conn, proto uint8, name string) (Ownership, error) {
	replies, err := conn.Dump(Command(unix.NFT_MSG_GETTABLE), PutNfgenmsg(nil, proto))
	if err != nil {
		return Ownership{}, fmt.Errorf("nftables: dump tables: %w", err)
	}
	for _, reply := range replies {
		if len(reply.Data) < SizeofNfgenmsg || reply.Data[0] != proto {
			continue
		}
		if table, owned, port := decodeOwner(reply); table == name {
			return Ownership{Held: true, Owned: owned, Ours: owned && port == conn.link.Pid()}, nil
		}
	}
	return Ownership{}, nil
}

// decodeOwner reads a dumped table's name, whether a socket owns it, and that
// socket's port
func decodeOwner(message netlink.Message) (table string, owned bool, port uint32) {
	for kind, value := range message.Attributes(SizeofNfgenmsg) {
		switch {
		case kind == unix.NFTA_TABLE_NAME:
			table = unix.ByteSliceToString(value)
		case kind == unix.NFTA_TABLE_FLAGS && len(value) == 4:
			owned = binary.BigEndian.Uint32(value)&tableOwner != 0
		case kind == tableOwnerPort && len(value) == 4:
			port = binary.BigEndian.Uint32(value)
		}
	}
	return table, owned, port
}
