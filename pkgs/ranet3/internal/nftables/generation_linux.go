// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package nftables

import (
	"encoding/binary"
	"errors"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/netlink"
)

// Generation is the nf_tables generation of the socket's network namespace,
// NFTA_GEN_ID of NFT_MSG_GETGEN, and 0 with every error. Each committed
// transaction of any table and any writer moves it by one, and nothing else
// does. The kernel moves it before it applies the transaction's set elements
// (the bump in nf_tables_commit, https://github.com/torvalds/linux/blob/c03c1a14507dfaf8b856c2608f9ac216021fc222/net/netfilter/nf_tables_api.c#L11021-L11037),
// and GETGEN takes no lock, so a dump read beside a generation can predate the
// transaction that made it.
func (c *Conn) Generation() (uint32, error) {
	replies, err := c.link.Execute(Command(unix.NFT_MSG_GETGEN), 0, PutNfgenmsg(nil, unix.NFPROTO_UNSPEC))
	if err != nil {
		return 0, err
	}
	for _, reply := range replies {
		if generation, ok := generationOf(reply); ok {
			return generation, nil
		}
	}
	return 0, errors.New("nftables: no generation in the reply")
}

// generationOf is the generation a NFT_MSG_NEWGEN carries, an answer to
// GETGEN or the end of a transaction's notifications
func generationOf(message netlink.Message) (uint32, bool) {
	if message.Kind != Command(unix.NFT_MSG_NEWGEN) || len(message.Data) < SizeofNfgenmsg {
		return 0, false
	}
	for kind, value := range message.Attributes(SizeofNfgenmsg) {
		if kind == unix.NFTA_GEN_ID && len(value) == 4 {
			return binary.BigEndian.Uint32(value), true
		}
	}
	return 0, false
}

// stampOf is the low 16 bits of the generation of the transaction that message
// notifies, which nf_tables puts in the res_id of each notification
// (nft_base_seq_be16 in nf_tables_api.c)
func stampOf(message netlink.Message) uint16 { return binary.BigEndian.Uint16(message.Data[2:]) }

// stamped is the last generation up to other that carries stamp
func stamped(stamp uint16, other uint32) uint32 { return other - uint32(uint16(other)-stamp) }

// since is whether generation, 0 where there was none, is other or a later one,
// across the wrap of the kernel's counter
func since(generation, other uint32) bool {
	return generation != 0 && int32(generation-other) >= 0
}
