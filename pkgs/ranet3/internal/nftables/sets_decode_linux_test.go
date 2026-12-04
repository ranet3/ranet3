// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package nftables

import (
	"testing"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/netlink"
)

func TestDecodeSetMissingKeyLengthFault(t *testing.T) {
	s := Set{Table: "filter", Name: "source", KeyType: TypeIPv4Addr, KeyLen: 4}
	for _, tc := range []struct {
		name   string
		length []byte
		put    bool
		fault  bool
	}{
		{name: "absent", fault: true},
		{name: "short", length: []byte{0, 4}, put: true, fault: true},
		{name: "present", length: []byte{0, 0, 0, 4}, put: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := netlink.PutAttrString(PutNfgenmsg(nil, unix.NFPROTO_INET), unix.NFTA_SET_TABLE, s.Table)
			body = netlink.PutAttrString(body, unix.NFTA_SET_NAME, s.Name)
			body = PutAttrBE32(body, unix.NFTA_SET_KEY_TYPE, s.KeyType)
			if tc.put {
				body = netlink.PutAttr(body, unix.NFTA_SET_KEY_LEN, tc.length)
			}
			fault, remake := s.Fault(netlink.Message{Data: body})
			if (fault != "") != tc.fault || remake != tc.fault {
				t.Fatalf("set fault = %q, remake = %t, want fault = %t", fault, remake, tc.fault)
			}
		})
	}
}
