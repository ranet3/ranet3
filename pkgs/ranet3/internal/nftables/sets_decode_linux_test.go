// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package nftables

import (
	"strings"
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

func TestDecodeMalformedElementFailsReadback(t *testing.T) {
	s := Set{Name: "source", KeyType: TypeIPv4Addr, KeyLen: 4, Flags: unix.NFT_SET_INTERVAL}
	written := []Interval{{First: []byte{1, 2, 3, 4}, Last: []byte{255, 255, 255, 255}}}
	for _, tc := range []struct {
		name  string
		key   bool
		value []byte
		flags uint32
		valid bool
	}{
		{name: "missing key"},
		{name: "missing value", key: true},
		{name: "short value", key: true, value: []byte{1, 2}},
		{name: "missing end value", key: true, flags: unix.NFT_SET_ELEM_INTERVAL_END},
		{name: "present", key: true, value: []byte{1, 2, 3, 4}, valid: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var fields []byte
			if tc.key {
				var data []byte
				if tc.value != nil {
					data = netlink.PutAttr(nil, unix.NFTA_DATA_VALUE, tc.value)
				}
				fields = netlink.PutAttr(fields, unix.NFTA_SET_ELEM_KEY|unix.NLA_F_NESTED, data)
			}
			if tc.flags != 0 {
				fields = PutAttrBE32(fields, unix.NFTA_SET_ELEM_FLAGS, tc.flags)
			}
			item := netlink.PutAttr(nil, unix.NFTA_LIST_ELEM|unix.NLA_F_NESTED, fields)
			body := netlink.PutAttr(PutNfgenmsg(nil, unix.NFPROTO_INET), unix.NFTA_SET_ELEM_LIST_ELEMENTS|unix.NLA_F_NESTED, item)
			held := s.decodeElements([]netlink.Message{{Data: body}})
			for _, expected := range []struct {
				name      string
				intervals []Interval
			}{
				{name: "empty"},
				{name: "written", intervals: written},
			} {
				t.Run(expected.name, func(t *testing.T) {
					fault := s.elementFault(expected.intervals, held)
					if !tc.valid && !strings.Contains(fault, "malformed key") {
						t.Fatalf("malformed element read back without a key fault: %q", fault)
					}
					if tc.valid && (fault != "") != (expected.intervals == nil) {
						t.Fatalf("valid element fault = %q", fault)
					}
				})
			}
		})
	}
	t.Run("catchall", func(t *testing.T) {
		fields := PutAttrBE32(nil, unix.NFTA_SET_ELEM_FLAGS, elementCatchall)
		item := netlink.PutAttr(nil, unix.NFTA_LIST_ELEM|unix.NLA_F_NESTED, fields)
		body := netlink.PutAttr(PutNfgenmsg(nil, unix.NFPROTO_INET), unix.NFTA_SET_ELEM_LIST_ELEMENTS|unix.NLA_F_NESTED, item)
		full := []Interval{{First: make([]byte, s.KeyLen), Last: []byte{255, 255, 255, 255}}}
		if fault := s.elementFault(full, s.decodeElements([]netlink.Message{{Data: body}})); fault != "" {
			t.Fatalf("catchall fault = %q", fault)
		}
	})
}
