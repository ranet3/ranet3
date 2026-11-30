// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build (linux && !android) || (darwin && !ios)

package dns

import (
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

func controlMessage(level, kind int32, data []byte) []byte {
	message := make([]byte, unix.CmsgSpace(len(data)))
	header := (*unix.Cmsghdr)(unsafe.Pointer(&message[0]))
	header.Level, header.Type = level, kind
	header.SetLen(unix.CmsgLen(len(data)))
	copy(message[unix.CmsgLen(0):], data)
	return message
}

func TestArrivalReadsThePacketInformationOfEachFamily(t *testing.T) {
	var v4 unix.Inet4Pktinfo
	v4.Ifindex = 7
	var v6 unix.Inet6Pktinfo
	v6.Ifindex = 9
	cases := []struct {
		name     string
		control  []byte
		index    int
		reported bool
	}{
		{"ipv4", controlMessage(unix.IPPROTO_IP, unix.IP_PKTINFO, unsafe.Slice((*byte)(unsafe.Pointer(&v4)), unix.SizeofInet4Pktinfo)), 7, true},
		{"ipv6", controlMessage(unix.IPPROTO_IPV6, unix.IPV6_PKTINFO, unsafe.Slice((*byte)(unsafe.Pointer(&v6)), unix.SizeofInet6Pktinfo)), 9, true},
		{"none", nil, 0, false},
		{"another message", controlMessage(unix.SOL_SOCKET, unix.SCM_RIGHTS, make([]byte, 4)), 0, false},
		{"short", controlMessage(unix.IPPROTO_IP, unix.IP_PKTINFO, make([]byte, 4)), 0, false},
	}
	for _, c := range cases {
		index, reported := arrival(c.control)
		if index != c.index || reported != c.reported {
			t.Errorf("%s: arrival reads %d, %v, want %d, %v", c.name, index, reported, c.index, c.reported)
		}
	}
}
