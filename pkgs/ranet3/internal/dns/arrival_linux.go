// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package dns

import (
	"net"
	"unsafe"

	"golang.org/x/sys/unix"
)

// reportArrival has the kernel attach each datagram's arrival interface
func reportArrival(fd uintptr, ipv4 bool) error {
	if ipv4 {
		return unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_PKTINFO, 1)
	}
	return unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_RECVPKTINFO, 1)
}

// arrival is the interface index a datagram's control messages report
func arrival(control []byte) (int, bool) {
	messages, err := unix.ParseSocketControlMessage(control)
	if err != nil {
		return 0, false
	}
	for _, message := range messages {
		switch {
		case message.Header.Level == unix.IPPROTO_IP && message.Header.Type == unix.IP_PKTINFO && len(message.Data) >= unix.SizeofInet4Pktinfo:
			return int((*unix.Inet4Pktinfo)(unsafe.Pointer(&message.Data[0])).Ifindex), true
		case message.Header.Level == unix.IPPROTO_IPV6 && message.Header.Type == unix.IPV6_PKTINFO && len(message.Data) >= unix.SizeofInet6Pktinfo:
			return int((*unix.Inet6Pktinfo)(unsafe.Pointer(&message.Data[0])).Ifindex), true
		}
	}
	return 0, false
}

// bindToInterface has a listener accept only connections that arrive on link
func bindToInterface(fd uintptr, _ bool, link net.Interface) error {
	return unix.BindToDevice(int(fd), link.Name)
}
