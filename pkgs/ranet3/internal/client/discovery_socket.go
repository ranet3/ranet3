// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"syscall"

	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"
	"ranet3.com/pkgs/ranet3/internal/lan"
)

type discoverySocket struct {
	conn   *net.UDPConn
	packet *ipv4.PacketConn
	raw    syscall.RawConn
}

func listenDiscovery() (*discoverySocket, error) {
	lc := net.ListenConfig{Control: func(network, address string, raw syscall.RawConn) error {
		var optionErr error
		if err := raw.Control(func(fd uintptr) {
			optionErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_BROADCAST, 1)
		}); err != nil {
			return err
		}
		if optionErr != nil {
			return optionErr
		}
		return prepareDiscovery(raw)
	}}
	conn, err := lc.ListenPacket(context.Background(), "udp4", ":"+strconv.Itoa(lan.DiscoveryPort))
	if err != nil {
		return nil, err
	}
	udp := conn.(*net.UDPConn)
	packet := ipv4.NewPacketConn(udp)
	if err := packet.SetTTL(255); err != nil {
		udp.Close()
		return nil, err
	}
	if err := packet.SetControlMessage(ipv4.FlagTTL|ipv4.FlagInterface, true); err != nil {
		udp.Close()
		return nil, err
	}
	raw, err := udp.SyscallConn()
	if err != nil {
		udp.Close()
		return nil, err
	}
	return &discoverySocket{conn: udp, packet: packet, raw: raw}, nil
}

func (s *discoverySocket) send(data []byte, index int, source netip.Addr, to netip.AddrPort) error {
	cm := &ipv4.ControlMessage{Src: net.IP(source.AsSlice()), IfIndex: index}
	if err := scopeDiscovery(s, cm); err != nil {
		return err
	}
	_, err := s.packet.WriteTo(data, cm, net.UDPAddrFromAddrPort(to))
	return err
}
