// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build darwin && !ios

package netstack

import (
	"cmp"
	"fmt"
	"math"

	"golang.org/x/sys/unix"
	"ranet3.com/pkgs/wireguard/tun"
)

// utunGauge knows a utun's queue, the receive buffer of its socket. The kernel
// gives no count of what the interface holds back while that buffer is full.
type utunGauge struct{ device tun.Device }

func newTUNGauge(_ string, device tun.Device) tunGauge { return utunGauge{device} }

func (utunGauge) waiting() (uint32, error) { return 0, nil }
func (utunGauge) outwaitCores() error      { return nil }
func (utunGauge) close()                   {}

// room counts frames of an address family and an IPv4 header, the least one holds.
func (g utunGauge) room() (int, error) {
	size := 0
	conn, err := g.device.File().SyscallConn()
	if err == nil {
		var asked error
		err = conn.Control(func(fd uintptr) { size, asked = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF) })
		err = cmp.Or(err, asked)
	}
	if err != nil {
		return math.MaxInt, fmt.Errorf("read the receive buffer of the utun: %w", err)
	}
	return size/(4+20) + 1, nil
}
