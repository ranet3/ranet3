// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build darwin

package client

import (
	"errors"
	"fmt"
	"syscall"

	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/underlay"
)

var errDiscoveryForwarding = errors.New("lan discovery requires IPv4 forwarding off")

func discoveryPlatformReady() error {
	value, err := unix.SysctlUint32("net.inet.ip.forwarding")
	if err != nil {
		return fmt.Errorf("read IPv4 forwarding for discovery: %w", err)
	}
	if value != 0 {
		return errDiscoveryForwarding
	}
	return nil
}

func prepareDiscovery(syscall.RawConn) error { return discoveryPlatformReady() }

func scopeDiscovery(s *discoverySocket, cm *ipv4.ControlMessage) error {
	// forwarding can change between this check and the send
	if err := discoveryPlatformReady(); err != nil {
		return err
	}
	// a nonzero IP_PKTINFO index discards the requested source
	cm.IfIndex = 0
	return underlay.Scope(s.raw, false, 0)
}
