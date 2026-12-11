// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package client

import (
	"net/netip"
	"syscall"

	"golang.org/x/net/ipv4"

	"ranet3.com/pkgs/ranet3/internal/underlay"
)

func prepareDiscovery(raw syscall.RawConn) error {
	return underlay.Marked()("udp4", netip.AddrPort{}, raw)
}

func scopeDiscovery(*discoverySocket, *ipv4.ControlMessage) error { return nil }

func discoveryPlatformReady() error { return nil }
