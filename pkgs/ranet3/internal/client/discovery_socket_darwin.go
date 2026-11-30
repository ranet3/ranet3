// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build darwin

package client

import (
	"syscall"

	"ranet3.com/pkgs/ranet3/internal/underlay"
)

func prepareDiscovery(syscall.RawConn) error { return nil }

func scopeDiscovery(s *discoverySocket, _ int) error {
	return underlay.Scope(s.raw, false, 0)
}
