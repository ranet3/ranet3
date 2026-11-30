// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build (!linux && !darwin) || android

package client

import (
	"errors"
	"syscall"

	"golang.org/x/net/ipv4"
)

func discoveryPlatformReady() error { return errors.ErrUnsupported }

func prepareDiscovery(syscall.RawConn) error { return errors.ErrUnsupported }
func scopeDiscovery(*discoverySocket, *ipv4.ControlMessage) error {
	return errors.ErrUnsupported
}
