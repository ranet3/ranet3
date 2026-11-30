// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build !linux && !darwin

package client

import (
	"errors"
	"syscall"
)

func prepareDiscovery(syscall.RawConn) error     { return errors.ErrUnsupported }
func scopeDiscovery(*discoverySocket, int) error { return errors.ErrUnsupported }
