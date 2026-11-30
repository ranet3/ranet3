// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build !(linux && !android) && !(darwin && !ios)

package dns

import (
	"errors"
	"net"
)

var errUnavailable = errors.New("dns: the host-only listener is available on linux and darwin only")

func reportArrival(uintptr, bool) error { return errUnavailable }

func arrival([]byte) (int, bool) { return 0, false }

func bindToInterface(uintptr, bool, net.Interface) error { return errUnavailable }
