// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build !linux || android

package kernel

import "net/netip"

// ReadMainRoutes has no table main to read here. A reconciler with a selection
// answers from that (Reconciler.MainRoutes).
func ReadMainRoutes([]netip.Prefix) ([]MainRoutes, error) { return nil, ErrUnsupported }
