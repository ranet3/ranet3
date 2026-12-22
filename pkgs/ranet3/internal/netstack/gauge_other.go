// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build (!linux && !darwin) || android || ios

package netstack

import "ranet3.com/pkgs/wireguard/tun"

// newTUNGauge is nil in the builds that write no routes, where nothing asks for a drain.
func newTUNGauge(string, tun.Device) tunGauge { return nil }
