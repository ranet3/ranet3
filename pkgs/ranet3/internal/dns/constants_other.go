// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build !(linux && !android) && !(darwin && !ios)

package dns

import "net/netip"

const controlSize = 0

// listenAddresses is empty where no listener runs
var listenAddresses []netip.Addr
