// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build !(linux && !android) && !(darwin && !ios)

package dns

import (
	"net/netip"
	"runtime"
)

const controlSize = 0

// refusal is why cap.dns does not load here
const refusal = "dns: cap.dns is refused on " + runtime.GOOS + ", where no host-only listener runs"

// listenAddresses is empty where no listener runs
var listenAddresses []netip.Addr
