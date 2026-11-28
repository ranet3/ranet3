// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build (!linux && !darwin) || android || ios

package underlay

import (
	"net"

	"ranet3.com/pkgs/ranet3/schema"
)

// PrefersGo reports whether endpoint names use Go's own resolver
const PrefersGo = false

// ResolverFor prepares no query socket on other platforms
func ResolverFor([]schema.Prefix, Prepare) *net.Resolver { return net.DefaultResolver }
