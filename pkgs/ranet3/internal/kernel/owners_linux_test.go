// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"testing"

	"ranet3.com/pkgs/ranet3/internal/nftables/nfttest"
)

// The scopes of the kill switch and the sourced filter hold each name they
// write in the shared table and no other, and the switch's alone takes every
// chain made or deleted there
func TestScopesHoldEachNameTheirOwnersWrite(t *testing.T) {
	nfttest.Holds(t, nfttest.Switch, fallbackScope.Chains, fallbackScope.Sets, fallbackScope.Timeouts)
	nfttest.Holds(t, nfttest.Sourced, sourcedScope.Chains, sourcedScope.Sets, sourcedScope.Timeouts)
	if !fallbackScope.AnyChain {
		t.Error("the switch's scope takes no chain of another name, want every chain of the table")
	}
	if sourcedScope.AnyChain {
		t.Error("the sourced filter's scope takes every chain of the table, want its own alone")
	}
}
