// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package nfttest

import (
	"slices"
	"testing"
)

// No two owners write a chain, set or ct timeout of one name, and none a chain
// of a set's name, so a name alone tells whose it is
func TestOwnersShareNoName(t *testing.T) {
	seen := map[string]string{}
	for _, o := range Owners {
		for _, name := range slices.Concat(o.Chains, o.Sets, o.Timeouts) {
			if other, held := seen[name]; held {
				t.Errorf("the %s writes %s, as the %s does", o.Name, name, other)
			}
			seen[name] = o.Name
		}
	}
}
