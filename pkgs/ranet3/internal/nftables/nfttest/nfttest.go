// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

// Package nfttest names what each owner writes in the nftables table
// inet ranet3, written out by hand and apart from the code that writes it.
// Test files import it and nothing else does.
package nfttest

import (
	"slices"
	"testing"
)

// Owner is a writer of the table, with each chain, named set and ct timeout it
// writes by its name
type Owner struct {
	Name                   string
	Chains, Sets, Timeouts []string
}

// Writes is whether o writes a chain, set or ct timeout named name
func (o Owner) Writes(name string) bool {
	return slices.Contains(o.Chains, name) || slices.Contains(o.Sets, name) || slices.Contains(o.Timeouts, name)
}

// the owners' places in Owners
const (
	Translator = iota
	Filter
	Switch
	Sourced
)

// Owners is every owner of the table
var Owners = []Owner{
	Translator: {
		"translator", []string{"forward", "forward6", "postrouting"}, []string{"flows4", "flows6", "untranslated4", "untranslated6"},
		[]string{"udp4", "tcp4", "icmp4", "udp6", "tcp6", "icmp6"},
	},
	Filter: {"filter", []string{"antispoof", "entry"}, []string{"carved4", "carved6", "owned4", "owned6", "none4", "none6"}, nil},
	Switch: {
		"switch", []string{"fallback", "output", "routed"},
		[]string{"lan4", "forwarded", "lan6", "self4", "self6", "tcpports", "udpports", "from4", "from6"}, nil,
	},
	Sourced: {"sourced filter", []string{"sourced", "sourcedcheck", "sourcedoutput"}, nil, nil},
}

// Holds fails tb unless chains, sets and timeouts, the scope the code of the
// owner at the place owner uses, are the names Owners gives it
func Holds(tb testing.TB, owner int, chains, sets, timeouts []string) {
	tb.Helper()
	o := Owners[owner]
	for _, c := range []struct {
		kind      string
		got, want []string
	}{{"chains", chains, o.Chains}, {"sets", sets, o.Sets}, {"ct timeouts", timeouts, o.Timeouts}} {
		if got, want := slices.Sorted(slices.Values(c.got)), slices.Sorted(slices.Values(c.want)); !slices.Equal(got, want) {
			tb.Errorf("the %s's scope holds the %s %q, want %q", o.Name, c.kind, got, want)
		}
	}
}
