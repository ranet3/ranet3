// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build (linux && !android) || (darwin && !ios)

package kernel

import (
	"errors"
	"net/netip"
	"testing"
)

// nilRules lists no rule by nil, as a dump does.
type nilRules struct{ *fakeKernel }

func (k nilRules) Rules() ([]Rule, error) {
	rules, err := k.fakeKernel.Rules()
	if len(rules) == 0 {
		return nil, err
	}
	return rules, err
}

// Another program took every rule, and the pass that lists none cannot judge
// the exit, so it adds none.
func TestExitReportTellsNoRuleFromRulesNotRead(t *testing.T) {
	path := modeThree(exitSID)
	path.Addresses = leadAddresses
	l := leadOf(t, path, true, netip.PrefixFrom(exitSID, 128))
	l.r.rules = nilRules{l.fake}
	turn := func(what string, want ExitLead, failure error) {
		t.Helper()
		report, err := l.r.reconcileTurn()
		if !errors.Is(err, failure) {
			t.Fatalf("%s: the pass returned %v, want %v", what, err, failure)
		}
		l.r.publishExit(report)
		if got, _, _, _ := l.r.ExitReports(); got.Leads != (ExitLeads{want, want}) {
			t.Fatalf("%s: the report gives the leads %+v, want %q", what, got.Leads, want)
		}
	}
	turn("with every rule", ExitLeadTUN, nil)
	clear(l.fake.rules)
	l.fake.failAddrs = errors.New("the link will not list")
	turn("with none", ExitLeadNoRule, l.fake.failAddrs)
	l.fake.failRules = errors.New("rules cannot be listed")
	turn("with none read", ExitLeadUnread, l.fake.failRules)
}
