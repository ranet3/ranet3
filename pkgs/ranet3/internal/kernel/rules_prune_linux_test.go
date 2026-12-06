// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"bytes"
	"errors"
	"slices"
	"testing"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/netlink"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/schema"
)

// firstMatchRules is a rule table that deletes as Linux does, the first rule in its order a delete matches
// it takes the match from the model of rule_find the property tests hold (found)
// failDump fails each dump past the first dumpsLeft, and failAdd fails every add
type firstMatchRules struct {
	held      [][]byte
	failDump  bool
	dumpsLeft int
	failAdd   bool
}

func (c *firstMatchRules) holds(body []byte) bool {
	return slices.ContainsFunc(c.held, func(held []byte) bool { return bytes.Equal(held, body) })
}

func (c *firstMatchRules) execute(kind, _ uint16, body []byte) ([]netlink.Message, error) {
	switch kind {
	case unix.RTM_GETRULE:
		if c.failDump && c.dumpsLeft == 0 {
			return nil, errors.New("the rule dump fails")
		}
		if c.failDump {
			c.dumpsLeft--
		}
		out := make([]netlink.Message, 0, len(c.held))
		for _, held := range c.held {
			out = append(out, netlink.Message{Kind: unix.RTM_NEWRULE, Data: held})
		}
		return out, nil
	case unix.RTM_NEWRULE:
		if c.failAdd {
			return nil, unix.ENOSPC
		}
		if c.holds(body) {
			return nil, unix.EEXIST
		}
		c.held = append(c.held, slices.Clone(body))
	case unix.RTM_DELRULE:
		request, err := kernelParse(body)
		if err != nil {
			return nil, unix.EINVAL
		}
		i := slices.IndexFunc(c.held, func(held []byte) bool {
			rule, err := kernelParse(held)
			return err == nil && rule.found(request)
		})
		if i < 0 {
			return nil, unix.ENOENT
		}
		c.held = slices.Delete(c.held, i, i+1)
	}
	return nil, nil
}

func (c *firstMatchRules) link(uint32, string) (linkInfo, error) { return linkInfo{}, unix.ENODEV }

func (c *firstMatchRules) Close() error { return nil }

// blindKernel is lookalikeKernel with the unscreened delete netlinkPlatform has, which delBlind reaches for
type blindKernel struct{ *lookalikeKernel }

func (k blindKernel) delRuleUnread(rule Rule) error { return k.plat.delRuleUnread(rule) }

// a stop deletes each rule of ours with a delete naming the selectors that rule holds
// Linux deletes the first rule a delete matches, and a selector the delete does not name matches any value
// so a foreign rule with a further selector, ahead of a rule of ours, would go in place of ours
// the stop leaves that rule and keeps ours, and deletes ours past a foreign rule the delete does not match
func TestStopLeavesAForeignLookalikeAheadOfARuleOfOurs(t *testing.T) {
	broad := func(*netlinkPlatform, []Rule) Rule { return loRefusals()[0] }
	lookup := func(_ *netlinkPlatform, held []Rule) Rule {
		i := slices.IndexFunc(held, func(rule Rule) bool { return rule.action == actionLookup })
		if i < 0 {
			t.Fatal("mode 3 holds no lookup")
		}
		return held[i]
	}
	tos := func(plat *netlinkPlatform, rule Rule) []byte {
		body := plat.ruleMessage(rule)
		body[3] = 0x10
		return body
	}
	for _, row := range []struct {
		name           string
		ours           func(*netlinkPlatform, []Rule) Rule
		foreign        func(*netlinkPlatform, Rule) []byte
		ahead, matched bool
	}{
		{name: "tos lookalike ahead", ours: broad, foreign: tos, ahead: true, matched: true},
		{name: "ip proto lookalike with a destination ahead", ours: broad, ahead: true, matched: true, foreign: func(plat *netlinkPlatform, rule Rule) []byte {
			rule.To = schema.MustPrefix("198.51.100.0/24")
			return netlink.PutAttr(plat.ruleMessage(rule), unix.FRA_IP_PROTO, []byte{unix.IPPROTO_TCP})
		}},
		{name: "tos lookalike behind", ours: broad, foreign: tos},
		{name: "rule of another protocol ahead", ours: broad, ahead: true, foreign: func(_ *netlinkPlatform, rule Rule) []byte {
			return (&netlinkPlatform{table: Table{Proto: DefaultProtocol + 1}}).ruleMessage(rule)
		}},
		{name: "tos rule of another input device ahead", ours: broad, ahead: true, foreign: func(plat *netlinkPlatform, rule Rule) []byte {
			rule.IIF = "eth0"
			return tos(plat, rule)
		}},
		{name: "tos lookup of another table ahead", ours: lookup, ahead: true, foreign: func(plat *netlinkPlatform, rule Rule) []byte {
			rule.Table++
			return tos(plat, rule)
		}},
	} {
		t.Run(row.name, func(t *testing.T) {
			conn := &firstMatchRules{}
			plat := &netlinkPlatform{table: Table{Proto: DefaultProtocol}, conn: conn}
			k := &lookalikeKernel{recordingKernel: newRecording(t), plat: plat, stands: func() bool { return true }}
			table := netstack.NewRouteTable()
			r := newReconciler(Table{}.WithMode(&ExitMode{}).Normalized(), Runtime{Interface: "ranet0", Overlay: steeredOverlay, Sessions: func() int { return 1 }}, nil, table, k)
			for _, entry := range learnedDefaults() {
				table.Set(entry.source, entry.destination, entry.value)
			}
			if err := r.reconcile(); err != nil {
				t.Fatal(err)
			}
			if err := r.SetTable(modeThree(exitSID), steeredOverlay, nil); err != nil {
				t.Fatal(err)
			}
			if !r.adopt() {
				t.Fatal("the reload was not adopted")
			}
			if err := r.reconcile(); err != nil {
				t.Fatal(err)
			}
			held, err := plat.Rules()
			if err != nil {
				t.Fatal(err)
			}
			rule := row.ours(plat, held)
			ours, foreign := plat.ruleMessage(rule), row.foreign(plat, rule)
			i := slices.IndexFunc(conn.held, func(held []byte) bool { return bytes.Equal(held, ours) })
			if i < 0 {
				t.Fatalf("mode 3 holds no %s", rule)
			}
			if !row.ahead {
				i++
			}
			conn.held = slices.Insert(conn.held, i, foreign)
			err = r.withdraw(errStopped)
			if !conn.holds(foreign) {
				t.Errorf("the stop deleted the foreign rule and returned %v", err)
			}
			switch kept := conn.holds(ours); {
			case row.ahead && row.matched && (err == nil || !kept):
				t.Errorf("the stop returned %v with %s standing %t, want an error and ours kept", err, rule, kept)
			case !(row.ahead && row.matched) && kept:
				t.Errorf("the stop kept %s past a foreign rule its delete does not take first and returned %v", rule, err)
			}
		})
	}
}

// a delete whose read of the rules ahead fails sends nothing and returns that failure
// only a blind withdrawal's take-back of a lookup goes unscreened then
func TestRuleDeleteWithTheRulesUnreadIsBlindOnlyForATakeBack(t *testing.T) {
	ours := loRefusals()[0]
	for _, blind := range []bool{false, true} {
		conn := &firstMatchRules{failDump: true}
		plat := &netlinkPlatform{table: Table{Proto: DefaultProtocol}, conn: conn}
		conn.held = [][]byte{plat.ruleMessage(ours)}
		var err error
		if blind {
			err = (&Reconciler{rules: plat}).delBlind(ours)
		} else {
			err = plat.DelRule(ours)
		}
		switch deleted := len(conn.held) == 0; {
		case blind && (err != nil || !deleted):
			t.Errorf("the blind take-back of %s returned %v with it deleted %t, want it deleted", ours, err, deleted)
		case !blind && (!errors.Is(err, errRulesUnread) || deleted):
			t.Errorf("the delete of %s returned %v with it deleted %t, want %v and nothing deleted", ours, err, deleted, errRulesUnread)
		}
	}
}

// on the kernel an ip proto lookalike at 5450 put ahead of our broad 5450 is the rule a delete of ours takes first
// the delete leaves both standing and reports it
func TestNetlinkRuleDeleteLeavesAForeignLookalikeAheadOfOurs(t *testing.T) {
	plat := rootRulePlatform(t, "ranet0")
	ours := loRefusals()[0]
	lookalike := netlink.PutAttr(plat.ruleMessage(ours), unix.FRA_IP_PROTO, []byte{unix.IPPROTO_TCP})
	if _, err := plat.conn.execute(unix.RTM_NEWRULE, unix.NLM_F_CREATE|unix.NLM_F_EXCL|unix.NLM_F_ACK, lookalike); err != nil {
		t.Fatalf("put the ip proto lookalike on the kernel: %v", err)
	}
	if err := plat.AddRule(ours); err != nil {
		t.Fatalf("add %s behind the lookalike: %v", ours, err)
	}
	err := plat.DelRule(ours)
	held := rulesNow(t)
	foreign := slices.ContainsFunc(held, func(rule DumpedRule) bool {
		return rule.Priority == priorityRefused && rule.Unread&SelectorIPProto != 0
	})
	if err == nil || !foreign || !holding(held, ours) {
		t.Errorf("the delete of %s returned %v with the lookalike standing %t and ours %t, want an error and both standing", ours, err, foreign, holding(held, ours))
	}
}

// a withdrawal that cannot read the rules takes back a down lookup whose refusal did not go in
// it deletes the lookup unscreened, as the lookup alone would route what its refusal holds
// the take-back where the listing failed and the one where the view broke after it both do
func TestBlindWithdrawalTakesBackALookupWithTheRulesUnread(t *testing.T) {
	cause := errors.New("the daemon stops")
	for _, row := range []struct {
		name      string
		dumpsLeft int
	}{
		{name: "listing fails"},
		{name: "reread fails", dumpsLeft: 1},
	} {
		t.Run(row.name, func(t *testing.T) {
			conn := &firstMatchRules{}
			plat := &netlinkPlatform{table: Table{Proto: DefaultProtocol}, conn: conn}
			k := blindKernel{&lookalikeKernel{recordingKernel: newRecording(t), plat: plat, stands: func() bool { return true }}}
			r := newReconciler(Table{}.WithMode(&ExitMode{}).Normalized(), Runtime{Interface: "ranet0", Overlay: steeredOverlay, Sessions: func() int { return 1 }}, nil, netstack.NewRouteTable(), k)
			if err := r.withdraw(cause); err != nil {
				t.Fatal(err)
			}
			held, err := plat.Rules()
			if err != nil {
				t.Fatal(err)
			}
			i := slices.IndexFunc(held, func(rule Rule) bool { return rule.Priority == priorityDownRefused })
			if i < 0 {
				t.Fatal("the withdrawal left no down pair")
			}
			refusal, lookup := pairOf(held[i].To)
			conn.held = slices.DeleteFunc(conn.held, func(body []byte) bool { return bytes.Equal(body, plat.ruleMessage(refusal)) })
			if !conn.holds(plat.ruleMessage(lookup)) {
				t.Fatalf("the withdrawal left no %s", lookup)
			}
			conn.failDump, conn.dumpsLeft, conn.failAdd = true, row.dumpsLeft, true
			err = r.withdraw(cause)
			if conn.holds(plat.ruleMessage(lookup)) {
				t.Errorf("the withdrawal kept %s without its refusal and returned %v", lookup, err)
			}
		})
	}
}
