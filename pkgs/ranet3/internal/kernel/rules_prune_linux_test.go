// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"bytes"
	"errors"
	"slices"
	"strings"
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
			plat := &netlinkPlatform{table: Table{Proto: DefaultProtocol}, conn: conn, switched: managing()}
			k := &lookalikeKernel{recordingKernel: newRecording(t), plat: plat, stands: func() bool { return true }}
			table := netstack.NewRouteTable()
			r := newReconciler(Table{}.WithMode(&ExitMode{}).Normalized(), Runtime{Interface: "ranet0", Overlay: steeredOverlay, Sessions: func() int { return 1 }}, nil, table, k)
			for _, entry := range learnedDefaults() {
				table.Set(entry.source, entry.destination, entry.value)
			}
			if _, err := r.reconcileTurn(); err != nil {
				t.Fatal(err)
			}
			if err := r.setTable(modeThree(exitSID), steeredOverlay, nil); err != nil {
				t.Fatal(err)
			}
			if !r.adopt() {
				t.Fatal("the reload was not adopted")
			}
			if _, err := r.reconcileTurn(); err != nil {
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
func TestRuleDeleteWithTheRulesUnreadDeletesNothing(t *testing.T) {
	ours := loRefusals()[0]
	conn := &firstMatchRules{failDump: true}
	plat := &netlinkPlatform{table: Table{Proto: DefaultProtocol}, conn: conn}
	conn.held = [][]byte{plat.ruleMessage(ours)}
	err := plat.DelRule(ours)
	if stands := conn.holds(plat.ruleMessage(ours)); !errors.Is(err, errRulesUnread) || !stands {
		t.Errorf("the delete of %s returned %v with it standing %t, want %v and it standing", ours, err, stands, errRulesUnread)
	}
}

// a delete of a broader rule matches one of the kill switch's that stands ahead of it
// a process that does not manage the switch leaves both and reports it, and one that does takes the first, as prune expects
func TestRuleDeleteTakesNoRuleOfASwitchItDoesNotManage(t *testing.T) {
	for _, ahead := range []Rule{
		loRefusals()[0],
		{Family: FamilyIPv4, Priority: priorityOwnPastMesh, To: schema.MustPrefix("192.0.2.0/24"), Table: schema.TableMain},
	} {
		broader := ahead
		broader.IIF, broader.To = "", schema.Prefix{}
		for name, switched := range map[string]*SwitchOwner{"a switch it does not manage": {}, "its own switch": managing()} {
			t.Run(name+" with "+ahead.String(), func(t *testing.T) {
				plat, conn := killedKernel(DefaultProtocol, []Rule{ahead, broader})
				plat.switched = switched
				manages := switched.manages()
				err := plat.DelRule(broader)
				if stands := conn.holds(plat.ruleMessage(ahead)); (err == nil) != manages || stands == manages || !conn.holds(plat.ruleMessage(broader)) {
					t.Errorf("the delete of %s returned %v with the switch's rule ahead of it standing %t, want it deleted %t", broader, err, stands, manages)
				}
			})
		}
	}
}

// a delete of a broader rule matches one of the kill switch's that stands behind it too, and takes it where the broader one goes first
// a process that does not manage the switch sends no such delete, and one that does deletes the broader rule
func TestRuleDeleteRisksNoRuleOfASwitchBehindTheRuleMeant(t *testing.T) {
	for _, behind := range []Rule{
		loRefusals()[0],
		{Family: FamilyIPv4, Priority: priorityOwnPastMesh, To: schema.MustPrefix("192.0.2.0/24"), Table: schema.TableMain},
	} {
		broader := behind
		broader.IIF, broader.To = "", schema.Prefix{}
		for name, switched := range map[string]*SwitchOwner{"a switch it does not manage": {}, "its own switch": managing()} {
			t.Run(name+" with "+behind.String(), func(t *testing.T) {
				plat, conn := killedKernel(DefaultProtocol, []Rule{broader, behind})
				plat.switched = switched
				manages := switched.manages()
				if !manages {
					// the process that manages the switch deletes the broader rule between the dump and the delete
					conn.sent = func() { conn.held = conn.held[1:] }
				}
				err := plat.DelRule(broader)
				if !conn.holds(plat.ruleMessage(behind)) {
					t.Errorf("the delete of %s took %s and returned %v", broader, behind, err)
				}
				if (err == nil) != manages || conn.holds(plat.ruleMessage(broader)) == manages {
					t.Errorf("the delete of %s returned %v with it standing %t, want it deleted %t", broader, err, conn.holds(plat.ruleMessage(broader)), manages)
				}
			})
		}
	}
}

// a stop of a process that does not manage the switch keeps the inverted copy behind the switch's rule, reports the delete that would
// have taken the switch's in its place, and does not count it
func TestStopCountsNoDeleteThatWouldTakeTheSwitchsRule(t *testing.T) {
	plat, conn := killedKernel(DefaultProtocol, nil)
	plat.switched = &SwitchOwner{}
	inverted := loRefusals()[0]
	inverted.invert = true
	refusal, copied := plat.ruleMessage(loRefusals()[0]), plat.ruleMessage(inverted)
	conn.held = [][]byte{refusal, copied}
	k := &lookalikeKernel{recordingKernel: newRecording(t), plat: plat, stands: func() bool { return true }}
	r := newReconciler(Table{}.WithMode(&ExitMode{}).Normalized(), Runtime{Interface: "ranet0", Overlay: steeredOverlay, Sessions: func() int { return 1 }}, nil, netstack.NewRouteTable(), k)
	held, err := r.rules.Rules()
	_, deleted, _, errs := r.withdrawRules(errStopped, held, err)
	if err := errors.Join(errs...); deleted != 0 || err == nil || !strings.Contains(err.Error(), "delete rule "+inverted.String()) {
		t.Errorf("the stop counts %d rules deleted and returned %v, want none and the delete of %s refused", deleted, err, inverted)
	}
	if !conn.holds(refusal) || !conn.holds(copied) {
		t.Errorf("the stop left the switch's rule %t and the inverted copy %t, want both", conn.holds(refusal), conn.holds(copied))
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

// a withdrawal that cannot read the rules deletes no rule, a down lookup whose refusal did not go in among them
// the lookup stays and the withdrawal's error says the rules ahead of it could not be read
// a lookup without its refusal answers nothing its whole pair would not, so its delete gains nothing by going unread
// so it holds where the listing fails, where the view breaks before the deletes, and where a delete's own reread breaks it
func TestWithdrawalWithTheRulesUnreadLeavesALookupWithoutItsRefusal(t *testing.T) {
	cause := errors.New("the daemon stops")
	for _, row := range []struct {
		name      string
		dumpsLeft int
	}{
		{name: "listing fails"},
		{name: "reread fails", dumpsLeft: 1},
		{name: "delete fails and its reread fails", dumpsLeft: 2},
	} {
		t.Run(row.name, func(t *testing.T) {
			conn := &firstMatchRules{}
			plat := &netlinkPlatform{table: Table{Proto: DefaultProtocol}, conn: conn, switched: managing()}
			k := &lookalikeKernel{recordingKernel: newRecording(t), plat: plat, stands: func() bool { return true }}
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
			if stands := conn.holds(plat.ruleMessage(lookup)); !stands || !errors.Is(err, errRulesUnread) {
				t.Errorf("the withdrawal returned %v with %s standing %t, want %v and it standing", err, lookup, stands, errRulesUnread)
			}
		})
	}
}
