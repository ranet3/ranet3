// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"bytes"
	"slices"
	"testing"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/netlink"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/schema"
)

// firstMatchRules is a rule table that deletes as Linux does, the first rule in its order a delete matches
// a delete of ours matches lookalike as well, a rule holding a selector that delete does not name
type firstMatchRules struct {
	held            [][]byte
	ours, lookalike []byte
}

func (c *firstMatchRules) holds(body []byte) bool {
	return slices.ContainsFunc(c.held, func(held []byte) bool { return bytes.Equal(held, body) })
}

func (c *firstMatchRules) execute(kind, _ uint16, body []byte) ([]netlink.Message, error) {
	switch kind {
	case unix.RTM_GETRULE:
		out := make([]netlink.Message, 0, len(c.held))
		for _, held := range c.held {
			out = append(out, netlink.Message{Kind: unix.RTM_NEWRULE, Data: held})
		}
		return out, nil
	case unix.RTM_NEWRULE:
		if c.holds(body) {
			return nil, unix.EEXIST
		}
		c.held = append(c.held, slices.Clone(body))
	case unix.RTM_DELRULE:
		i := slices.IndexFunc(c.held, func(held []byte) bool {
			return bytes.Equal(held, body) || bytes.Equal(body, c.ours) && bytes.Equal(held, c.lookalike)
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
// so a foreign rule at 5450 with a further selector, ahead of our broad 5450, would go in place of ours
// the stop leaves that rule and keeps ours, and leaves a lookalike behind ours as it deletes ours
func TestStopLeavesAForeignLookalikeAheadOfARuleOfOurs(t *testing.T) {
	ours := loRefusals()[0]
	for _, row := range []struct {
		name      string
		ahead     bool
		lookalike func(plat *netlinkPlatform) []byte
	}{
		{name: "tos lookalike ahead", ahead: true, lookalike: tosLookalike},
		{name: "ip proto lookalike with a destination ahead", ahead: true, lookalike: func(plat *netlinkPlatform) []byte {
			destined := ours
			destined.To = schema.MustPrefix("198.51.100.0/24")
			return netlink.PutAttr(plat.ruleMessage(destined), unix.FRA_IP_PROTO, []byte{unix.IPPROTO_TCP})
		}},
		{name: "tos lookalike behind", lookalike: tosLookalike},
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
			conn.ours, conn.lookalike = plat.ruleMessage(ours), row.lookalike(plat)
			i := slices.IndexFunc(conn.held, func(held []byte) bool { return bytes.Equal(held, conn.ours) })
			if i < 0 {
				t.Fatal("mode 3 holds no broad 5450 of lo")
			}
			if !row.ahead {
				i++
			}
			conn.held = slices.Insert(conn.held, i, conn.lookalike)
			err := r.withdraw(errStopped)
			if !conn.holds(conn.lookalike) {
				t.Errorf("the stop deleted the foreign lookalike and returned %v", err)
			}
			switch kept := conn.holds(conn.ours); {
			case row.ahead && (err == nil || !kept):
				t.Errorf("the stop returned %v with our broad 5450 standing %t, want an error and ours kept", err, kept)
			case !row.ahead && kept:
				t.Errorf("the stop kept our broad 5450 behind which the lookalike stood and returned %v", err)
			}
		})
	}
}

// tosLookalike is the broad 5450 of lo with a tos, which a delete of the broad one matches
func tosLookalike(plat *netlinkPlatform) []byte {
	body := plat.ruleMessage(loRefusals()[0])
	body[3] = 0x10
	return body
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
