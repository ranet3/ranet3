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

// lookalikeRules is a rule table behind the netlink platform's rule writes and dumps. It answers the add of a body it holds with
// EEXIST, and where it holds lookalike, a rule Linux matches with broad on the selectors broad names alone (rule_exists), the add
// of broad too, without taking either
type lookalikeRules struct {
	held             [][]byte
	broad, lookalike []byte
	failDump         bool
	// refused counts the adds of broad it refused beside lookalike
	refused int
}

func (c *lookalikeRules) holds(body []byte) bool {
	return slices.ContainsFunc(c.held, func(held []byte) bool { return bytes.Equal(held, body) })
}

func (c *lookalikeRules) execute(kind, _ uint16, body []byte) ([]netlink.Message, error) {
	switch kind {
	case unix.RTM_GETRULE:
		if c.failDump {
			return nil, errors.New("the rule dump fails")
		}
		out := make([]netlink.Message, 0, len(c.held))
		for _, held := range c.held {
			out = append(out, netlink.Message{Kind: unix.RTM_NEWRULE, Data: held})
		}
		return out, nil
	case unix.RTM_NEWRULE:
		if bytes.Equal(body, c.broad) && c.holds(c.lookalike) {
			c.refused++
			return nil, unix.EEXIST
		}
		if c.holds(body) {
			return nil, unix.EEXIST
		}
		c.held = append(c.held, slices.Clone(body))
	case unix.RTM_DELRULE:
		i := slices.IndexFunc(c.held, func(held []byte) bool { return bytes.Equal(held, body) })
		if i < 0 {
			return nil, unix.ENOENT
		}
		c.held = slices.Delete(c.held, i, i+1)
	}
	return nil, nil
}

func (c *lookalikeRules) link(uint32, string) (linkInfo, error) { return linkInfo{}, unix.ENODEV }

func (c *lookalikeRules) Close() error { return nil }

// lookalikeKernel is the recording fake with its rules on a netlink platform over lookalikeRules, noting each route write it
// takes while a refusal of refusals does not stand
type lookalikeKernel struct {
	*recordingKernel
	plat     *netlinkPlatform
	conn     *lookalikeRules
	refusals [][]byte
	early    []string
}

func (k *lookalikeKernel) Rules() ([]Rule, error)  { return k.plat.Rules() }
func (k *lookalikeKernel) AddRule(rule Rule) error { return k.plat.AddRule(rule) }
func (k *lookalikeKernel) DelRule(rule Rule) error { return k.plat.DelRule(rule) }

func (k *lookalikeKernel) AddRoute(route Route) error {
	err := k.recordingKernel.AddRoute(route)
	k.wrote(err, "add route "+route.String())
	return err
}

func (k *lookalikeKernel) DelRoute(route Route) error {
	err := k.recordingKernel.DelRoute(route)
	k.wrote(err, "delete route "+route.String())
	return err
}

func (k *lookalikeKernel) wrote(err error, what string) {
	if err == nil && slices.ContainsFunc(k.refusals, func(refusal []byte) bool { return !k.conn.holds(refusal) }) {
		k.early = append(k.early, what)
	}
}

// A reload that deletes capturing defaults under a new refusal writes no route while the broad 5450 of lo it adds does not stand,
// where a 5450 of lo with a further selector another writer put in between the passes makes Linux answer that add with EEXIST,
// in a pass that cannot list the rules and adds it blind and in one that can
func TestRefusalAddOverALookalikeWritesNoRoute(t *testing.T) {
	for _, row := range []struct {
		name     string
		unlisted bool
	}{
		{name: "rules unlisted", unlisted: true},
		{name: "rules listed"},
	} {
		t.Run(row.name, func(t *testing.T) {
			conn := &lookalikeRules{}
			plat := &netlinkPlatform{table: Table{Proto: DefaultProtocol}, conn: conn}
			k := &lookalikeKernel{recordingKernel: newRecording(t), plat: plat, conn: conn}
			for _, family := range []Family{FamilyIPv4, FamilyIPv6} {
				k.refusals = append(k.refusals, plat.ruleMessage(Rule{Family: family, Priority: priorityRefused, IIF: linuxLoopback, action: actionUnreachable}))
			}
			conn.broad = k.refusals[0]
			conn.lookalike = plat.ruleMessage(Rule{Family: FamilyIPv4, Priority: priorityRefused, IIF: linuxLoopback, To: schema.MustPrefix("198.51.100.0/24"), action: actionUnreachable})
			table := netstack.NewRouteTable()
			r := newReconciler(Table{}.WithMode(&ExitMode{}).Normalized(), Runtime{Interface: "ranet0", Overlay: steeredOverlay, Sessions: func() int { return 1 }}, nil, table, k)
			for _, entry := range learnedDefaults() {
				table.Set(entry.source, entry.destination, entry.value)
			}
			if err := r.reconcile(); err != nil {
				t.Fatal(err)
			}
			old := countedHeld(k.fakeKernel, steeredOverlay)
			if len(old) == 0 {
				t.Fatal("mode 2 holds no capturing route")
			}
			conn.held = append(conn.held, conn.lookalike)
			conn.failDump = row.unlisted
			k.early = nil
			if err := r.SetTable(modeThree(exitSID), steeredOverlay, nil); err != nil {
				t.Fatal(err)
			}
			if !r.adopt() {
				t.Fatal("the reload was not adopted")
			}
			if err := r.reconcile(); err == nil {
				t.Error("the pass whose broad 5450 met the lookalike reported no error")
			}
			if conn.refused == 0 {
				t.Fatal("the pass never added the broad 5450 beside the lookalike")
			}
			if len(k.early) > 0 {
				t.Errorf("the pass wrote %q while the broad 5450 did not stand", k.early)
			}
			if got := countedHeld(k.fakeKernel, steeredOverlay); !slices.Equal(got, old) {
				t.Errorf("the pass changed the capturing routes from %v to %v while the broad 5450 did not stand", old, got)
			}
		})
	}
}

// a rule add Linux answers with EEXIST is done only where the rules dumped after it show the rule asked for itself: not beside a
// lookalike whose further selector this file cannot write, a tos, which the dump reads into the same rule, and so where the dump
// shows the rule exactly
func TestRuleAddOverAStandingRuleIsDoneOnlyForItself(t *testing.T) {
	broad := Rule{Family: FamilyIPv4, Priority: priorityRefused, IIF: linuxLoopback, action: actionUnreachable}
	for _, row := range []struct {
		name   string
		unread bool
	}{
		{name: "an unread selector lookalike", unread: true},
		{name: "the rule itself"},
	} {
		t.Run(row.name, func(t *testing.T) {
			conn := &lookalikeRules{}
			plat := &netlinkPlatform{table: Table{Proto: DefaultProtocol}, conn: conn}
			conn.broad = plat.ruleMessage(broad)
			held := slices.Clone(conn.broad)
			if row.unread {
				held[3] = 0x10
				conn.lookalike = held
			}
			conn.held = [][]byte{held}
			err := plat.AddRule(broad)
			if len(conn.held) != 1 {
				t.Fatalf("the add of %s went in beside %d rules", broad, len(conn.held)-1)
			}
			switch {
			case row.unread && !errors.Is(err, unix.EEXIST):
				t.Errorf("the add of %s beside a lookalike with a tos returned %v, want %v", broad, err, unix.EEXIST)
			case !row.unread && err != nil:
				t.Errorf("the add of %s over itself returned %v, want nil", broad, err)
			}
		})
	}
}
