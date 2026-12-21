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

// lookalikeRules is a rule table behind the netlink platform's rule writes and dumps
// an add of a body it holds draws EEXIST
// so does an add of broad while it holds lookalike where matches says rule_exists matches the two
// neither add goes in
type lookalikeRules struct {
	held             [][]byte
	broad, lookalike []byte
	failDump         bool
	matches          bool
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
		if bytes.Equal(body, c.broad) && c.matches && c.holds(c.lookalike) {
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

// lookalikeKernel is the recording fake with its rules on a netlink platform
// early holds each route write it took while stands reported false
type lookalikeKernel struct {
	*recordingKernel
	plat   *netlinkPlatform
	stands func() bool
	early  []string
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
	if err == nil && !k.stands() {
		k.early = append(k.early, what)
	}
}

// loRefusals is the broad 5450 of lo in each family
func loRefusals() []Rule {
	return []Rule{
		{Family: FamilyIPv4, Priority: priorityRefused, IIF: linuxLoopback, action: actionUnreachable},
		{Family: FamilyIPv6, Priority: priorityRefused, IIF: linuxLoopback, action: actionUnreachable},
	}
}

// lookalikeReload runs a mode 2 pass on k, then between and after the passes
// lookalike puts a 5450 lookalike on the rules and gone takes it away
// it reloads to mode 3 and runs the pass the lookalike meets, then a pass after it is gone
// that pass writes routes only once both refusals stand and deletes the capturing defaults
// it returns the error of the pass the lookalike met and whether both refusals stood after it
func lookalikeReload(t *testing.T, k *lookalikeKernel, lookalike, gone func()) (error, bool) {
	t.Helper()
	table := netstack.NewRouteTable()
	r := newReconciler(Table{}.WithMode(&ExitMode{Fallback: FallbackUplink}).Normalized(), Runtime{Interface: "ranet0", Overlay: steeredOverlay, Sessions: func() int { return 1 }}, nil, table, k)
	for _, entry := range learnedDefaults() {
		table.Set(entry.source, entry.destination, entry.value)
	}
	if _, err := r.reconcileTurn(); err != nil {
		t.Fatal(err)
	}
	old := countedHeld(k.fakeKernel, steeredOverlay)
	if len(old) == 0 {
		t.Fatal("mode 2 holds no capturing route")
	}
	lookalike()
	k.early = nil
	if err := r.setTable(modeThree(exitSID), steeredOverlay, nil); err != nil {
		t.Fatal(err)
	}
	if !r.adopt() {
		t.Fatal("the reload was not adopted")
	}
	_, met := r.reconcileTurn()
	stood := k.stands()
	if len(k.early) > 0 {
		t.Errorf("the pass wrote %q while the broad 5450 did not stand", k.early)
	}
	if got := countedHeld(k.fakeKernel, steeredOverlay); !stood && !slices.Equal(got, old) {
		t.Errorf("the pass changed the capturing routes from %v to %v while the broad 5450 did not stand", old, got)
	}
	gone()
	k.early = nil
	if _, err := r.reconcileTurn(); err != nil {
		t.Errorf("the pass after the lookalike went: %v", err)
	}
	if len(k.early) > 0 {
		t.Errorf("the pass after the lookalike went wrote %q before the broad 5450 stood", k.early)
	}
	if !k.stands() || slices.Equal(countedHeld(k.fakeKernel, steeredOverlay), old) {
		t.Errorf("the pass after the lookalike went left the broad 5450 standing %t and the capturing routes %v", k.stands(), countedHeld(k.fakeKernel, steeredOverlay))
	}
	return met, stood
}

// a reload that deletes capturing defaults under a new refusal writes no route while the broad 5450 of lo does not stand
// a 5450 of lo with a further selector makes Linux refuse the broad add with EEXIST
// the pass adds the broad rule blind where it cannot list the rules
// it lists the lookalike where it can, a destination, a tos or an ip proto
// Linux never matches an add with an ip proto lookalike, so the pass adds the broad rule beside it
func TestRefusalAddOverALookalikeWritesNoRoute(t *testing.T) {
	for _, row := range []struct {
		name                   string
		unlisted, tos, ipProto bool
	}{
		{name: "rules unlisted", unlisted: true},
		{name: "rules listed"},
		{name: "tos lookalike listed", tos: true},
		{name: "ip proto lookalike listed", ipProto: true},
	} {
		t.Run(row.name, func(t *testing.T) {
			conn := &lookalikeRules{}
			plat := &netlinkPlatform{table: Table{Proto: DefaultProtocol}, conn: conn, switched: managing()}
			var refusals [][]byte
			for _, rule := range loRefusals() {
				refusals = append(refusals, plat.ruleMessage(rule))
			}
			k := &lookalikeKernel{recordingKernel: newRecording(t), plat: plat, stands: func() bool {
				return !slices.ContainsFunc(refusals, func(refusal []byte) bool { return !conn.holds(refusal) })
			}}
			conn.broad, conn.matches = refusals[0], !row.ipProto
			conn.lookalike = plat.ruleMessage(Rule{Family: FamilyIPv4, Priority: priorityRefused, IIF: linuxLoopback, To: schema.MustPrefix("198.51.100.0/24"), action: actionUnreachable})
			switch {
			case row.tos:
				conn.lookalike = slices.Clone(conn.broad)
				conn.lookalike[3] = 0x10
			case row.ipProto:
				conn.lookalike = netlink.PutAttr(slices.Clone(conn.broad), unix.FRA_IP_PROTO, []byte{unix.IPPROTO_TCP})
			}
			met, stood := lookalikeReload(t, k, func() {
				conn.held = append(conn.held, conn.lookalike)
				conn.failDump = row.unlisted
			}, func() {
				conn.held = slices.DeleteFunc(conn.held, func(held []byte) bool { return bytes.Equal(held, conn.lookalike) })
				conn.failDump = false
			})
			switch {
			case !conn.matches && (met != nil || !stood):
				t.Errorf("the pass beside a lookalike Linux does not match returned %v with the broad 5450 standing %t, want it added", met, stood)
			case conn.matches && met == nil:
				t.Errorf("the pass whose broad 5450 met the lookalike reported no error, the broad 5450 standing %t after it", stood)
			case conn.matches && conn.refused == 0:
				t.Error("the pass never added the broad 5450 beside the lookalike")
			}
		})
	}
}

// a rule add Linux answers with EEXIST is done only where a dump shows the rule asked for itself
// a lookalike with a tos, a selector this file cannot write, is not that rule
// the rule exactly as written is
func TestRuleAddOverAStandingRuleIsDoneOnlyForItself(t *testing.T) {
	broad := loRefusals()[0]
	for _, row := range []struct {
		name   string
		unread bool
	}{
		{name: "an unread selector lookalike", unread: true},
		{name: "the rule itself"},
	} {
		t.Run(row.name, func(t *testing.T) {
			conn := &lookalikeRules{matches: true}
			plat := &netlinkPlatform{table: Table{Proto: DefaultProtocol}, conn: conn, switched: managing()}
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

// on the kernel a tos lookalike at 5450 holds the broad 5450 of lo out where Linux refuses its add with EEXIST
// the reload's pass then writes no route and reports an error
// the pass after the lookalike is gone adds the broad 5450 before it deletes a capturing default
func TestNetlinkRefusalOverATosLookalikeWritesNoRoute(t *testing.T) {
	plat := rootRulePlatform(t, "ranet0")
	refusals := loRefusals()
	k := &lookalikeKernel{recordingKernel: newRecording(t), plat: plat, stands: func() bool {
		held := rulesNow(t)
		return !slices.ContainsFunc(refusals, func(rule Rule) bool { return !holding(held, rule) })
	}}
	lookalike := plat.ruleMessage(refusals[0])
	lookalike[3] = 0x10
	met, stood := lookalikeReload(t, k, func() {
		if _, err := plat.conn.execute(unix.RTM_NEWRULE, unix.NLM_F_CREATE|unix.NLM_F_EXCL|unix.NLM_F_ACK, lookalike); err != nil {
			t.Fatalf("put the tos lookalike on the kernel: %v", err)
		}
	}, func() {
		if _, err := plat.conn.execute(unix.RTM_DELRULE, unix.NLM_F_ACK, lookalike); err != nil {
			t.Fatalf("take the tos lookalike off the kernel: %v", err)
		}
	})
	t.Logf("the kernel held the broad 5450 beside the tos lookalike %t, the pass returned %v", stood, met)
	if !stood && met == nil {
		t.Error("the pass whose broad 5450 the tos lookalike held out reported no error")
	}
}
