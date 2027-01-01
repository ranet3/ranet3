// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"bytes"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/netlink"
	"ranet3.com/pkgs/ranet3/internal/netnstest"
	"ranet3.com/pkgs/ranet3/schema"
)

const (
	rulesGoneLine     = "kernel deleted the rules of a kill switch an earlier instance left"
	rulesLeftLine     = "kernel could not delete every rule of a kill switch an earlier instance left, and a 5450 that stands can go on refusing the host's traffic"
	rulesUnlistedLine = "kernel could not list the policy rules to find those of a kill switch an earlier instance may have left"
)

// killedRules derives the rules of a mode 2 node, under fallback = "none" where switched says so, with two own prefixes in IPv4
// and one in IPv6 past the mesh, and the link eth7 forwarded beside the host's own traffic
func killedRules(switched bool) []Rule {
	view := exitView{on: true, unheld: true, fallback: switched, forwarded: []string{"eth7"},
		own: []netip.Prefix{prefix("192.0.2.0/24"), prefix("198.51.100.0/24"), prefix("2001:db8:1::/48")}}
	return derivedRules(DefaultTable, prefixes(prefix("203.0.113.0/24"), prefix("3fff:a::/36")), nil, view)
}

// switchRulesOf is each rule of rules at 5445 and 5450
func switchRulesOf(rules []Rule) []Rule {
	return slices.DeleteFunc(slices.Clone(rules), func(rule Rule) bool {
		return rule.Priority != priorityOwnPastMesh && rule.Priority != priorityRefused
	})
}

// askedRules is firstMatchRules with each rule a delete names kept in asked, and the deletes refuse names failing. Another writer acts in
// sent, right ahead of each delete, and in dumped, right ahead of the dump that dumps counts.
type askedRules struct {
	*firstMatchRules
	refuse func(DumpedRule) bool
	asked  []DumpedRule
	sent   func()
	dumped func(dumps int)
	dumps  int
}

func (c *askedRules) execute(kind, flags uint16, body []byte) ([]netlink.Message, error) {
	switch kind {
	case unix.RTM_GETRULE:
		if c.dumps++; c.dumped != nil {
			c.dumped(c.dumps)
		}
	case unix.RTM_DELRULE:
		rule, _ := decodeDumpedRule(netlink.Message{Data: body})
		c.asked = append(c.asked, rule)
		if c.refuse != nil && c.refuse(rule) {
			return nil, unix.EPERM
		}
		if c.sent != nil {
			c.sent()
		}
	}
	return c.firstMatchRules.execute(kind, flags, body)
}

// killedKernel is a kernel that holds rules under proto, as a killed run left them, and the platform that reads them under it
func killedKernel(proto uint8, rules []Rule) (*netlinkPlatform, *askedRules) {
	conn := &askedRules{firstMatchRules: &firstMatchRules{}}
	plat := &netlinkPlatform{table: Table{Proto: proto}, conn: conn}
	for _, rule := range rules {
		conn.held = append(conn.held, plat.ruleMessage(rule))
	}
	return plat, conn
}

// lookalikes are rules of another writer that a delete of rule matches, each under the difference the delete does not name
func lookalikes(plat *netlinkPlatform, rule Rule) map[string][]byte {
	inverted, output := rule, rule
	inverted.invert, output.oif = true, "eth0"
	tos := plat.ruleMessage(rule)
	tos[3] = 0x10
	return map[string][]byte{
		"an inverted copy":             plat.ruleMessage(inverted),
		"a copy with an output device": plat.ruleMessage(output),
		"a copy with an ip protocol":   netlink.PutAttr(plat.ruleMessage(rule), unix.FRA_IP_PROTO, []byte{unix.IPPROTO_TCP}),
		"a copy with a tos":            tos,
	}
}

// holdsExactly fails t unless conn holds the messages want in their order
func holdsExactly(t *testing.T, conn *askedRules, want [][]byte) {
	t.Helper()
	decoded := func(bodies [][]byte) (out []DumpedRule) {
		for _, body := range bodies {
			rule, _ := decodeDumpedRule(netlink.Message{Data: body})
			out = append(out, rule)
		}
		return out
	}
	if !slices.EqualFunc(conn.held, want, bytes.Equal) {
		t.Errorf("the kernel holds %+v, want %+v", decoded(conn.held), decoded(want))
	}
}

// The delete takes the switch's rules of both families, each family's 5450 first, and no other rule: none of the killed run's
// and none another writer put behind them. Rules under a protocol it was not given stay, the switch's among them.
func TestFallbackRulesDeleteTakesTheSwitchsAlone(t *testing.T) {
	said := logged(t)
	rules := killedRules(true)
	plat, conn := killedKernel(DefaultProtocol, rules)
	other := &netlinkPlatform{table: Table{Proto: DefaultProtocol + 1}}
	for _, rule := range switchRulesOf(rules) {
		for _, body := range lookalikes(plat, rule) {
			conn.held = append(conn.held, body)
		}
		conn.held = append(conn.held, other.ruleMessage(rule))
	}
	ours := map[string]bool{}
	for _, rule := range switchRulesOf(rules) {
		ours[string(plat.ruleMessage(rule))] = true
	}
	want := slices.DeleteFunc(slices.Clone(conn.held), func(body []byte) bool { return ours[string(body)] })
	plat.deleteFallbackRules()
	holdsExactly(t, conn, want)
	if len(conn.asked) != len(ours) {
		t.Errorf("the delete asked for %d rules, want the switch's %d", len(conn.asked), len(ours))
	}
	for _, family := range []Family{FamilyIPv4, FamilyIPv6} {
		at := func(priority uint32) (at []int) {
			for i, rule := range conn.asked {
				if rule.Family == family && rule.Priority == priority {
					at = append(at, i)
				}
			}
			return at
		}
		refusals, exceptions := at(priorityRefused), at(priorityOwnPastMesh)
		if len(refusals) == 0 || len(exceptions) == 0 || slices.Max(refusals) > slices.Min(exceptions) {
			t.Errorf("in %s the delete asked for 5450 at %v and for 5445 at %v, want each 5450 ahead", family, refusals, exceptions)
		}
	}
	if text := said.String(); strings.Count(text, rulesGoneLine) != 1 || strings.Contains(text, "level=WARN") {
		t.Errorf("the delete logged %q, want one line on the rules that went and no warning", text)
	}

	plat, conn = killedKernel(DefaultProtocol+1, rules)
	held := slices.Clone(conn.held)
	(&netlinkPlatform{table: Table{Proto: DefaultProtocol}, conn: conn}).deleteFallbackRules()
	holdsExactly(t, conn, held)
	plat.deleteFallbackRules()
	if left, err := plat.dumpRules(); err != nil || len(plat.switchRules(left)) != 0 {
		t.Errorf("the delete under protocol %d left the switch's %v there (err %v)", DefaultProtocol+1, plat.switchRules(left), err)
	}
}

// Where the kernel keeps a 5450, the 5445 of its family stay, since without them that 5450 would refuse the prefixes they let
// out. The other family's go. One warning names each rule that stays and the commands that delete them, 5450 first.
func TestFallbackRulesDeleteKeepsWhatA5450ThatStandsLetsOut(t *testing.T) {
	said := logged(t)
	rules := killedRules(true)
	plat, conn := killedKernel(DefaultProtocol, rules)
	conn.refuse = func(rule DumpedRule) bool { return rule.Family == FamilyIPv4 && rule.IIF == "eth7" }
	stays := func(rule Rule) bool {
		return !isSwitchRule(rule) || rule.Family == FamilyIPv4 && rule.IIF != linuxLoopback
	}
	var want [][]byte
	for _, rule := range rules {
		if stays(rule) {
			want = append(want, plat.ruleMessage(rule))
		}
	}
	plat.deleteFallbackRules()
	holdsExactly(t, conn, want)
	text := said.String()
	if n := strings.Count(text, rulesLeftLine); n != 1 || !strings.Contains(text, unix.EPERM.Error()) {
		t.Errorf("the delete warned of the rules it leaves %d times, want once with %q:\n%s", n, unix.EPERM, text)
	}
	const fix = `fix="` + openByHand + `ip -4 rule del priority 5450 protocol 155 iif eth7 unreachable && ` +
		`ip -4 rule del priority 5445 protocol 155 to 192.0.2.0/24 lookup main && ip -4 rule del priority 5445 protocol 155 to 198.51.100.0/24 lookup main"`
	if !strings.Contains(text, fix) {
		t.Errorf("the warning lacks %s:\n%s", fix, text)
	}
}

// A rule of another writer ahead of one of the switch's, which Linux would delete in its place, stays, and so does the switch's, also
// where a copy of that one stands ahead of both. Behind such a 5450 the 5445 of its family stay too. The warning gives no command for
// that family, since one would take the other writer's rule, and says so. It does not say that this opens the host, which is open already
// where a 5445 alone stays.
func TestFallbackRulesDeleteLeavesARuleAheadOfTheSwitchs(t *testing.T) {
	rules := killedRules(true)
	for _, hidden := range []Rule{
		{Family: FamilyIPv4, Priority: priorityRefused, IIF: linuxLoopback, action: actionUnreachable},
		{Family: FamilyIPv4, Priority: priorityOwnPastMesh, To: schema.MustPrefix("192.0.2.0/24"), Table: schema.TableMain},
	} {
		plat, _ := killedKernel(DefaultProtocol, nil)
		for name, body := range lookalikes(plat, hidden) {
			for where, ahead := range map[string][][]byte{"ahead of": {body}, "between two of": {plat.ruleMessage(hidden), body}} {
				t.Run(name+" "+where+" "+hidden.String(), func(t *testing.T) {
					said := logged(t)
					plat, conn := killedKernel(DefaultProtocol, rules)
					i := slices.IndexFunc(conn.held, func(held []byte) bool { return bytes.Equal(held, plat.ruleMessage(hidden)) })
					if i < 0 {
						t.Fatalf("the killed run left no %s", hidden)
					}
					conn.held = slices.Insert(conn.held, i, ahead...)
					stays := func(rule Rule) bool {
						return !isSwitchRule(rule) || rule == hidden ||
							hidden.Priority == priorityRefused && rule.Family == hidden.Family && rule.Priority == priorityOwnPastMesh
					}
					want := slices.DeleteFunc(slices.Clone(conn.held), func(held []byte) bool {
						return slices.ContainsFunc(rules, func(rule Rule) bool { return !stays(rule) && bytes.Equal(held, plat.ruleMessage(rule)) })
					})
					plat.deleteFallbackRules()
					holdsExactly(t, conn, want)
					text := said.String()
					const none = "ip rule and ip -6 rule list them and the other rules ahead of them, which a delete would take in their place"
					if strings.Count(text, rulesLeftLine) != 1 || !strings.Contains(text, errRuleAhead.Error()) || !strings.Contains(text, `fix="`+none+`"`) {
						t.Errorf("the delete logged %q, want one warning with %q and %q alone in place of a command", text, errRuleAhead, none)
					}
				})
			}
		}
	}
}

// Where another writer's rule stands ahead in IPv4 and the kernel keeps the 5450 of IPv6, the warning has the commands for IPv6 and says that
// IPv4 has none, since whoever runs them still has IPv4 closed.
func TestFallbackRulesDeleteNamesTheFamilyWithoutACommand(t *testing.T) {
	said := logged(t)
	plat, conn := killedKernel(DefaultProtocol, killedRules(true))
	refusal := Rule{Family: FamilyIPv4, Priority: priorityRefused, IIF: linuxLoopback, action: actionUnreachable}
	conn.held = slices.Insert(conn.held, 0, lookalikes(plat, refusal)["an inverted copy"])
	conn.refuse = func(rule DumpedRule) bool { return rule.Family == FamilyIPv6 }
	plat.deleteFallbackRules()
	text := said.String()
	if n := strings.Count(text, rulesLeftLine); n != 1 || !strings.Contains(text, errRuleAhead.Error()) || !strings.Contains(text, unix.EPERM.Error()) {
		t.Errorf("the delete warned of the rules it leaves %d times, want once with %q and %q:\n%s", n, errRuleAhead, unix.EPERM, text)
	}
	for _, part := range []string{
		`fix="` + openByHand + "ip -6 rule del priority 5450 protocol 155 iif lo unreachable",
		"but no command for those of family ipv4, since a delete would take another rule that stands ahead of one of them",
	} {
		if !strings.Contains(text, part) {
			t.Errorf("the warning lacks %s:\n%s", part, text)
		}
	}
	if strings.Contains(text, "ip -4 rule del ") {
		t.Errorf("the warning gives a command that takes the other writer's rule:\n%s", text)
	}
}

// Another writer's change between the listing and the first delete costs that writer none of its rules. Where the switch's rule went, its
// lookalike behind it stays and the rest of the switch's go. Where the lookalike came ahead of it, both stay, and so do the 5445 of
// their family, and the warning gives no command, since each would take the lookalike or leave a 5450 without its 5445.
func TestFallbackRulesDeleteReadsTheOrderAheadOfADelete(t *testing.T) {
	rules := killedRules(true)
	plat, _ := killedKernel(DefaultProtocol, rules)
	all, err := plat.dumpRules()
	if err != nil {
		t.Fatal(err)
	}
	first := plat.switchRules(all)[0]
	for name, moved := range map[string]bool{"the switch's rule went": false, "the lookalike came ahead": true} {
		for kind, copied := range lookalikes(plat, first) {
			t.Run(name+" beside "+kind, func(t *testing.T) {
				said := logged(t)
				plat, conn := killedKernel(DefaultProtocol, rules)
				exact := plat.ruleMessage(first)
				i := slices.IndexFunc(conn.held, func(held []byte) bool { return bytes.Equal(held, exact) })
				conn.held = slices.Insert(conn.held, i+1, copied)
				var want [][]byte
				for _, rule := range rules {
					switch {
					case rule == first && moved:
						want = append(want, copied, exact)
					case rule == first:
						want = append(want, copied)
					case !isSwitchRule(rule) || moved && rule.Family == first.Family && rule.Priority == priorityOwnPastMesh:
						want = append(want, plat.ruleMessage(rule))
					}
				}
				conn.dumped = func(dumps int) {
					switch {
					case dumps != 2:
					case moved:
						conn.held[i], conn.held[i+1] = copied, exact
					default:
						conn.held = slices.Delete(conn.held, i, i+1)
					}
				}
				plat.deleteFallbackRules()
				holdsExactly(t, conn, want)
				if left := strings.Count(said.String(), rulesLeftLine); left > 1 || (left == 1) != moved {
					t.Errorf("the delete warned %d times of rules it leaves, want once where the lookalike came ahead and never where the rule went:\n%s", left, said)
				}
				if strings.Contains(said.String(), "rule del ") {
					t.Errorf("the warning gives a command beside the lookalike:\n%s", said)
				}
			})
		}
	}
}

// A rule whose delete failed can be gone by the last listing, by another writer's hand. The warning then names it with its error and has no
// fix, since nothing is left to delete.
func TestFallbackRulesDeleteHasNoFixForARuleThatWent(t *testing.T) {
	said := logged(t)
	plat, conn := killedKernel(DefaultProtocol, []Rule{refusalOf(FamilyIPv4, linuxLoopback)})
	conn.refuse = func(DumpedRule) bool { return true }
	conn.dumped = func(dumps int) {
		// behind the first listing and the one ahead of the delete
		if dumps == 3 {
			conn.held = nil
		}
	}
	plat.deleteFallbackRules()
	if text := said.String(); conn.dumps != 3 || strings.Count(text, rulesLeftLine) != 1 || !strings.Contains(text, unix.EPERM.Error()) || strings.Contains(text, "fix=") {
		t.Errorf("behind %d listings the delete logged %q, want 3 and one warning with %q and no fix", conn.dumps, text, unix.EPERM)
	}
}

// A shell reads the name of a link in a command as the one word it is, whatever the name holds
func TestSwitchRulesCommandQuotesTheNameOfALink(t *testing.T) {
	for name, word := range map[string]string{
		"eth7": "eth7", "br-a_1.20@x": "br-a_1.20@x", "br$0": `'br$0'`, "a b": `'a b'`, "it's": `'it'\''s'`, "a;b": `'a;b'`, "`a`": "'`a`'",
	} {
		plat, _ := killedKernel(DefaultProtocol, []Rule{{Family: FamilyIPv4, Priority: priorityRefused, IIF: name, action: actionUnreachable}})
		all, err := plat.dumpRules()
		if err != nil {
			t.Fatal(err)
		}
		if fix, want := plat.deleteCommands(all, plat.switchRules(all)), "ip -4 rule del priority 5450 protocol 155 iif "+word+" unreachable"; fix != want {
			t.Errorf("for the link %q the command is %q, want %q", name, fix, want)
		}
	}
}

// A delete that cannot read the rules, at once or ahead of its first delete, takes none and says so. It says how to find them, since the
// chains are gone by then and no later line of the start tells of a rule under its own protocol, and gives no command.
func TestFallbackRulesDeleteWithTheRulesUnreadDeletesNothing(t *testing.T) {
	for _, c := range []struct {
		name      string
		dumpsLeft int
		line      string
	}{
		{"the listing fails", 0, rulesUnlistedLine},
		{"the read ahead of a delete fails", 1, rulesLeftLine},
	} {
		t.Run(c.name, func(t *testing.T) {
			said := logged(t)
			plat, conn := killedKernel(DefaultProtocol, killedRules(true))
			held := slices.Clone(conn.held)
			conn.failDump, conn.dumpsLeft = true, c.dumpsLeft
			plat.deleteFallbackRules()
			holdsExactly(t, conn, held)
			if text := said.String(); strings.Count(text, "level=WARN") != 1 || !strings.Contains(text, c.line) || strings.Contains(text, rulesGoneLine) {
				t.Errorf("the delete logged %q, want one warning, %q", text, c.line)
			}
			if strings.Contains(said.String(), "rule del ") {
				t.Errorf("the warning gives a command with the rules unread:\n%s", said)
			}
			if !strings.Contains(said.String(), `fix="`+openByHand+unlistedRules(DefaultProtocol)+`"`) {
				t.Errorf("the warning does not say how to find the rules it leaves, and that their delete opens the host:\n%s", said)
			}
		})
	}
}

// A start looks for the rules of a switch it cannot delete under one protocol, and those a run wrote under another go on refusing once the
// chains are gone. So where it finds none, the way that deletes the chains alone says under which protocol none stands.
func TestLeftSwitchNamesTheProtocolWithoutARule(t *testing.T) {
	_, conn := killedKernel(DefaultProtocol+1, killedRules(true))
	for proto, want := range map[uint8]string{
		DefaultProtocol:     "delete its chains alone, since no rule of it stands under protocol 155: " + tableForm.fix,
		DefaultProtocol + 1: "delete its rules and only then its chains, ",
	} {
		if fix := leftForm(&netlinkPlatform{table: Table{Proto: proto}, conn: conn}, proto, unix.EBUSY).fix; !strings.HasPrefix(fix, openByHand+want) {
			t.Errorf("under protocol %d the way is\n%s\nwant it to begin with\n%s", proto, fix, openByHand+want)
		}
	}
}

// Rules of the switch that stand without a chain are named one by one with the commands that delete them. A family where a command
// would take another writer's rule gets none and is named, and where neither family has one the fix says why, and not that it opens the host.
func TestSwitchRulesAloneAreNamedWithTheirDeletes(t *testing.T) {
	plat, _ := killedKernel(DefaultProtocol, killedRules(false))
	if alone, err := plat.rulesAlone(); alone != nil || err != nil {
		t.Errorf("without a rule of the switch's the answer is %v, %v, want none", alone, err)
	}
	const (
		inIPv4 = "ip -4 rule del priority 5450 protocol 155 iif lo unreachable"
		inIPv6 = "ip -6 rule del priority 5450 protocol 155 iif lo unreachable"
		none   = "which a delete would take in their place"
		hidden = "but no command for those of family ipv4, since a delete would take another rule that stands ahead of one of them"
	)
	rules := killedRules(true)
	for _, c := range []struct {
		name  string
		ahead []Family
		// copied has a copy of the switch's rule stand ahead of the other writer's
		copied bool
		// has and lacks are parts of the fix
		has, lacks []string
	}{
		{name: "none ahead", has: []string{openByHand, inIPv4, inIPv6}, lacks: []string{none, "no command"}},
		{name: "one ahead in IPv4", ahead: []Family{FamilyIPv4}, has: []string{openByHand, inIPv6, hidden}, lacks: []string{"ip -4", none}},
		{name: "one between two copies in IPv4", ahead: []Family{FamilyIPv4}, copied: true, has: []string{openByHand, inIPv6, hidden}, lacks: []string{"ip -4", none}},
		{name: "one ahead in both families", ahead: []Family{FamilyIPv4, FamilyIPv6}, has: []string{none}, lacks: []string{openByHand, "rule del", "no command"}},
	} {
		plat, conn := killedKernel(DefaultProtocol, rules)
		for _, family := range c.ahead {
			refusal := Rule{Family: family, Priority: priorityRefused, IIF: linuxLoopback, action: actionUnreachable}
			conn.held = slices.Insert(conn.held, 0, lookalikes(plat, refusal)["a copy with a tos"])
			if c.copied {
				conn.held = slices.Insert(conn.held, 0, plat.ruleMessage(refusal))
			}
		}
		alone, err := plat.rulesAlone()
		if alone == nil || err != nil {
			t.Fatalf("%s: the answer is %v, %v, want the rules named", c.name, alone, err)
		}
		for _, rule := range switchRulesOf(rules) {
			if !strings.Contains(alone.why, rule.String()) {
				t.Errorf("%s: %q does not name %s", c.name, alone.why, rule)
			}
		}
		for _, part := range c.has {
			if !strings.Contains(alone.fix, part) {
				t.Errorf("%s: the fix %q lacks %q", c.name, alone.fix, part)
			}
		}
		for _, part := range c.lacks {
			if strings.Contains(alone.fix, part) {
				t.Errorf("%s: the fix %q holds %q", c.name, alone.fix, part)
			}
		}
	}
}

// On a real kernel a start that takes a marked switch away deletes its chains and its rules and leaves the rest of the killed run's, in
// the order they stood. Behind an inverted copy of the IPv6 5450 of the host's own traffic that rule and the 5445 of its family stay,
// and the copy does too.
func TestNetlinkFallbackDeleteTakesTheSwitchsRulesAlone(t *testing.T) {
	plat := rootRulePlatform(t, "ranetleft0")
	// without NLM_F_EXCL, since the kernel's check for a rule that is there compares no invert flag
	add := func(rule Rule) {
		t.Helper()
		if _, err := plat.conn.execute(unix.RTM_NEWRULE, unix.NLM_F_CREATE|unix.NLM_F_ACK, plat.ruleMessage(rule)); err != nil {
			t.Fatalf("add %s: %v", rule, err)
		}
	}
	hidden := loRefusals()[1]
	inverted := hidden
	inverted.invert = true
	add(inverted)
	for _, rule := range killedRules(true) {
		add(rule)
	}
	reader := switchReader(t)
	writeLastLines(t, reader, fallbackDrop)
	want := slices.DeleteFunc(rulesNow(t), func(held DumpedRule) bool {
		rule, ok := plat.ownedRule(held)
		return ok && isSwitchRule(rule) && rule != hidden && (rule.Family == FamilyIPv4 || rule.Priority == priorityRefused)
	})
	said := logged(t)
	DeleteFallback(openSwitch(t), DefaultProtocol, nil)
	if chains, lock := switchStands(t, reader); chains != 0 || !lock.Owned {
		t.Errorf("the start left %d of the switch's chains and the lock %+v, want none and the lock held to its end", chains, lock)
	}
	if got := rulesNow(t); !slices.Equal(got, want) {
		t.Errorf("the kernel holds %+v after the delete, want %+v", got, want)
	}
	if text := said.String(); strings.Count(text, rulesGoneLine) != 1 || strings.Count(text, rulesLeftLine) != 1 {
		t.Errorf("the delete logged %q, want one line on the rules that went and one on those left", text)
	}
}

// Behind chains an older version may still manage, and with no chain at all, a start that takes a switch away leaves each of the
// switch's rules. It warns once and takes no lock. Without a chain the warning gives the commands that delete the rules.
func TestNetlinkFallbackDeleteLeavesTheRulesWithoutTheMark(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	for _, c := range []struct {
		name   string
		chains bool
		fix    string
	}{
		{name: "an older version's chains", chains: true, fix: tableForm.fix},
		{name: "no chain", fix: "ip -4 rule del priority 5450 protocol 155 iif lo unreachable"},
	} {
		t.Run(c.name, func(t *testing.T) {
			netnstest.EnterEmpty(t)
			conn, err := dialNetlink()
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = conn.Close() })
			plat := &netlinkPlatform{table: Table{Proto: DefaultProtocol}, conn: conn}
			for _, rule := range switchRulesOf(killedRules(true)) {
				if err := plat.AddRule(rule); err != nil {
					t.Fatal(err)
				}
			}
			said, reader, o := logged(t), switchReader(t), openSwitch(t)
			stood := 0
			if c.chains {
				writeLastLines(t, reader, unmarkedDrop)
				stood = len(fallbackChains)
			}
			want := rulesNow(t)
			for range 2 {
				DeleteFallback(o, DefaultProtocol, nil)
			}
			if got := rulesNow(t); !slices.Equal(got, want) {
				t.Errorf("the kernel holds %+v after the start, want %+v", got, want)
			}
			if chains, lock := switchStands(t, reader); chains != stood || lock.Held {
				t.Errorf("the start left %d of the switch's chains and the lock %+v, want %d and no lock", chains, lock, stood)
			}
			if n := strings.Count(said.String(), leavingAlone); n != 1 || !strings.Contains(said.String(), c.fix) {
				t.Errorf("the start warned %d times, want once with %q:\n%s", n, c.fix, said)
			}
		})
	}
}
