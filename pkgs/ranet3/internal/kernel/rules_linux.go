// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"encoding/binary"
	"errors"
	"fmt"
	"slices"

	"golang.org/x/sys/unix"
	"ranet3.com/pkgs/ranet3/internal/netlink"
	"ranet3.com/pkgs/ranet3/schema"
)

// This file is the linux realization of policy routing, a linux facility with
// no equivalent on the other platforms this tree builds for, which is why it
// is an optional half of the platform rather than methods every backend has to
// stub. See ruler in kernel.go for what the other platforms do instead.
//
// Ownership is the same as routes': every rule this file writes carries
// FRA_PROTOCOL set to the reconciler's protocol, a dump keeps only those, and
// a delete carries the protocol too so the kernel refuses a mismatch as well.
// FRA_PROTOCOL has been in the kernel since 4.17 and systemd-networkd sets it
// to RTPROT_STATIC on the rules it installs, so networkd's rules and this
// reconciler's stay apart.

// af is one rule's family as this backend writes it into the header. It lives
// with the netlink encoder rather than beside the Family type, because a
// family is a word everywhere else in this tree and a number only here.
func (f Family) af() uint8 {
	if f == FamilyIPv4 {
		return unix.AF_INET
	}
	return unix.AF_INET6
}

// sizeofFibRuleHdr is struct fib_rule_hdr, which has the same shape as rtmsg:
// family, dst_len, src_len, tos, table, res1, res2, action, then a 32-bit
// flags field. x/sys/unix exports no type for it, so the twelve bytes are
// written by hand, as routeMessage writes rtmsg.
const sizeofFibRuleHdr = 12

// frAction is the FR_ACT a rule of this action carries.
func (a ruleAction) frAction() uint8 {
	switch a {
	case actionGoto:
		return unix.FR_ACT_GOTO
	case actionNop:
		return unix.FR_ACT_NOP
	case actionUnreachable:
		return unix.FR_ACT_UNREACHABLE
	}
	return unix.FR_ACT_TO_TBL
}

// ruleMessage is the body of an RTM_NEWRULE or RTM_DELRULE for one rule. It
// carries every selector the rule holds, since a delete compares the mark and
// the suppress length only where it carries them, the mask wherever it carries
// a mark, and otherwise takes the first rule its other selectors match.
//
// The table goes in FRA_TABLE rather than in the one-byte header field, and
// the header field stays RT_TABLE_UNSPEC, which is how a table number above
// 255 reaches the kernel at all. routeMessage carries the table in RTA_TABLE
// the same way, and in the header byte as well for one up to 255. Only a
// lookup names a table.
func (p *netlinkPlatform) ruleMessage(rule Rule) []byte {
	body := make([]byte, sizeofFibRuleHdr)
	body[0] = rule.Family.af()
	if rule.To.IsValid() {
		body[1] = uint8(rule.To.Bits())
	}
	if rule.From.IsValid() {
		body[2] = uint8(rule.From.Bits())
	}
	// body[4] is the legacy table field, left at RT_TABLE_UNSPEC.
	body[7] = rule.action.frAction()
	if rule.invert {
		binary.NativeEndian.PutUint32(body[8:], unix.FIB_RULE_INVERT)
	}
	body = netlink.PutAttrU32(body, unix.FRA_PRIORITY, rule.Priority)
	switch rule.action {
	case actionLookup:
		body = netlink.PutAttrU32(body, unix.FRA_TABLE, uint32(rule.Table))
	case actionGoto:
		body = netlink.PutAttrU32(body, unix.FRA_GOTO, rule.target)
	}
	if bits, ok := rule.suppress.Bits(); ok {
		body = netlink.PutAttrU32(body, unix.FRA_SUPPRESS_PREFIXLEN, uint32(bits))
	}
	body = netlink.PutAttr(body, unix.FRA_PROTOCOL, []byte{p.table.Proto})
	if rule.To.IsValid() {
		body = netlink.PutAttr(body, unix.FRA_DST, netlink.AddressBytes(rule.To.Addr()))
	}
	if rule.From.IsValid() {
		body = netlink.PutAttr(body, unix.FRA_SRC, netlink.AddressBytes(rule.From.Addr()))
	}
	if rule.FWMark != 0 || rule.FWMask != 0 {
		body = netlink.PutAttrU32(body, unix.FRA_FWMARK, rule.FWMark)
		if rule.FWMask != 0 {
			body = netlink.PutAttrU32(body, unix.FRA_FWMASK, rule.FWMask)
		}
	}
	if rule.IIF != "" {
		body = netlink.PutAttrString(body, unix.FRA_IIFNAME, rule.IIF)
	}
	if rule.oif != "" {
		body = netlink.PutAttrString(body, unix.FRA_OIFNAME, rule.oif)
	}
	if rule.l3mdev {
		body = netlink.PutAttr(body, unix.FRA_L3MDEV, []byte{1})
	}
	if rule.flow.Proto != 0 {
		body = netlink.PutAttr(body, unix.FRA_IP_PROTO, []byte{rule.flow.Proto})
	}
	if rule.flow.Sport != (Ports{}) {
		body = netlink.PutAttr(body, unix.FRA_SPORT_RANGE, portBytes(rule.flow.Sport))
	}
	if rule.flow.Dport != (Ports{}) {
		body = netlink.PutAttr(body, unix.FRA_DPORT_RANGE, portBytes(rule.flow.Dport))
	}
	return body
}

// Rules dumps every policy rule and keeps the ones carrying this reconciler's
// protocol. A rule with no FRA_PROTOCOL, which the kernel's own three built-in
// rules give back, is somebody else's by definition: this file never writes
// one without it. The kill switch's rules it leaves out unless this process
// manages the switch, since under one protocol they can be another instance's,
// which neither a pass nor a stop of this one may take away.
func (p *netlinkPlatform) Rules() ([]Rule, error) {
	body := make([]byte, sizeofFibRuleHdr)
	body[0] = unix.AF_UNSPEC
	replies, err := p.conn.execute(unix.RTM_GETRULE, unix.NLM_F_DUMP, body)
	if err != nil {
		return nil, fmt.Errorf("kernel: dump rules: %w", err)
	}
	decoded, err := decodeRuleDump(replies)
	if err != nil {
		return nil, err
	}
	manages := p.switched.manages()
	var out []Rule
	for _, held := range decoded {
		if rule, ok := p.ownedRule(held); ok {
			if !manages && isSwitchRule(rule) {
				continue
			}
			// Reserved sourced priorities are never ordinary rules, even
			// after key removal: the ordinary decoder cannot distinguish
			// their foreign unread-selector lookalikes for safe deletion.
			if rule.Family == FamilyIPv6 && sourcedPriority(rule.Priority) {
				continue
			}
			out = append(out, rule)
		}
	}
	return out, nil
}

// SourcedRules reads every protocol through the reconciler's socket. A
// protocol-155 lookalike with a selector our rules cannot encode must remain
// visible: the ordinary protocol-filtered reader cannot establish its owner.
func (p *netlinkPlatform) SourcedRules() ([]DumpedRule, error) {
	body := make([]byte, sizeofFibRuleHdr)
	body[0] = unix.AF_UNSPEC
	replies, err := p.conn.execute(unix.RTM_GETRULE, unix.NLM_F_DUMP, body)
	if err != nil {
		return nil, fmt.Errorf("kernel: dump sourced rules: %w", err)
	}
	out, err := decodeRuleDump(replies)
	if err != nil {
		return nil, err
	}
	p.rememberSourcedPeers(out)
	return out, nil
}

// decodeRule reads one dumped rule through the dump's decoder, and reports
// false for anything this reconciler does not own or could not have written.
// Everything it accepts has to compare equal to the rule it came from, or
// each pass deletes the rule and installs it again, and a rule of ours it
// drops is never withdrawn.
func (p *netlinkPlatform) decodeRule(message netlink.Message) (Rule, bool) {
	held, ok := decodeDumpedRule(message)
	if !ok {
		return Rule{}, false
	}
	return p.ownedRule(held)
}

func (p *netlinkPlatform) ownedRule(held DumpedRule) (Rule, bool) {
	// a rule with a selector this file cannot write is never ours
	// an add naming no tos or dscp matches one holding either, and a delete matches one holding any
	if held.Protocol != p.table.Proto || held.Priority == 0 {
		return Rule{}, false
	}
	if held.Unread != 0 && (held.Unread != held.Flow.selectors() || !flowPriority(held.Priority)) {
		return Rule{}, false
	}
	rule := Rule{
		Family: held.Family, To: schema.PrefixFrom(held.To), From: schema.PrefixFrom(held.From),
		FWMark: held.FWMark, FWMask: held.FWMask, IIF: held.IIF, Priority: held.Priority, suppress: held.Suppress,
		invert: held.Invert, oif: held.OIF, l3mdev: held.L3mdev, flow: held.Flow,
	}
	// Only the actions this file writes, each in the shape it writes it. A
	// rule that blackholes or prohibits is not one of ours however it is
	// marked, and deleting it on the strength of a protocol byte alone would be
	// taking somebody's word for what it does. The kernel dumps FRA_TABLE 0 for
	// a goto, a nop and an unreachable.
	switch {
	case held.Action == actionLookup.String() && held.Table != 0 && held.Goto == 0:
		rule.action, rule.Table = actionLookup, schema.TableID(held.Table)
	case held.Action == actionGoto.String() && held.Table == 0 && held.Goto > held.Priority:
		rule.action, rule.target = actionGoto, held.Goto
	case held.Action == actionNop.String() && held.Table == 0 && held.Goto == 0:
		rule.action = actionNop
	case held.Action == actionUnreachable.String() && held.Table == 0 && held.Goto == 0:
		rule.action = actionUnreachable
	default:
		return Rule{}, false
	}
	// A mask the kernel reports as all ones on a marked rule is the exact
	// match an absent FRA_FWMASK asks for, so the two spellings compare equal
	// rather than making every pass delete and reinstall the same rule.
	if rule.FWMark != 0 && rule.FWMask == ^uint32(0) {
		rule.FWMask = 0
	}
	return rule, true
}

// flowPriority reports a priority at which the reconciler writes rules that select by a Flow. At any other one a rule that does is
// another writer's, whatever protocol it carries.
func flowPriority(priority uint32) bool {
	switch priority {
	case priorityCapturedPast, priorityCapturedOwn, priorityCapturedUnsourced, priorityHostPastMesh, priorityOwn, priorityCatchAll:
		return true
	}
	return false
}

func (p *netlinkPlatform) AddRule(rule Rule) error {
	_, err := p.conn.execute(unix.RTM_NEWRULE,
		unix.NLM_F_CREATE|unix.NLM_F_EXCL|unix.NLM_F_ACK, p.ruleMessage(rule))
	// EEXIST says only that a rule stands which the kernel matches with this one
	// rule_exists compares a prefix or a tos only where the add names one
	// so a rule with a further selector refuses a broader add too
	// the add is done only where a dump shows the rule itself
	if errors.Is(err, unix.EEXIST) {
		held, dumpErr := p.holdsRule(rule)
		if dumpErr != nil {
			return fmt.Errorf("kernel: add rule %s: %w, and whether it stands is not known: %w", rule, err, dumpErr)
		}
		if !held {
			return fmt.Errorf("kernel: add rule %s: %w, and the rules dumped after it lack it", rule, err)
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("kernel: add rule %s: %w", rule, err)
	}
	return nil
}

// holdsRule reports whether a dump of every rule shows rule as this file writes it
// the dump holds the sourced priorities Rules leaves out
func (p *netlinkPlatform) holdsRule(rule Rule) (bool, error) {
	decoded, err := p.dumpRules()
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(decoded, func(held DumpedRule) bool {
		owned, ok := p.ownedRule(held)
		return ok && owned == rule
	}), nil
}

// dumpRules reads every rule of every protocol in the order Linux matches them
func (p *netlinkPlatform) dumpRules() ([]DumpedRule, error) {
	body := make([]byte, sizeofFibRuleHdr)
	body[0] = unix.AF_UNSPEC
	replies, err := p.conn.execute(unix.RTM_GETRULE, unix.NLM_F_DUMP, body)
	if err != nil {
		return nil, fmt.Errorf("kernel: dump rules: %w", err)
	}
	return decodeRuleDump(replies)
}

// errRulesUnread is a rule delete's refusal where the rules ahead of the rule could not be read
var errRulesUnread = errors.New("the rules ahead of it could not be read")

// DelRule deletes rule once a dump shows no foreign rule its delete matches ahead of it, and, while this process does not manage the kill
// switch, none of a switch's anywhere (shadowed)
// Linux deletes the first rule a delete matches, so that rule would go in place of this one
// Linux names no rule by identity, so one that comes ahead of rule past the dump can still go in its place, and so can one behind it where
// rule itself goes past the dump
// where no dump reads it deletes nothing and returns errRulesUnread
func (p *netlinkPlatform) DelRule(rule Rule) error {
	all, err := p.dumpRules()
	if err != nil {
		return fmt.Errorf("kernel: delete rule %s: %w: %w", rule, errRulesUnread, err)
	}
	if p.shadowed(all, rule) {
		return fmt.Errorf("kernel: delete rule %s: the delete matches a foreign rule ahead of it, or one of a kill switch this process does not manage", rule)
	}
	return p.sendRuleDelete(rule)
}

// sendRuleDelete has Linux delete the first rule a delete of rule matches, which the caller has read a dump for
func (p *netlinkPlatform) sendRuleDelete(rule Rule) error {
	_, err := p.conn.execute(unix.RTM_DELRULE, unix.NLM_F_ACK, p.ruleMessage(rule))
	if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ESRCH) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("kernel: delete rule %s: %w", rule, err)
	}
	return nil
}

// shadowed reports whether a foreign rule a delete of rule matches comes ahead of rule in all
// while this process does not manage the kill switch, a rule of the switch counts behind rule too, since it goes where the process that
// manages it deletes rule first
// a rule of ours a delete matches is left to the caller, as prune rereads after each delete
func (p *netlinkPlatform) shadowed(all []DumpedRule, rule Rule) bool {
	deleted, manages, passed := rule.dumped(p.table.Proto), p.switched.manages(), false
	for _, held := range all {
		owned, ours := p.ownedRule(held)
		if (!ours && !passed || ours && !manages && isSwitchRule(owned)) && deleteMatches(held, deleted) {
			return true
		}
		passed = passed || held == deleted
	}
	return false
}

// deleteMatches reports whether Linux takes held for a delete written as del
// rule_find compares a selector only where the delete names it
func deleteMatches(held, del DumpedRule) bool {
	return held.Family == del.Family && held.Priority == del.Priority && held.Protocol == del.Protocol && held.Action == del.Action &&
		(del.Table == 0 || held.Table == del.Table) &&
		(!del.To.IsValid() || held.To == del.To) && (!del.From.IsValid() || held.From == del.From) &&
		(del.IIF == "" || held.IIF == del.IIF) && (del.OIF == "" || held.OIF == del.OIF) &&
		(del.FWMark == 0 || held.FWMark == del.FWMark) && (del.FWMask == 0 || held.FWMask == del.FWMask) &&
		(del.Flow.Proto == 0 || held.Flow.Proto == del.Flow.Proto) &&
		(del.Flow.Sport == Ports{} || held.Flow.Sport == del.Flow.Sport) && (del.Flow.Dport == Ports{} || held.Flow.Dport == del.Flow.Dport) &&
		(!del.Suppress.set || held.Suppress == del.Suppress) && (!del.L3mdev || held.L3mdev)
}
