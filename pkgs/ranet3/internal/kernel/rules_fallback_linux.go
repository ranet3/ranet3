// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
)

// errRuleAhead is the refusal to delete a rule whose delete would take another
// rule in its place
var errRuleAhead = errors.New("a delete of it takes another rule that stands ahead of it")

// switchRules is the switch's rules of p's protocol among all, whoever wrote
// them, in the order they are deleted in, each family's 5450 first
func (p *netlinkPlatform) switchRules(all []DumpedRule) []Rule {
	var ours []Rule
	for _, held := range all {
		if rule, ok := p.ownedRule(held); ok && isSwitchRule(rule) {
			ours = append(ours, rule)
		}
	}
	return withdrawOrder(ours)
}

// ruleAhead is whether a delete of rule, which all lists, or of a further copy
// of it takes another rule, one that stands ahead of any copy. That is an
// inverted copy or one with an output device too, which DelRule takes for the
// reconciler's own.
func (p *netlinkPlatform) ruleAhead(all []DumpedRule, rule Rule) bool {
	deleted, ahead := rule.dumped(p.table.Proto), false
	for _, held := range all {
		if held == deleted && ahead {
			return true
		}
		ahead = ahead || held != deleted && deleteMatches(held, deleted)
	}
	return false
}

// rulesAlone is why this process leaves the switch's rules of p's protocol
// where they stand without a chain, which alone says who wrote them, nil where
// no such rule stands
func (p *netlinkPlatform) rulesAlone() (*switchConflict, error) {
	rules, fix, err := p.standingSwitchRules()
	if err != nil || rules == "" {
		return nil, err
	}
	return &switchConflict{
		why: "policy rules of a kill switch stand without its chains, " + rules + ", so which instance wrote them is not known",
		fix: opensWith(fix),
	}, nil
}

// standingSwitchRules names the switch's rules of p's protocol, and gives the
// commands that delete them. It names the family where a command would take
// another rule in their place, and where that is each family with a rule of the
// switch, gives the commands that list them.
func (p *netlinkPlatform) standingSwitchRules() (rules, fix string, err error) {
	all, err := p.dumpRules()
	if err != nil {
		return "", "", err
	}
	ours := p.switchRules(all)
	if len(ours) == 0 {
		return "", "", nil
	}
	if fix = p.deleteCommands(all, ours); fix == "" {
		return ruleNames(ours), listRules, nil
	}
	for _, family := range []Family{FamilyIPv4, FamilyIPv6} {
		of := slices.DeleteFunc(slices.Clone(ours), func(rule Rule) bool { return rule.Family != family })
		if len(of) != 0 && p.deleteCommands(all, of) == "" {
			fix += fmt.Sprintf(", but no command for those of family %s, since a delete would take another rule that stands ahead of one of them", family)
		}
	}
	return ruleNames(ours), fix, nil
}

// deleteSwitchRule deletes rule, one of the switch's, where a dump of its own
// shows that the delete takes rule itself (ruleAhead), and nothing for one that
// is gone by then. As at DelRule, a rule behind it that the delete matches can
// still go in its place where it goes past that dump.
func (p *netlinkPlatform) deleteSwitchRule(rule Rule) error {
	all, err := p.dumpRules()
	switch {
	case err != nil:
		return fmt.Errorf("kernel: delete rule %s: %w: %w", rule, errRulesUnread, err)
	case !slices.Contains(all, rule.dumped(p.table.Proto)):
		return nil
	case p.ruleAhead(all, rule):
		return fmt.Errorf("kernel: delete rule %s: %w", rule, errRuleAhead)
	}
	return p.sendRuleDelete(rule)
}

// deleteFallbackRules deletes the switch's rules of p's protocol, each family's
// 5450 first, for a start that has deleted the marked chains they stood behind,
// still manages the switch and may run no pass. It leaves every other rule.
// Where a 5450 stays, its family's 5445 stay too, since without them it would
// also refuse this node's own prefixes and the carve-outs. It warns of each of
// the switch's rules it leaves, with the ways to delete what then stands
// (standingSwitchRules). Where they do not list, it says how to find them, since
// the start takes one it finds later under p's protocol as told of
// (refusalsUnder).
func (p *netlinkPlatform) deleteFallbackRules() {
	all, err := p.dumpRules()
	if err != nil {
		warnFallbackRulesUnlisted(err, p.table.Proto)
		return
	}
	var gone, left []Rule
	var errs []error
	refused := map[Family]bool{}
	for _, rule := range p.switchRules(all) {
		if rule.Priority == priorityOwnPastMesh && refused[rule.Family] {
			left = append(left, rule)
			continue
		}
		err := p.deleteSwitchRule(rule)
		if err == nil {
			gone = append(gone, rule)
			continue
		}
		left, errs = append(left, rule), append(errs, err)
		refused[rule.Family] = refused[rule.Family] || rule.Priority == priorityRefused
	}
	if len(gone) > 0 {
		slog.Info("kernel deleted the rules of a kill switch an earlier instance left", "protocol", p.table.Proto, "rules", ruleNames(gone))
	}
	if len(left) == 0 {
		return
	}
	// by a listing of its own, since another writer can have changed the rules behind the first
	_, fix, err := p.standingSwitchRules()
	if err != nil {
		errs, fix = append(errs, err), unlistedRules(p.table.Proto)
	}
	attrs := []any{"protocol", p.table.Proto, "rules", ruleNames(left), "err", errors.Join(errs...)}
	if fix != "" {
		attrs = append(attrs, "fix", opensWith(fix))
	}
	slog.Warn("kernel could not delete every rule of a kill switch an earlier instance left, and a 5450 that stands can go on refusing the host's traffic", attrs...)
}

// warnFallbackRulesUnlisted says how to find the switch's rules of protocol proto too, since once the chains are gone no later line tells of
// each of them
func warnFallbackRulesUnlisted(err error, proto uint8) {
	slog.Warn("kernel could not list the policy rules to find those of a kill switch an earlier instance may have left", "err", err, "fix", openByHand+unlistedRules(proto))
}

// deleteCommands gives the commands that delete rules, the switch's rules that
// all lists of one family or of both, in their order. It gives none for a family
// where another rule of all stands ahead of one of them, since a command there
// would take that rule or leave a 5450 without its 5445.
func (p *netlinkPlatform) deleteCommands(all []DumpedRule, rules []Rule) string {
	hidden := map[Family]bool{}
	for _, rule := range rules {
		hidden[rule.Family] = hidden[rule.Family] || p.ruleAhead(all, rule)
	}
	var commands []string
	for _, rule := range rules {
		if hidden[rule.Family] {
			continue
		}
		version, selector := "4", "to "+rule.To.String()+" lookup main"
		if rule.Family == FamilyIPv6 {
			version = "6"
		}
		if rule.Priority == priorityRefused {
			selector = "iif " + shellWord(rule.IIF) + " unreachable"
		}
		commands = append(commands, fmt.Sprintf("ip -%s rule del priority %d protocol %d %s", version, rule.Priority, p.table.Proto, selector))
	}
	return strings.Join(commands, " && ")
}

// shellWord is text as one word of a shell's command, in quotes where it holds
// a character that a shell may read as its own
func shellWord(text string) string {
	const plain = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._@"
	if strings.Trim(text, plain) == "" {
		return text
	}
	return "'" + strings.ReplaceAll(text, "'", `'\''`) + "'"
}
