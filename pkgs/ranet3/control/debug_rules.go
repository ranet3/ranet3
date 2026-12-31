// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package control

import (
	"cmp"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"time"

	"ranet3.com/pkgs/ranet3/schema"
)

// PathDebugRules is the host's policy rules beside the ones the reconciler
// derives, and the antispoof filter's chains and sets with their counters
const PathDebugRules = PathDebug + "rules"

func init() {
	debugRead(PathDebugRules, "rules", RulesSource.DebugRules)
}

// RulesSource is a Source that reads the host's policy rules and the antispoof filter
type RulesSource interface {
	DebugRules() RulesInfo
}

// RulesInfo is every policy rule the kernel holds, the rules the reconciler
// derives that it does not, and the antispoof filter's chains and sets
type RulesInfo struct {
	Policy []PolicyRule `json:"policy"`
	// PolicyErr says why Policy is empty: a platform with no policy rules, or
	// a dump that failed
	PolicyErr string       `json:"policy_err,omitempty"`
	Missing   []PolicyRule `json:"missing"`
	// Lookups is every lookup the reconciler's last pass whose batch answered
	// asked to find another program's rule ahead of the mesh's, and on darwin
	// the route the underlay's selection takes toward each live endpoint
	Lookups []RuleLookup `json:"lookups,omitempty"`
	// Steered is mode 3's two defaults in the reconciler's table, absent
	// outside mode 3
	Steered *SteeredDefaults `json:"steered,omitempty"`
	// Border is absent where no antispoof filter runs and no overlay is
	// written, and every Linux node runs one for its entry chain
	Border *BorderTable `json:"antispoof,omitempty"`
	// Fallback is absent on a node whose cap.exit asks for no fallback = "none"
	Fallback *FallbackTable `json:"fallback,omitempty"`
}

// FallbackTable is the kill switch as a debug read finds it now, beside the
// state the reconciler's last pass gave it: its chains in the table inet ranet3
// with their hook and priority on Linux, and the rejects on lo0 on macOS, which
// have neither
type FallbackTable struct {
	Where    string `json:"where"`
	Hook     string `json:"hook,omitempty"`
	Priority int    `json:"priority,omitempty"`
	State    string `json:"state"`
	Reason   string `json:"reason,omitempty"`
	// Held is whether the kernel holds either of its chains, or any reject, at all
	Held  bool                `json:"held"`
	Rules []FallbackTableRule `json:"rules"`
	Sets  []FallbackTableSet  `json:"sets"`
	Err   string              `json:"err,omitempty"`
}

// FallbackTableRule is one line of a chain, or one reject, as the kernel
// holds it, with what it counted where it counts, which a reject does not
type FallbackTableRule struct {
	Chain   string `json:"chain,omitempty"`
	Spec    string `json:"spec"`
	Packets uint64 `json:"packets"`
	Bytes   uint64 `json:"bytes"`
}

// FallbackTableSet is one named set of the switch as kernel.FallbackDebugSet
// reads it back
type FallbackTableSet struct {
	Name     string   `json:"name"`
	Elements []string `json:"elements"`
}

// SteeredDefaults is mode 3's two defaults in Table, each installed or not, and
// the path's state that decides them
type SteeredDefaults struct {
	Table   uint32           `json:"table"`
	State   string           `json:"state"`
	Down    string           `json:"down,omitempty"`
	Verdict string           `json:"verdict,omitempty"`
	Routes  []SteeredDefault `json:"routes"`
}

// SteeredDefault is one family's steered default and whether the last pass left it installed
type SteeredDefault struct {
	Family    string       `json:"family"`
	To        netip.Prefix `json:"to"`
	Installed bool         `json:"installed"`
}

// RuleLookup is one lookup of the reconciler: unmarked, of Address inside the
// overlay hold Prefix, or of the underlay, under its mark toward the peer
// endpoint Address from Source out of Interface, each absent where a live
// session's send carries none. Taken is an overlay lookup answered outside the
// tun and its hold, or the underlay's answered through the tun. Source and
// Interface are linux's lookups'. On darwin an underlay row is the interface a
// live session's datagrams to Address name, or the interface of the pin they
// carry, in Answer, its Source and Interface empty, Prefix the route the
// selection matched, absent for a pin, and never taken
type RuleLookup struct {
	Lookup    string       `json:"lookup"`
	Family    string       `json:"family"`
	Prefix    netip.Prefix `json:"prefix,omitzero"`
	Address   netip.Addr   `json:"address"`
	Source    netip.Addr   `json:"source,omitzero"`
	Interface string       `json:"interface,omitempty"`
	Answer    string       `json:"answer"`
	Taken     bool         `json:"taken"`
}

// PolicyRule is one policy rule, as the kernel holds it or as the reconciler
// derives it
type PolicyRule struct {
	Family   string       `json:"family"`
	Priority uint32       `json:"priority"`
	To       netip.Prefix `json:"to,omitzero"`
	From     netip.Prefix `json:"from,omitzero"`
	IIF      string       `json:"iif,omitempty"`
	OIF      string       `json:"oif,omitempty"`
	FWMark   uint32       `json:"fwmark,omitempty"`
	FWMask   uint32       `json:"fwmask,omitempty"`
	L3mdev   bool         `json:"l3mdev,omitempty"`
	Flow     PolicyFlow   `json:"flow,omitzero"`
	// Unread names each selector the rule carries that no lookup is judged by,
	// those of Flow among them, as `ip rule` spells it
	Unread []string `json:"unread,omitempty"`
	// Invert is a rule taking every packet its selectors do not
	Invert bool   `json:"invert,omitempty"`
	Action string `json:"action"`
	// Table is the table a lookup reads, as the kernel holds it whatever the
	// action, absent where it holds none
	Table uint32 `json:"table,omitempty"`
	// Goto is the priority a goto jumps to, absent for any other action
	Goto uint32 `json:"goto,omitempty"`
	// Suppress is the suppress length the kernel stores with the rule, which only a lookup reads, absent where it stores none
	Suppress *int  `json:"suppress_prefixlength,omitempty"`
	Protocol uint8 `json:"protocol"`
	// Owned is a rule carrying the reconciler's protocol, the default one on a
	// node with no cap.table, and Wanted one the reconciler derives
	Owned  bool `json:"owned"`
	Wanted bool `json:"wanted"`
}

// PolicyFlow is the protocol and the ranges of source and destination ports a
// rule selects by, each as `ip rule` spells its value, and empty where the rule
// names none
type PolicyFlow struct {
	Proto string `json:"proto,omitempty"`
	Sport string `json:"sport,omitempty"`
	Dport string `json:"dport,omitempty"`
}

// BorderTable is the antispoof filter as a debug read finds it: its chains and
// its sets
type BorderTable struct {
	Where string `json:"where,omitempty"`
	// UnenforcedOn names the platform where overlay is written and no filter
	// runs, empty wherever one does
	UnenforcedOn string `json:"unenforced_on,omitempty"`
	// PF is the last pass's reading of pf beside the anchor, and Enablers
	// every reference pf lists now, where the filter runs on pf
	PF       *BorderPF       `json:"pf,omitempty"`
	Enablers []BorderEnabler `json:"enablers,omitempty"`
	// ReadAt dates the last published pass statistics. ReadAgo is their
	// age at the time of the answer. A pass can fail before reading the host.
	ReadAt  time.Time `json:"read_at,omitzero"`
	ReadAgo Duration  `json:"read_ago"`
	Ready   bool      `json:"ready"`
	Unready string    `json:"unready,omitempty"`
	// Toward lists the additional overlays the filter was asked to keep
	// its none sets inside. The request can precede the pass that checks it.
	// Ready and Unready can change before that pass publishes statistics.
	// Sets lists the elements requested by the pass dated by ReadAt.
	Toward [][]netip.Prefix `json:"toward,omitempty"`
	Chains []BorderChain    `json:"chains"`
	Sets   []BorderSet      `json:"sets"`
	Err    string           `json:"err,omitempty"`
}

// BorderEnabler is one reference pf lists, by the process that took it. pf
// lists each with its token, which the daemon leaves out of this type as it
// builds it. This daemon's own reference carries its token in BorderPF.
type BorderEnabler struct {
	PID  int    `json:"pid"`
	Name string `json:"name"`
}

// BorderChain is one chain of the filter, its hook, its priority where the
// backend orders chains by one, and its rules. One with no name holds the
// rules the filter's own chains, or its pf anchor, hold that it does not ask
// for.
type BorderChain struct {
	Name     string            `json:"name,omitempty"`
	Hook     string            `json:"hook,omitempty"`
	Priority *int              `json:"priority,omitempty"`
	Rules    []BorderChainRule `json:"rules"`
}

// BorderSet is one set of the filter, by the word its backend calls a set by,
// set for nftables and table for pf, and its elements as the last pass asked
// for them, each written as nft prints it, one address bare, a prefix or a
// first and last address
type BorderSet struct {
	Kind     string   `json:"kind"`
	Name     string   `json:"name"`
	Elements []string `json:"elements"`
}

// BorderChainRule is one rule of a chain: the ones the configuration asks
// for in order, with their counters read now
type BorderChainRule struct {
	Spec    string `json:"spec"`
	Verdict string `json:"verdict"`
	Reason  string `json:"reason,omitempty"`
	Family  string `json:"family,omitempty"`
	// Held is whether the chain holds the rule
	Held    bool   `json:"held"`
	Packets uint64 `json:"packets"`
	Bytes   uint64 `json:"bytes"`
}

// Rules reads the policy rules and the antispoof filter's chains and sets
func (c *Client) Rules() (RulesInfo, error) { return read[RulesInfo](c, PathDebugRules) }

// RenderRules writes the policy rules of each family as a table, the wanted
// rules the kernel does not hold, then the antispoof filter's chains with the
// packets each drop counted
func RenderRules(w io.Writer, info RulesInfo) {
	if info.PolicyErr != "" {
		fmt.Fprintf(w, "Policy rules: %s\n", info.PolicyErr)
	}
	for _, family := range []string{"ipv4", "ipv6"} {
		var rows [][]string
		for _, rule := range info.Policy {
			if rule.Family == family {
				rows = append(rows, []string{fmt.Sprint(rule.Priority), rule.selects(), rule.target(), rule.owner()})
			}
		}
		if len(rows) == 0 {
			continue
		}
		fmt.Fprintf(w, "Policy rules, %s\n", family)
		indented(w, func(w io.Writer) { table(w, []string{"Priority", "Selects", "Table", "Owner"}, rows) })
	}
	if info.PolicyErr == "" {
		missing := "none"
		if len(info.Missing) > 0 {
			specs := make([]string, 0, len(info.Missing))
			for _, rule := range info.Missing {
				specs = append(specs, fmt.Sprintf("%s priority %d %s %s", rule.Family, rule.Priority, rule.selects(), rule.target()))
			}
			missing = strings.Join(specs, ", ")
		}
		fmt.Fprintf(w, "Wanted and missing: %s\n", missing)
	}
	if len(info.Lookups) > 0 {
		rows := make([][]string, 0, len(info.Lookups))
		for _, lookup := range info.Lookups {
			prefix, source, iface, taken := "-", "-", cmp.Or(lookup.Interface, "-"), "no"
			if lookup.Prefix.IsValid() {
				prefix = lookup.Prefix.String()
			}
			if lookup.Source.IsValid() {
				source = lookup.Source.String()
			}
			if lookup.Taken {
				taken = "yes"
			}
			rows = append(rows, []string{lookup.Lookup, lookup.Family, prefix, lookup.Address.String(), source, iface, taken, lookup.Answer})
		}
		fmt.Fprint(w, "Lookups\n")
		indented(w, func(w io.Writer) {
			table(w, []string{"Lookup", "Family", "Prefix", "Address", "Source", "Interface", "Taken", "Answer"}, rows)
		})
	} else if info.PolicyErr == "" {
		fmt.Fprint(w, "Lookups: none\n")
	}
	if steered := info.Steered; steered != nil {
		state := "path " + exitPathState(steered.State, steered.Down, steered.Verdict)
		rows := make([][]string, 0, len(steered.Routes))
		for _, route := range steered.Routes {
			installed := "not installed"
			if route.Installed {
				installed = "installed"
			}
			rows = append(rows, []string{route.Family, route.To.String(), installed})
		}
		fmt.Fprintf(w, "Steered defaults in table %s, %s\n", schema.TableID(steered.Table), state)
		indented(w, func(w io.Writer) { table(w, []string{"Family", "To", "State"}, rows) })
	}
	if info.Border != nil {
		renderBorder(w, info.Border)
	}
	if info.Fallback != nil {
		renderFallback(w, info.Fallback)
	}
}

// renderFallback writes the switch: its chains' lines with the drop's count,
// then each set's entries, or on macOS each reject
func renderFallback(w io.Writer, table *FallbackTable) {
	state := table.State
	if table.Reason != "" {
		state += ", " + table.Reason
	}
	if table.Hook != "" {
		fmt.Fprintf(w, "\nFallback, %s, %s at priority %d, %s\n", table.Where, table.Hook, table.Priority, state)
	} else {
		fmt.Fprintf(w, "\nFallback, %s, %s\n", table.Where, state)
	}
	switch {
	case table.Err != "":
		fmt.Fprintf(w, "  read now: %s\n", table.Err)
		return
	case !table.Held:
		fmt.Fprint(w, "  not held\n")
		return
	}
	rows := make([][]string, 0, len(table.Rules)+len(table.Sets))
	chain := ""
	for _, rule := range table.Rules {
		if rule.Chain != chain {
			chain = rule.Chain
			rows = append(rows, []string{"chain " + chain})
		}
		row := []string{rule.Spec}
		if strings.HasPrefix(rule.Spec, "counter drop") || strings.HasSuffix(rule.Spec, "counter accept") {
			row = append(row, fmt.Sprintf("%d packets, %d B", rule.Packets, rule.Bytes))
		}
		rows = append(rows, row)
	}
	for _, set := range table.Sets {
		elements := "empty"
		if len(set.Elements) > 0 {
			elements = strings.Join(set.Elements, ", ")
		}
		rows = append(rows, []string{"set " + set.Name, elements})
	}
	indented(w, func(w io.Writer) { pairs(w, rows) })
}

// renderBorder writes the antispoof filter: each chain with the
// packets each drop counted, then each set's elements, then on pf the
// reference and the main ruleset's call with every reference pf lists, or one
// line where no filter runs for the overlay
func renderBorder(w io.Writer, border *BorderTable) {
	if border.UnenforcedOn != "" {
		fmt.Fprintf(w, "\nAntispoof filter, not enforced on %s\n", border.UnenforcedOn)
		return
	}
	state := "ready"
	if !border.Ready {
		state = "not ready, " + border.Unready
	}
	read := "no pass yet"
	if !border.ReadAt.IsZero() {
		read = "read " + sinceText(time.Duration(border.ReadAgo)) + " ago"
	}
	fmt.Fprintf(w, "\nAntispoof filter, %s, %s, %s\n", border.Where, read, state)
	if border.Err != "" {
		fmt.Fprintf(w, "  read now: %s\n", border.Err)
	}
	for _, toward := range border.Toward {
		fmt.Fprintf(w, "  none sets last asked to be held inside this overlay as well: %s\n", prefixText(toward))
	}
	for _, chain := range border.Chains {
		switch {
		case chain.Name == "":
			fmt.Fprint(w, "  rules the filter does not ask for\n")
		case chain.Priority == nil:
			fmt.Fprintf(w, "  chain %s, %s\n", chain.Name, chain.Hook)
		default:
			fmt.Fprintf(w, "  chain %s, %s at priority %d\n", chain.Name, chain.Hook, *chain.Priority)
		}
		rows := make([][]string, 0, len(chain.Rules))
		for _, rule := range chain.Rules {
			row := []string{rule.Verdict, strings.TrimPrefix(rule.Spec, rule.Verdict+" ")}
			switch {
			case !rule.Held:
				row = append(row, "not held")
			case rule.Verdict == "drop":
				row = append(row, fmt.Sprintf("%d packets, %d B", rule.Packets, rule.Bytes))
			}
			rows = append(rows, row)
		}
		indented(w, func(w io.Writer) { indented(w, func(w io.Writer) { pairs(w, rows) }) })
	}
	rows := make([][]string, 0, len(border.Sets))
	for _, set := range border.Sets {
		elements := "empty"
		if len(set.Elements) != 0 {
			elements = strings.Join(set.Elements, ", ")
		}
		rows = append(rows, []string{set.Kind + " " + set.Name, elements})
	}
	indented(w, func(w io.Writer) { pairs(w, append(rows, pfRows(border)...)) })
}

// pfRows is the rows that name, where the filter runs on pf, this daemon's
// reference and whether pf lists it, the main ruleset's call, and every
// reference pf lists by its process
func pfRows(border *BorderTable) [][]string {
	if border.PF == nil {
		return nil
	}
	pf := border.PF
	listed := "listed"
	if !pf.Listed {
		listed = "not listed"
	}
	called := "calls com.apple/*"
	if !pf.Called {
		called = "does not call com.apple/*"
	}
	rows := [][]string{
		{"pf reference", fmt.Sprintf("token %d of pid %d, %s", pf.Token, pf.PID, listed)},
		{"pf main ruleset", called},
	}
	for _, enabler := range border.Enablers {
		rows = append(rows, []string{"pf enabler", fmt.Sprintf("pid %d %s", enabler.PID, enabler.Name)})
	}
	return rows
}

// indented writes what write writes with every line two spaces in
func indented(w io.Writer, write func(io.Writer)) {
	var out strings.Builder
	write(&out)
	for line := range strings.Lines(out.String()) {
		fmt.Fprint(w, "  "+line)
	}
}

// selects is the rule's selectors as `ip rule` spells them, all where it
// names none
func (r PolicyRule) selects() string {
	var parts []string
	if r.Invert {
		parts = append(parts, "not")
	}
	if r.From.IsValid() {
		parts = append(parts, "from "+r.From.String())
	}
	if r.To.IsValid() {
		parts = append(parts, "to "+r.To.String())
	}
	if r.IIF != "" {
		parts = append(parts, "iif "+r.IIF)
	}
	if r.OIF != "" {
		parts = append(parts, "oif "+r.OIF)
	}
	if r.FWMark != 0 || r.FWMask != 0 {
		mark := fmt.Sprintf("fwmark %#x", r.FWMark)
		if r.FWMask != 0 && r.FWMask != ^uint32(0) {
			mark += fmt.Sprintf("/%#x", r.FWMask)
		}
		parts = append(parts, mark)
	}
	if r.L3mdev {
		parts = append(parts, "l3mdev")
	}
	flow := map[string]string{"ipproto": r.Flow.Proto, "sport": r.Flow.Sport, "dport": r.Flow.Dport}
	for _, name := range []string{"ipproto", "sport", "dport"} {
		if flow[name] != "" {
			parts = append(parts, name+" "+flow[name])
		}
	}
	for _, name := range r.Unread {
		if flow[name] == "" {
			parts = append(parts, name)
		}
	}
	if len(parts) == 0 || len(parts) == 1 && r.Invert {
		parts = append(parts, "all")
	}
	return strings.Join(parts, " ")
}

// target is the table a lookup reads, by name where it has one, with the
// suppress length the kernel stores with the rule, the priority a goto jumps
// to, or the action where the rule reads no table
func (r PolicyRule) target() string {
	switch {
	case r.Action == "goto":
		return fmt.Sprintf("goto %d", r.Goto)
	case r.Action != "lookup":
		return r.Action
	case r.Suppress != nil:
		return fmt.Sprintf("%s suppress_prefixlength %d", schema.TableID(r.Table), *r.Suppress)
	}
	return schema.TableID(r.Table).String()
}

// owner names who wrote the rule: ranet3 for the reconciler's protocol, the
// kernel for RTPROT_KERNEL, and the protocol number for anybody else
func (r PolicyRule) owner() string {
	switch {
	case r.Owned:
		return "ranet3"
	case r.Protocol == 2:
		return "kernel"
	}
	return fmt.Sprintf("protocol %d", r.Protocol)
}
