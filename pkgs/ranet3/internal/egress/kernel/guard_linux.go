// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"cmp"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/egress"
	"ranet3.com/pkgs/ranet3/internal/netlink"
	"ranet3.com/pkgs/ranet3/internal/nftables"
)

const (
	guardTable     = "ranet3guard"
	guardOwnerFlag = 0x2    // NFT_TABLE_F_OWNER
	guardSrcNAT    = 1 << 4 // IPS_SRC_NAT
)

var guardChains = []nftables.Chain{
	{Table: guardTable, Name: "keep", Type: "nat", Hook: unix.NF_INET_POST_ROUTING, Priority: natPriority + 1},
	{Table: guardTable, Name: "guard", Type: "filter", Hook: unix.NF_INET_POST_ROUTING, Priority: natPriority + 2},
}

// guardAnswers is the regular chain that judges what the guard would drop of
// family from this host's own mesh addresses for want of source NAT. It stands
// only under rules that hold an overlay in the family.
func guardAnswers(family uint8) nftables.Chain {
	return nftables.Chain{Table: guardTable, Name: "answers" + digit(family), Hook: nftables.NoHook}
}

// guardLine is a line of the guard in the chain it sits in
type guardLine struct {
	nftables.Line
	chain string
}

// sourceGuard keeps the guard's table through conn alone, which owns it, so no
// other socket can write it. nf_tables may refuse every other socket the elements
// of its sets too (nf_tables_getsetelem), so Read reads them there.
type sourceGuard struct {
	conn     *nftables.Conn
	batch    func([]nftables.Request) error
	read     func([]Rule) (string, error)
	list     func(*nftables.Conn, nftables.Contents) (nftables.Readback, error)
	families []uint8
	// started is whether the table is this socket's, and held then the answers
	// chains in it, as the last write left them
	started bool
	held    []string
}

func newSourceGuard(families []uint8) (*sourceGuard, error) {
	conn, err := nftables.Dial()
	if err != nil {
		return nil, err
	}
	guard := &sourceGuard{conn: conn, batch: conn.Batch, list: listGuard, families: families}
	guard.read = guard.Read
	return guard, nil
}

// listGuard reads the guard's table against contents, with every chain it holds
func listGuard(conn *nftables.Conn, contents nftables.Contents) (nftables.Readback, error) {
	return contents.Read(conn, map[uint8]uint32{unix.NFPROTO_INET: 0}, unix.NFPROTO_INET, contents.Scope())
}

// Close closes the socket, which takes the table along
func (g *sourceGuard) Close() error { return g.conn.Close() }

// tableFault words the kernel's refusal of the guard's table under its owner flag
func tableFault(err error) string {
	if errors.Is(err, unix.EPERM) {
		return "source guard table belongs to another socket"
	}
	return "set the owner flag of the source guard table"
}

// ownTable asks the kernel for the table as this socket's own, by a write of its
// flag, which changes nothing in the one this socket owns, and makes an empty one
// where none stands. A refusal is in the error as text alone, so that it is not
// read as one of the rules' write (natTables.refused).
func (g *sourceGuard) ownTable() error {
	if err := g.conn.Batch([]nftables.Request{guardTableRequest()}); err != nil {
		return fmt.Errorf("egress: %s: %v", tableFault(err), err)
	}
	return nil
}

// landed is whether the host holds the write of rules whose answer was lost. It
// asks for the table ahead of the read, since the one another exit of the same
// configuration made meanwhile reads back as written too, and since that names a
// refusal of the flag that was lost with the answer. A socket that overflowed
// takes no answer but a list's until it is read empty (netlink_attachskb in the
// kernel), which the list ahead of both does.
func (g *sourceGuard) landed(rules []Rule) (bool, error) {
	if _, err := nftables.Tables(g.conn, guardTable); err != nil {
		return false, err
	}
	if err := g.ownTable(); err != nil {
		return false, err
	}
	fault, err := g.read(rules)
	return err == nil && fault == "", err
}

// took records that the table holds rules' write
func (g *sourceGuard) took(rules []Rule) {
	g.started, g.held = true, nil
	for _, chain := range guardContents(g.families, rules).Chains[len(guardChains):] {
		g.held = append(g.held, chain.Name)
	}
}

func (g *sourceGuard) Apply(rules []Rule) error {
	stale := false
	if !g.started {
		tables, err := nftables.Tables(g.conn, guardTable)
		if err != nil {
			return err
		}
		if flags, present := tables[unix.NFPROTO_INET]; present {
			if flags != guardOwnerFlag {
				return fmt.Errorf("egress: source guard table carries unexpected flags")
			}
			if err := g.ownTable(); err != nil {
				return err
			}
			fault, err := g.read(rules)
			if err != nil {
				return err
			}
			if fault == "" {
				g.took(rules)
				return nil
			}
			stale = true
		}
	}
	requests, err := guardBatch(g.families, rules, g.held)
	if err != nil {
		return err
	}
	if stale {
		requests = append([]nftables.Request{nftables.DeleteTable(unix.NFPROTO_INET, guardTable)}, requests...)
	}
	err = g.batch(requests)
	if err == nil {
		g.took(rules)
		return nil
	}
	refused, ok := errors.AsType[*nftables.Refused](err)
	switch {
	case !ok:
		landed, readErr := g.landed(rules)
		if landed {
			g.took(rules)
			return nil
		}
		// the table holds the chains of this write or of the one before it, so the
		// next write starts over it as one after a restart does
		g.started, g.held = false, nil
		if readErr != nil {
			return fmt.Errorf("egress: write source guard: %w, then %w", err, readErr)
		}
	case refused.Request >= 0 && requests[refused.Request].Kind == nftables.Command(unix.NFT_MSG_NEWTABLE):
		return fmt.Errorf("egress: %s: %w", tableFault(err), err)
	}
	return fmt.Errorf("egress: write source guard: %w", err)
}

func (g *sourceGuard) Read(rules []Rule) (string, error) {
	tables, err := nftables.Tables(g.conn, guardTable)
	if err != nil {
		return "", err
	}
	flags, present := tables[unix.NFPROTO_INET]
	if !present {
		return "the source guard table is missing", nil
	}
	if flags != guardOwnerFlag {
		return fmt.Sprintf("the source guard table carries flags %#x, want %#x", flags, guardOwnerFlag), nil
	}
	contents := guardContents(g.families, rules)
	read, err := g.list(g.conn, contents)
	if err != nil {
		return "", err
	}
	fault := read.Fault
	for _, chain := range contents.Chains {
		if !slices.Contains(read.Chains, chain.Name) {
			return fmt.Sprintf("the source guard chain %s is missing", chain.Name), nil
		}
	}
	if len(read.Chains) != len(contents.Chains) {
		return "the source guard holds an unexpected chain", nil
	}
	if fault != "" {
		return fault, nil
	}
	lines, err := guardLines(rules)
	if err != nil {
		return "", err
	}
	for _, chain := range contents.Chains {
		var want []nftables.Line
		for _, line := range lines {
			if line.chain == chain.Name {
				want = append(want, line.Line)
			}
		}
		lineFault, err := nftables.ChainFault(chain.Name, want, read.Rules)
		if err != nil {
			return "", err
		}
		fault = cmp.Or(fault, lineFault)
	}
	return fault, nil
}

func guardContents(families []uint8, rules []Rule) nftables.Contents {
	contents := nftables.Contents{Chains: slices.Clone(guardChains), Elements: make(map[string][]nftables.Interval)}
	for _, family := range families {
		if slices.ContainsFunc(rules, func(r Rule) bool { return r.Family == family && r.Overlay != "" }) {
			contents.Chains = append(contents.Chains, guardAnswers(family))
		}
		set := untranslatedSources(family)
		set.Table = guardTable
		contents.Sets = append(contents.Sets, set)
		if i := slices.IndexFunc(rules, func(r Rule) bool { return r.Family == family && r.Passes }); i >= 0 {
			contents.Elements[set.Name] = nftables.Prefixes(rules[i].Sources.Prefixes())
		} else {
			contents.Elements[set.Name] = nil
		}
	}
	return contents
}

// guardLines is the guard chain's lines in order, then those of the answers
// chains.
//
// Under an overlay the line of each own mesh address sends what it matches on to
// the family's answers chain in place of its drop. That drops what a source
// inside the overlay began, passes this host's reply in a connection to the
// address, which never has source NAT, and drops the rest. An ICMP error has the
// connection of the packet it is about. A packet from any other address leaves
// that line at its source, so it meets no more than without an overlay. One no
// flow is tracked for has no status, which ends the line ahead of its verdict.
//
// Each prefix of the overlay is a line of its own. The lines of a transaction
// take effect together, so a packet meets those of one overlay alone.
func guardLines(rules []Rule) ([]guardLine, error) {
	var lines []nftables.Line
	var answers []guardLine
	for _, family := range []uint8{egress.FamilyIPv4, egress.FamilyIPv6} {
		pass := slices.IndexFunc(rules, func(r Rule) bool { return r.Family == family && r.Passes })
		if pass >= 0 {
			r := rules[pass]
			if err := nftables.DeviceName(r.Interface); err != nil {
				return nil, err
			}
			set := untranslatedSources(family)
			set.Table = guardTable
			proto := nftFamily(family)
			expressions := slices.Concat(nftables.MetaCompare(unix.NFT_META_IIFNAME, unix.NFT_CMP_EQ, r.Interface), nftables.MetaCompare(unix.NFT_META_OIFNAME, unix.NFT_CMP_NEQ, r.Interface), nftables.NFProto(proto), [][]byte{nftables.SourceLoad(proto), nftables.Lookup(set, false), nftables.Verdict(nftables.Accept)})
			lines = append(lines, nftables.Line{Spec: r.String() + " source guard exception", Expressions: expressions})
		}
		first := slices.IndexFunc(rules, func(r Rule) bool {
			return r.Family == family && r.Direction == Out && (r.kind() == translating || r.Passes)
		})
		if first >= 0 {
			r := rules[first]
			expressions := slices.Concat(nftables.MetaCompare(unix.NFT_META_IIFNAME, unix.NFT_CMP_EQ, r.Interface), nftables.MetaCompare(unix.NFT_META_OIFNAME, unix.NFT_CMP_NEQ, r.Interface), nftables.NFProto(nftFamily(family)), nftables.CTMatch(unix.NFT_CT_STATE, nftables.CTStateInvalid|nftables.CTStateUntracked, unix.NFT_CMP_NEQ), nftables.CountedDrop())
			lines = append(lines, nftables.Line{Spec: "out via " + r.Interface + " " + egress.FamilyName(family) + " untracked source guard drop", Expressions: expressions})
		}
		begun := false
		for _, r := range rules {
			if r.Family != family || r.None || r.kind() != translating || r.Direction == In {
				continue
			}
			if err := nftables.DeviceName(r.Interface); err != nil {
				return nil, err
			}
			expressions := [][]byte(nil)
			if r.Direction == Out {
				expressions = append(expressions, nftables.MetaCompare(unix.NFT_META_IIFNAME, unix.NFT_CMP_EQ, r.Interface)...)
			}
			expressions = slices.Concat(expressions, nftables.MetaCompare(unix.NFT_META_OIFNAME, unix.NFT_CMP_NEQ, r.Interface), nftables.NFProto(nftFamily(family)))
			if r.From.IsValid() {
				expressions = append(expressions, nftables.SourcePrefix(r.From)...)
			}
			expressions = slices.Concat(expressions, nftables.CTMatch(unix.NFT_CT_STATUS, guardSrcNAT, unix.NFT_CMP_EQ))
			line := nftables.Line{Spec: r.String() + " without source nat dropped", Expressions: slices.Concat(expressions, nftables.CountedDrop())}
			if r.Overlay != "" {
				chain := guardAnswers(family).Name
				if !begun {
					for _, prefix := range r.Overlay.Prefixes() {
						answers = append(answers, guardLine{guardBegun(r, prefix), chain})
					}
					begun = true
				}
				answers = append(answers, guardLine{guardAnswer(r), chain},
					guardLine{nftables.Line{Spec: line.Spec, Expressions: slices.Concat(nftables.NFProto(nftFamily(family)), nftables.SourcePrefix(r.From), nftables.CountedDrop())}, chain})
				line = nftables.Line{Spec: r.String() + " without source nat judged", Expressions: append(expressions, nftables.Goto(chain))}
			}
			lines = append(lines, line)
		}
	}
	var out []guardLine
	for _, line := range lines {
		out = append(out, guardLine{line, guardChains[1].Name})
	}
	return append(out, answers...), nil
}

// guardBegun is the line that drops what is in a connection a source inside
// prefix of r's overlay began
func guardBegun(r Rule, prefix netip.Prefix) nftables.Line {
	source := uint32(unix.NFT_CT_SRC_IP)
	if r.Family == egress.FamilyIPv6 {
		source = unix.NFT_CT_SRC_IP6
	}
	return nftables.Line{
		Spec: "local via " + r.Interface + " " + egress.FamilyName(r.Family) + " begun inside " + prefix.String() + " without source nat dropped",
		Expressions: slices.Concat(nftables.NFProto(nftFamily(r.Family)), [][]byte{
			nftables.CTLoadDirection(source, nftables.CTOriginal), nftables.Bitwise(net.CIDRMask(prefix.Bits(), prefix.Addr().BitLen())),
			nftables.Expression("cmp", nftables.Compare(unix.NFT_CMP_EQ, prefix.Masked().Addr().AsSlice())),
		}, nftables.CountedDrop()),
	}
}

// guardAnswer is the line that passes this host's reply from r's address in a
// connection to it. A packet this host only forwards has the link it came by as
// its input link here, and one of its own that the device of a VRF or of a
// tunnel sends on has that device (ip_output in ip_output.c, ip6_output in
// ip6_output.c), so either goes on to the drop.
func guardAnswer(r Rule) nftables.Line {
	destination := uint32(unix.NFT_CT_DST_IP)
	if r.Family == egress.FamilyIPv6 {
		destination = unix.NFT_CT_DST_IP6
	}
	return nftables.Line{
		Spec: "local via " + r.Interface + " " + egress.FamilyName(r.Family) + " from " + r.From.String() + " answer passed",
		Expressions: slices.Concat(nftables.NFProto(nftFamily(r.Family)), nftables.SourcePrefix(r.From), nftables.MetaCompareValue(unix.NFT_META_IIF, unix.NFT_CMP_EQ, make([]byte, 4)), nftables.CTReplyMatch(), [][]byte{
			nftables.CTLoadDirection(destination, nftables.CTOriginal), nftables.Expression("cmp", nftables.Compare(unix.NFT_CMP_EQ, r.From.Addr().AsSlice())),
			nftables.Verdict(nftables.Accept),
		}),
	}
}

// guardTableRequest makes the guard's table with its owner flag, or keeps it
func guardTableRequest() nftables.Request {
	body := netlink.PutAttrString(nftables.PutNfgenmsg(nil, unix.NFPROTO_INET), unix.NFTA_TABLE_NAME, guardTable)
	body = nftables.PutAttrBE32(body, unix.NFTA_TABLE_FLAGS, guardOwnerFlag)
	return nftables.Request{Kind: nftables.Command(unix.NFT_MSG_NEWTABLE), Flags: unix.NLM_F_CREATE, Body: body}
}

// guardBatch is the transaction that writes rules over a table holding the
// chains held names. An answers chain among those that rules do not write goes,
// and none is made just to be deleted: while a transaction makes a chain, a list
// of the family's chains that another reader is taking can repeat some.
func guardBatch(families []uint8, rules []Rule, held []string) ([]nftables.Request, error) {
	requests := []nftables.Request{guardTableRequest()}
	contents := guardContents(families, rules)
	for _, chain := range contents.Chains {
		requests = append(requests, chain.Create(unix.NFPROTO_INET), chain.Flush(unix.NFPROTO_INET))
	}
	for _, family := range families {
		// behind the flushes, since a chain that a line goes to takes no delete
		if chain := guardAnswers(family); slices.Contains(held, chain.Name) && !slices.ContainsFunc(contents.Chains, func(c nftables.Chain) bool { return c.Name == chain.Name }) {
			requests = append(requests, chain.Delete(unix.NFPROTO_INET))
		}
	}
	for _, set := range contents.Sets {
		filled, err := set.Replace(unix.NFPROTO_INET, contents.Elements[set.Name])
		if err != nil {
			return nil, err
		}
		requests = append(requests, filled...)
	}
	lines, err := guardLines(rules)
	if err != nil {
		return nil, err
	}
	for _, line := range lines {
		request, err := nftables.Chain{Table: guardTable, Name: line.chain}.Rule(unix.NFPROTO_INET, line.Spec, line.Expressions)
		if err != nil {
			return nil, err
		}
		requests = append(requests, request)
	}
	return requests, nil
}
