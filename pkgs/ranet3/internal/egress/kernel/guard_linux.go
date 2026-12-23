// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"cmp"
	"errors"
	"fmt"
	"log/slog"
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
	guardProbe     = "ranet3guardprobe" // ownerProbe's, which no commit holds
	guardOwnerFlag = 0x2                // NFT_TABLE_F_OWNER
	guardSrcNAT    = 1 << 4             // IPS_SRC_NAT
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

// sourceGuard keeps the guard's table through conn alone. nf_tables may refuse
// every other socket the elements of a set in a table with an owner
// (nf_tables_getsetelem), so Read reads them there too.
type sourceGuard struct {
	conn     *nftables.Conn
	batch    func([]nftables.Request) error
	read     func([]Rule) (string, error)
	list     func(*nftables.Conn, nftables.Contents) (nftables.Readback, error)
	chains   func(*nftables.Conn) ([]string, error)
	families []uint8
	// owner is whether the table is written with the owner flag, and learned
	// whether learnOwner has the kernel's answer to it
	owner, learned bool
	// started is whether a write goes over the chains this guard left: those in
	// held, its last write's answers chains, where the table is owned, and else
	// those a list names, also past a write of unknown outcome
	started bool
	held    []string
	// handle is that of the last table without an owner that the kernel echoed
	// as made or changed here, and 0 where it echoed none
	handle uint64
}

func newSourceGuard(families []uint8) (*sourceGuard, error) {
	conn, err := nftables.Dial()
	if err != nil {
		return nil, err
	}
	guard := &sourceGuard{conn: conn, batch: conn.Batch, list: listGuard, chains: guardTableChains, families: families, owner: true}
	guard.read = guard.Read
	return guard, nil
}

func guardTableChains(conn *nftables.Conn) ([]string, error) {
	return nftables.TableChains(conn, unix.NFPROTO_INET, guardTable)
}

// listGuard reads the guard's table against contents, with every chain it holds
func listGuard(conn *nftables.Conn, contents nftables.Contents) (nftables.Readback, error) {
	return contents.Read(conn, map[uint8]uint32{unix.NFPROTO_INET: 0}, unix.NFPROTO_INET, contents.Scope())
}

// Close closes the socket, which takes a table with an owner along. One without
// is deleted by its handle, so a table made under the name since, by another
// exit, stays.
func (g *sourceGuard) Close() error {
	var err error
	if g.handle != 0 {
		err = g.conn.Batch([]nftables.Request{nftables.DeleteTableHandle(unix.NFPROTO_INET, g.handle)})
		if errors.Is(err, unix.ENOENT) {
			err = nil
		}
		g.handle = 0
	}
	return errors.Join(err, g.conn.Close())
}

func (g *sourceGuard) guardTableHeld(tables map[uint8]uint32) error {
	if tables[unix.NFPROTO_INET] != 0 {
		return fmt.Errorf("egress: source guard table carries unexpected flags")
	}
	chains, err := guardTableChains(g.conn)
	if err != nil {
		return err
	}
	// the answers chains stand or not by the rules
	chains = slices.DeleteFunc(chains, func(name string) bool {
		return name == guardAnswers(egress.FamilyIPv4).Name || name == guardAnswers(egress.FamilyIPv6).Name
	})
	if len(chains) != len(guardChains) || !slices.Contains(chains, guardChains[0].Name) || !slices.Contains(chains, guardChains[1].Name) {
		return fmt.Errorf("egress: source guard table holds unexpected chains")
	}
	return nil
}

// errOwnerUnlearned marks learnOwner's failure where the probe's answer reads
// neither way. No write follows it, whatever that answer carries.
var errOwnerUnlearned = errors.New("egress: learn whether the kernel takes a table's owner flag")

// learnOwner learns, once, whether the kernel takes the owner flag, and where
// it does not, has the guard written without it and says so at warn. It asks by
// ownerProbe's transaction rather than by the guard's write, whose answers
// overflow the socket's receive buffer where it is large, which reads as
// ENOBUFS ahead of a refusal. An answer that reads neither way fails the Apply,
// and the next asks again.
func (g *sourceGuard) learnOwner() error {
	if g.learned {
		return nil
	}
	answer := g.batch(ownerProbe())
	takes, err := ownerTaken(answer)
	if err != nil {
		return fmt.Errorf("%w: %w", errOwnerUnlearned, err)
	}
	if !takes {
		g.owner = false
		slog.Warn("egress source guard has no owner flag, so a ruleset flush can remove its protection", "err", answer)
	}
	g.learned = true
	return nil
}

// ownerProbe is a transaction the kernel refuses whatever it makes of the owner
// flag, so no commit holds its table: the table made with the flag, and made
// again, each under NLM_F_EXCL, so one another writer holds under that name is
// never taken for the probe's.
func ownerProbe() []nftables.Request {
	table := tableWithFlags(guardProbe, guardOwnerFlag)
	table.Flags |= unix.NLM_F_EXCL
	return []nftables.Request{table, table}
}

// ownerTaken reads the answer to ownerProbe: the kernel takes the flag where the
// first request it refused is the second, with EEXIST, and has no such flag
// where that is the first, with EOPNOTSUPP or EINVAL. Any other answer is an
// error, as it says neither.
func ownerTaken(answer error) (bool, error) {
	refused, ok := errors.AsType[*nftables.Refused](answer)
	switch {
	case ok && refused.Request == 1 && refused.Err == unix.EEXIST:
		return true, nil
	case ok && refused.Request == 0 && (refused.Err == unix.EOPNOTSUPP || refused.Err == unix.EINVAL):
		return false, nil
	case answer == nil:
		return false, errors.New("the kernel took a transaction that makes one table twice")
	}
	return false, answer
}

// ownTable asks the kernel for the table that stands as this socket's own, by a
// write of its flag, which changes nothing there, is refused to any other socket
// with EPERM, and makes an empty table where the one listed went since. The
// refusal is in the error as text alone, so that it is not read as one of the
// rules' write (natTables.refused).
func (g *sourceGuard) ownTable() error {
	err := g.conn.Batch([]nftables.Request{guardTableRequest(true)})
	if err == nil {
		return nil
	}
	if errors.Is(err, unix.EPERM) {
		return fmt.Errorf("egress: source guard table belongs to another socket: %v", err)
	}
	return fmt.Errorf("egress: set the owner flag of the source guard table: %v", err)
}

// landed is whether the host holds the write of rules whose answer was lost. A
// table with an owner is asked for ahead of its read, since the one another exit
// of the same configuration made meanwhile reads back as written too.
func (g *sourceGuard) landed(rules []Rule) (bool, error) {
	if g.owner {
		tables, err := nftables.Tables(g.conn, guardTable)
		if err != nil {
			return false, err
		}
		if _, present := tables[unix.NFPROTO_INET]; !present {
			return false, nil
		}
		if err := g.ownTable(); err != nil {
			return false, err
		}
	}
	fault, err := g.read(rules)
	return err == nil && fault == "", err
}

// standing is the chains a write finds in the table: those of the last write
// where no other socket can write it, and else a list, which can lack one while
// another program's transaction crosses it
func (g *sourceGuard) standing() ([]string, error) {
	if g.owner {
		return g.held, nil
	}
	chains, err := g.chains(g.conn)
	if err != nil {
		return nil, fmt.Errorf("egress: list the source guard's chains: %w", err)
	}
	return chains, nil
}

// took records that the table holds rules' write
func (g *sourceGuard) took(rules []Rule) {
	g.started, g.held = true, nil
	for _, chain := range guardContents(g.families, rules).Chains[len(guardChains):] {
		g.held = append(g.held, chain.Name)
	}
}

// requests is guardBatch's transaction for this guard, which deletes a stale
// table first and has the kernel echo one without an owner for its handle
func (g *sourceGuard) requests(rules []Rule, held []string, stale bool) ([]nftables.Request, error) {
	requests, err := guardBatch(g.families, rules, g.owner, held)
	if err != nil {
		return nil, err
	}
	if !g.owner {
		requests[0].Echo = func(table netlink.Message) { g.handle = nftables.TableHandle(table) }
	}
	if stale {
		requests = append([]nftables.Request{nftables.DeleteTable(unix.NFPROTO_INET, guardTable)}, requests...)
	}
	return requests, nil
}

// lostChain is whether err refuses requests at the delete of a chain the table
// does not hold
func lostChain(requests []nftables.Request, err error) bool {
	refused, ok := errors.AsType[*nftables.Refused](err)
	return ok && refused.Err == unix.ENOENT && refused.Request >= 0 && requests[refused.Request].Kind == nftables.Command(unix.NFT_MSG_DELCHAIN)
}

func (g *sourceGuard) Apply(rules []Rule) error {
	if err := g.learnOwner(); err != nil {
		return err
	}
	stale := false
	// the chains the table holds, none where this write makes it anew
	var held []string
	if g.started {
		var err error
		if held, err = g.standing(); err != nil {
			return err
		}
	} else {
		tables, err := nftables.Tables(g.conn, guardTable)
		if err != nil {
			return err
		}
		if flags, present := tables[unix.NFPROTO_INET]; present {
			if g.owner {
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
			} else if err := g.guardTableHeld(tables); err != nil {
				return err
			}
			stale = true
		}
	}
	requests, err := g.requests(rules, held, stale)
	if err != nil {
		return err
	}
	err = g.batch(requests)
	if !g.owner && lostChain(requests, err) {
		// another program took the chain behind the list, which had the kernel
		// refuse the whole write
		held, listErr := g.standing()
		if listErr != nil {
			return errors.Join(fmt.Errorf("egress: write source guard: %w", err), listErr)
		}
		if requests, err = g.requests(rules, held, stale); err != nil {
			return err
		}
		err = g.batch(requests)
	}
	if err != nil {
		if _, refused := errors.AsType[*nftables.Refused](err); !refused {
			landed, readErr := g.landed(rules)
			if landed {
				g.took(rules)
				return nil
			}
			// an owned table holds the chains of this write or of the one before it,
			// so the next write starts over it as one after a restart does
			g.started = g.started && !g.owner
			if readErr != nil {
				return fmt.Errorf("egress: write source guard: %w, then %w", err, readErr)
			}
		}
		return fmt.Errorf("egress: write source guard: %w", err)
	}
	g.took(rules)
	return nil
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
	want := uint32(0)
	if g.owner {
		want = guardOwnerFlag
	}
	// a start's first pass reads ahead of learnOwner, before which no flags are known to be wrong
	if g.learned && flags != want {
		return fmt.Sprintf("the source guard table carries flags %#x, want %#x", flags, want), nil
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

func guardTableRequest(owner bool) nftables.Request {
	if owner {
		return tableWithFlags(guardTable, guardOwnerFlag)
	}
	return tableWithFlags(guardTable, 0)
}

func tableWithFlags(name string, flags uint32) nftables.Request {
	body := netlink.PutAttrString(nftables.PutNfgenmsg(nil, unix.NFPROTO_INET), unix.NFTA_TABLE_NAME, name)
	body = nftables.PutAttrBE32(body, unix.NFTA_TABLE_FLAGS, flags)
	return nftables.Request{Kind: nftables.Command(unix.NFT_MSG_NEWTABLE), Flags: unix.NLM_F_CREATE, Body: body}
}

// guardBatch is the transaction that writes rules over a table holding the
// chains held names. An answers chain among those that rules do not write goes,
// and none is made just to be deleted: while a transaction makes a chain, a list
// of the family's chains that another reader is taking can repeat some.
func guardBatch(families []uint8, rules []Rule, owner bool, held []string) ([]nftables.Request, error) {
	requests := []nftables.Request{guardTableRequest(owner)}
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
