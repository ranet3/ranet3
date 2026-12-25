// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/nftables"
	"ranet3.com/pkgs/ranet3/schema"
)

var sourcedChain = nftables.Chain{Table: nftables.Table, Name: "sourced", Type: "filter", Hook: unix.NF_INET_FORWARD, Priority: fallbackPriority}

// sourcedCheck is the regular chain every protected packet goes to. It passes
// one only on a line that establishes how the packet leaves and drops the
// rest at its last line, a packet no line can read among them, since a line
// whose expression cannot read the packet ends without a verdict
// (nft_do_chain in nf_tables_core.c).
var sourcedCheck = nftables.Chain{Table: nftables.Table, Name: "sourcedcheck", Hook: nftables.NoHook}

// sourcedOutput sends the host's own packets to a protected destination to
// the check, as rules 5401 and 5404 take them whatever their source, but the
// underlay's, which rule 5400 sends to main past the sourced rules
var sourcedOutput = nftables.Chain{Table: nftables.Table, Name: "sourcedoutput", Type: "filter", Hook: unix.NF_INET_LOCAL_OUT, Priority: fallbackPriority}

// sourcedContents is the filter's chains, in the order a readback lists their
// lines and lines lists them
var sourcedContents = nftables.Contents{Chains: []nftables.Chain{sourcedChain, sourcedCheck, sourcedOutput}}
var sourcedScope = sourcedContents.Scope()

// sourcedDrop is the check's last line, whose counter is the packets refused
const sourcedDrop = "counter drop"

type sourcedFilter struct {
	to, from []netip.Prefix
	tun      string
}

func (s sourcedFilter) equal(other sourcedFilter) bool {
	return s.tun == other.tun && slices.Equal(s.to, other.to) && slices.Equal(s.from, other.from)
}

// sourcedLine is a line of the filter with each anonymous set it reads, in
// the order its lookups name them
type sourcedLine struct {
	nftables.Line
	sets []sourcedSet
}

// sourcedSet is an anonymous set and its keys
type sourcedSet struct {
	nftables.Set
	keys []nftables.Interval
}

// lines is the lines of each chain of sourcedContents, in its order, written
// in table. A protected pair goes to the check both ways, so a reply from a
// destination meets it as the packet toward it does, and so does the host's
// own packet to a destination.
func (s sourcedFilter) lines(table string) [][]sourcedLine {
	var pairs []sourcedLine
	for _, to := range s.to {
		for _, from := range s.from {
			pairs = append(pairs, sourcedPair(from, to), sourcedPair(to, from))
		}
	}
	var output []sourcedLine
	for _, to := range s.to {
		output = append(output, sourcedLine{Line: nftables.Line{
			Spec: fmt.Sprintf("ip6 daddr %s meta mark != %#08x goto %s", to, schema.UnderlayMark, sourcedCheck.Name),
			Expressions: slices.Concat(nftables.NFProto(unix.NFPROTO_IPV6), nftables.DestinationPrefix(to),
				nftables.MetaCompareValue(unix.NFT_META_MARK, unix.NFT_CMP_NEQ, binary.NativeEndian.AppendUint32(nil, schema.UnderlayMark)),
				[][]byte{nftables.Goto(sourcedCheck.Name)}),
		}})
	}
	return [][]sourcedLine{pairs, s.check(table), output}
}

func sourcedPair(from, to netip.Prefix) sourcedLine {
	return sourcedLine{Line: nftables.Line{
		Spec: fmt.Sprintf("ip6 saddr %s ip6 daddr %s goto %s", from, to, sourcedCheck.Name),
		Expressions: slices.Concat(nftables.NFProto(unix.NFPROTO_IPV6), nftables.SourcePrefix(from), nftables.DestinationPrefix(to),
			[][]byte{nftables.Goto(sourcedCheck.Name)}),
	}}
}

// check is the check's lines: the tun, lo, the delivery sourcedDelivered
// passes, and the drop
func (s sourcedFilter) check(table string) []sourcedLine {
	accept := nftables.Verdict(nftables.Accept)
	lines := []sourcedLine{
		{Line: nftables.Line{Spec: fmt.Sprintf("oifname %s accept", s.tun), Expressions: append(nftables.MetaCompare(unix.NFT_META_OIFNAME, unix.NFT_CMP_EQ, s.tun), accept)}},
		{Line: nftables.Line{Spec: fmt.Sprintf("oifname %s accept", Loopback), Expressions: append(nftables.MetaCompare(unix.NFT_META_OIFNAME, unix.NFT_CMP_EQ, Loopback), accept)}},
	}
	lines = append(lines, sourcedDelivered(table)...)
	return append(lines, sourcedLine{Line: nftables.Line{Spec: sourcedDrop, Expressions: nftables.CountedDrop()}})
}

// sourcedDelivered is the delivery a protected packet may take off the tun:
// to its destination itself, on a route with no router
func sourcedDelivered(table string) []sourcedLine {
	return []sourcedLine{sourcedDirect(table)}
}

// sourcedDirectSpec is the direct line's comment, which nft cannot spell
const sourcedDirectSpec = "ip6 daddr == rt ip6 nexthop counter accept"

// sourcedDirect passes a packet whose route's next hop is its destination
// address, which rt6_nexthop gives only for a route with no router. It
// compares the two byte by byte, since Linux before 6.13 cannot combine two
// registers: each byte of the destination and the same byte of the next hop,
// each masked out of its word into one 8-byte key, must be a key of that
// byte's set, which holds a key for each value of the byte in both halves.
// Each set is bound to the line, which the kernel refuses to change while it
// is (nf_tables_newsetelem and nf_tables_delsetelem), and an anonymous set
// takes one lookup (nf_tables_bind_set), so each byte has its own.
func sourcedDirect(table string) sourcedLine {
	nexthop := uint32(4)
	line := sourcedLine{Line: nftables.Line{Spec: sourcedDirectSpec, Expressions: [][]byte{nftables.RouteNextHop6(nftables.Word(nexthop))}}}
	for at := 15; at >= 0; at-- {
		word, in := uint32(at/4), at%4
		mask := make([]byte, 4)
		mask[in] = 0xff
		set := sourcedSet{Set: nftables.Anonymous(table, sourcedDirectSet+uint32(15-at), nftables.TypeInteger, 8, 0)}
		for b := range 256 {
			key := make([]byte, 8)
			key[in], key[4+in] = byte(b), byte(b)
			set.keys = append(set.keys, nftables.Key(key))
		}
		line.sets = append(line.sets, set)
		line.Expressions = append(line.Expressions,
			nftables.NetworkLoadInto(nftables.Word(0), ipv6DestinationOffset+4*word, 4),
			nftables.BitwiseInto(nftables.Word(0), nftables.Word(0), mask),
			nftables.BitwiseInto(nftables.Word(nexthop+word), nftables.Word(1), mask),
			nftables.LookupFrom(set.Set, nftables.Word(0), false))
	}
	line.Expressions = append(line.Expressions, nftables.Expression("counter", nil), nftables.Verdict(nftables.Accept))
	return line
}

// read reads each line of chains, lines' chains, as written through conn, an
// anonymous set's keys among them
func (s sourcedFilter) read(conn *nftables.Conn, chains []nftables.Chain, lines [][]sourcedLine, held []nftables.Installed) (string, error) {
	for i, chain := range chains {
		want := make([]nftables.Line, 0, len(lines[i]))
		for _, line := range lines[i] {
			l := line.Line
			if len(line.sets) != 0 {
				l.Then = func(held nftables.Installed) (string, error) {
					names := nftables.LookupSets(held.Expressions)
					if len(names) != len(line.sets) {
						return fmt.Sprintf("its chain %s's line %s looks up %v, where %d sets were written", chain.Name, line.Spec, names, len(line.sets)), nil
					}
					for i, name := range names {
						if slices.Contains(names[:i], name) {
							return fmt.Sprintf("its chain %s's line %s looks up %s twice", chain.Name, line.Spec, name), nil
						}
						set := line.sets[i].Set
						set.Name = name
						if fault, err := set.ElementFault(conn, unix.NFPROTO_INET, line.sets[i].keys); fault != "" || err != nil {
							if fault != "" {
								fault = fmt.Sprintf("its chain %s's line %s: %s", chain.Name, line.Spec, fault)
							}
							return fault, err
						}
					}
					return "", nil
				}
			}
			want = append(want, l)
		}
		if fault, err := nftables.ChainFault(chain.Name, want, held); fault != "" || err != nil {
			return fault, err
		}
	}
	return "", nil
}

// fault names how the filter read differs from what s writes, empty where it
// does not
func (s sourcedFilter) fault(conn *nftables.Conn, read nftables.Readback) (string, error) {
	if read.Fault != "" {
		return read.Fault, nil
	}
	for _, chain := range sourcedContents.Chains {
		if !slices.Contains(read.Chains, chain.Name) {
			return fmt.Sprintf("its chain %s is missing", chain.Name), nil
		}
	}
	return s.read(conn, sourcedContents.Chains, s.lines(nftables.Table), read.Rules)
}

// batch is the transaction that writes s over stale: the table, with no flags
// where dormant (nftables.Contents.RewriteDormant), the chains made and
// flushed, then each line behind the anonymous sets it reads
func (s sourcedFilter) batch(stale nftables.Contents, dormant bool) ([]nftables.Request, error) {
	rewrite := sourcedContents.Rewrite
	if dormant {
		rewrite = sourcedContents.RewriteDormant
	}
	requests := rewrite(unix.NFPROTO_INET, stale)
	return sourcedRequests(requests, sourcedContents.Chains, s.lines(nftables.Table))
}

// sourcedRequests appends to requests the writes of lines, each chain's in
// chains' order
func sourcedRequests(requests []nftables.Request, chains []nftables.Chain, lines [][]sourcedLine) ([]nftables.Request, error) {
	for i, chain := range chains {
		for _, line := range lines[i] {
			for _, set := range line.sets {
				made, err := set.Create(unix.NFPROTO_INET)
				if err != nil {
					return nil, err
				}
				filled, err := set.Fill(unix.NFPROTO_INET, set.keys)
				if err != nil {
					return nil, err
				}
				requests = append(append(requests, made), filled...)
			}
			rule, err := chain.Rule(unix.NFPROTO_INET, line.Spec, line.Expressions)
			if err != nil {
				return nil, err
			}
			requests = append(requests, rule)
		}
	}
	return requests, nil
}

// standSourcedFilter writes s where it does not read back as written, and
// leaves the filter as it stands on any failure. Where the table is dormant,
// the write leaves its flags as they are, so a write the host refuses runs
// none of the table's chains, and the flag is cleared in a transaction of its
// own once the filter reads back as written (nftables.Wake). over names how
// the filter written over differed, empty where none was written.
func (p *netlinkPlatform) standSourcedFilter(s sourcedFilter) (over string, err error) {
	if err := nftables.DeviceName(s.tun); err != nil {
		return "", err
	}
	conn, err := p.watchSourced()
	if err != nil {
		return "", err
	}
	readOver := func(tables map[uint8]uint32) (nftables.Readback, string, error) {
		current, err := sourcedContents.Read(conn, tables, unix.NFPROTO_INET, sourcedScope)
		if err != nil {
			return nftables.Readback{}, "", err
		}
		fault, err := s.fault(conn, current)
		return current, fault, err
	}
	read := func() (nftables.Readback, string, bool, error) {
		tables, err := nftables.Tables(conn, nftables.Table)
		if err != nil {
			return nftables.Readback{}, "", false, err
		}
		current, fault, err := readOver(tables)
		return current, fault, nftables.Dormant(tables, unix.NFPROTO_INET), err
	}
	current, fault, dormant, err := read()
	if err != nil {
		return "", err
	}
	over = fault
	if fault != "" {
		requests, err := s.batch(current.Stale, dormant)
		if err != nil {
			return "", err
		}
		err = p.sourcedFilterHeld.Write(conn, requests)
		if dormant {
			err = nftables.Wake(conn, unix.NFPROTO_INET, err, func(tables map[uint8]uint32) (string, error) {
				_, fault, err := readOver(tables)
				return fault, err
			})
		}
		if err != nil {
			// the read's fault, which leads with any flag on the table, says whether a write can mend the table
			return "", fmt.Errorf("write sourced forward refusal: %s, and the write failed: %w", fault, err)
		}
		if _, fault, _, err = read(); err != nil {
			return "", err
		}
	}
	if fault != "" {
		return "", fmt.Errorf("sourced forward refusal did not read back: %s", fault)
	}
	p.sourcedFilterStood = s
	return over, p.sourcedFilterHeld.Found(conn)
}

// passSourcedFilter stands s in a pass of r. A stopped pass that writes the
// filter that stood last again warns, since another writer had changed or
// removed it, and one that changes the filter does not.
func (p *netlinkPlatform) passSourcedFilter(r *Reconciler, s sourcedFilter) error {
	stood := p.sourcedFilterStood
	over, err := p.standSourcedFilter(s)
	if err != nil {
		return err
	}
	if over != "" && r.routePass.Stopped && s.equal(stood) {
		slog.Warn("kernel put back its sourced filter, which another writer had changed or removed", "fault", over)
	}
	return nil
}

// mendSourcedFilter writes the filter that stood last again where it does not
// read back as written. A process that has stood none writes none, unless
// takeSourcedFilter takes one over.
func (p *netlinkPlatform) mendSourcedFilter(r *Reconciler) error {
	if p.sourcedFilterStood.tun == "" && !p.takeSourcedFilter(r) {
		return nil
	}
	if err := p.passSourcedFilter(r, p.sourcedFilterStood); err != nil {
		return fmt.Errorf("put back sourced forward refusal: %w", err)
	}
	return nil
}

// takeSourcedFilter takes over the filter an earlier run left where the chains
// read back as the key in force writes it, with the networks it protects, which
// the observation walks. A read that fails takes none, which the status
// reports, so a start on a node that is down does not fail on it.
func (p *netlinkPlatform) takeSourcedFilter(r *Reconciler) bool {
	conn, err := nftables.Dial()
	if err != nil {
		return false
	}
	defer conn.Close()
	tables, err := nftables.Tables(conn, nftables.Table)
	if err != nil {
		return false
	}
	read, err := sourcedContents.Read(conn, tables, unix.NFPROTO_INET, sourcedScope)
	if err != nil || !read.Held {
		return false
	}
	v := sourcedRuleView{p: p}
	if err := v.read(); err != nil {
		return false
	}
	key := r.table.Sourced
	sources := r.table.sourcedSources(func() NetworkState { return r.readNetwork().network }, r.rt.Announced)
	s := sourcedFilter{tun: r.rt.Interface}
	s.to, s.from = p.sourcedFilterPrefixes(key.To, sources, v.rules)
	if fault, err := s.fault(conn, read); fault != "" || err != nil {
		return false
	}
	p.sourcedFilterStood = s
	r.sourcedSources, r.sourcedLimited = sources, len(key.To)*len(sources) > sourcedPairLimit
	return true
}

// sourcedFilterObserved is the filter as sourcedFilterRead or a read finds it
func (p *netlinkPlatform) sourcedFilterObserved() SourcedFilter {
	if p.sourcedFilterRead != nil {
		return p.sourcedFilterRead()
	}
	return p.readSourcedFilter()
}

// readSourcedFilter reads the filter's chains: held where they read back
// as the last filter stood wrote them, absent where none of them is there, and
// unknown where the read fails or they differ, a filter not stood since the
// process started among them. In a table that carries a flag, an absent
// filter or one that differs names the flag, which says whether a write can
// mend the table.
func (p *netlinkPlatform) readSourcedFilter() SourcedFilter {
	unknown := func(err error) SourcedFilter { return SourcedFilter{State: "unknown", Error: err.Error()} }
	conn, err := nftables.Dial()
	if err != nil {
		return unknown(err)
	}
	defer conn.Close()
	tables, err := nftables.Tables(conn, nftables.Table)
	if err != nil {
		return unknown(err)
	}
	read, err := sourcedContents.Read(conn, tables, unix.NFPROTO_INET, sourcedScope)
	if err != nil {
		return unknown(err)
	}
	if !read.Held {
		return SourcedFilter{State: "absent", Error: read.Fault}
	}
	out := SourcedFilter{State: "held", Lines: len(read.Rules)}
	for _, rule := range read.Rules {
		if rule.Chain == sourcedCheck.Name && rule.Spec == sourcedDrop {
			out.Refused += rule.Packets
		}
	}
	fault := cmp.Or(read.Fault, "no filter stood since the start")
	if p.sourcedFilterStood.tun != "" {
		if fault, err = p.sourcedFilterStood.fault(conn, read); err != nil {
			fault = err.Error()
		}
	}
	if fault != "" {
		out.State, out.Error = "unknown", fault
	}
	return out
}

func (p *netlinkPlatform) clearSourcedFilter() error {
	// the watch stops ahead of the withdrawal, whose own notifications would
	// wake a pass, whatever the close of its monitor and socket returns
	unwatched := p.unwatchSourced()
	conn, err := nftables.Dial()
	if err != nil {
		return errors.Join(err, unwatched)
	}
	defer conn.Close()
	if _, err := p.sourcedFilterHeld.Withdraw(conn, sourcedScope); err != nil {
		return errors.Join(err, unwatched)
	}
	p.sourcedFilterStood = sourcedFilter{}
	return unwatched
}

// sourcedWatch is the socket the sourced filter is written through, whose own
// writes its monitor does not take, and the monitor of every other writer's
// change to the filter's chains, a rule in one or the table
type sourcedWatch struct {
	conn       *nftables.Conn
	monitor    *nftables.Monitor
	stop, done chan struct{}
}

// watchSourced is the socket the filter is written through, opening it with
// its monitor where none is open
func (p *netlinkPlatform) watchSourced() (*nftables.Conn, error) {
	if p.sourcedWatch != nil {
		return p.sourcedWatch.conn, nil
	}
	conn, err := nftables.Dial()
	if err != nil {
		return nil, err
	}
	monitor, err := nftables.OpenMonitor(conn, sourcedScope)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	w := &sourcedWatch{conn: conn, monitor: monitor, stop: make(chan struct{}), done: make(chan struct{})}
	go w.forward(monitor.Changed(), monitor.Missed(), p.monitor.wake)
	p.sourcedWatch = w
	return conn, nil
}

// forward wakes the reconciler on each change the monitor reports and on each
// it may have missed
func (w *sourcedWatch) forward(changed, missed <-chan struct{}, wake func()) {
	defer close(w.done)
	for {
		select {
		case <-w.stop:
			return
		case <-changed:
		case <-missed:
		}
		wake()
	}
}

func (p *netlinkPlatform) unwatchSourced() error {
	w := p.sourcedWatch
	if w == nil {
		return nil
	}
	p.sourcedWatch = nil
	close(w.stop)
	<-w.done
	return errors.Join(w.monitor.Close(), w.conn.Close())
}
