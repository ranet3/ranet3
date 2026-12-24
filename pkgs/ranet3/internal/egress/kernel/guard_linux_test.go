// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"testing"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/egress"
	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/netnstest"
	"ranet3.com/pkgs/ranet3/internal/nftables"
	"ranet3.com/pkgs/ranet3/schema"
)

//go:embed testdata/guard.golden
var guardGolden []byte

func TestGuardBatchAndStoppedLines(t *testing.T) {
	families := []uint8{egress.FamilyIPv4, egress.FamilyIPv6}
	rules := everyTranslation()
	answering := slices.Clone(rules)
	// two own addresses of IPv6's that translate, past one line for each prefix
	for _, own := range []string{"2001:db8::2/128", "2001:db8::3/128"} {
		answering = append(answering, Rule{Family: egress.FamilyIPv6, Direction: Local, Interface: "ranet3", From: netip.MustParsePrefix(own)})
	}
	for i, r := range answering {
		if r.Direction == Local && r.kind() == translating && !r.None {
			answering[i].Overlay = "192.0.2.0/25 192.0.2.128/26"
			if r.Family == egress.FamilyIPv6 {
				answering[i].Overlay = "3fff::/20"
			}
		}
	}
	every := []string{guardChains[0].Name, guardChains[1].Name, guardAnswers(egress.FamilyIPv4).Name, guardAnswers(egress.FamilyIPv6).Name}
	var out bytes.Buffer
	for _, form := range []struct {
		name  string
		rules []Rule
		held  []string
	}{{"no overlay", rules, nil}, {"an overlay in both families", answering, nil}, {"none over the chains of one", rules, every}} {
		batch, err := guardBatch(families, form.rules, form.held)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintln(&out, form.name)
		for _, request := range batch {
			fmt.Fprintf(&out, "  kind %#06x flags %#06x body %x\n", request.Kind, request.Flags, request.Body)
		}
	}
	if *update {
		if err := os.WriteFile(filepath.Join("testdata", "guard.golden"), out.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	} else if !bytes.Equal(out.Bytes(), guardGolden) {
		t.Errorf("guard transaction differs from testdata/guard.golden")
	}
	cfg := egress.Egress{Advertise: []schema.Prefix{schema.MustPrefix("0.0.0.0/0"), schema.MustPrefix("::/0")}, Translate: []egress.Class{{From: schema.MustPrefix("192.0.2.0/24"), To: egress.Translation{None: true}}}}
	rt := Runtime{Interface: "ranet3", MeshAddresses: []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")}}
	translator := newTranslator(cfg, rt, &fakeBackend{})
	desired, stopped := translator.desired(), translator.stopped()
	running, err := guardLines(desired)
	if err != nil {
		t.Fatal(err)
	}
	inactive, err := guardLines(stopped)
	if err != nil {
		t.Fatal(err)
	}
	same := func(a, b guardLine) bool {
		return a.chain == b.chain && a.Spec == b.Spec && slices.EqualFunc(a.Expressions, b.Expressions, bytes.Equal)
	}
	if !slices.EqualFunc(running, inactive, same) {
		t.Errorf("the guard's lines changed at a stop")
	}
	rt.Overlay = func() []netip.Prefix {
		return []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("2001:db8::/32")}
	}
	translator = newTranslator(cfg, rt, &fakeBackend{})
	if inactive, err = guardLines(translator.stopped()); err != nil {
		t.Fatal(err)
	}
	if !slices.EqualFunc(running, inactive, same) {
		t.Errorf("under an overlay the stopped guard's lines are other than without one")
	}
	if len(running) == 0 {
		t.Fatal("guard has no lines")
	}
}

// A write makes the answers chains its rules write and no other, and deletes
// each other one the table holds
func TestGuardDeletesNoChainItMakes(t *testing.T) {
	families := []uint8{egress.FamilyIPv4, egress.FamilyIPv6}
	count := func(batch []nftables.Request, want nftables.Request) (n int) {
		for _, r := range batch {
			if r.Kind == want.Kind && bytes.Equal(r.Body, want.Body) {
				n++
			}
		}
		return n
	}
	once := map[bool]int{true: 1}
	for _, overlay := range [][]string{nil, {"192.0.2.0/24"}, {"3fff::/20"}, {"192.0.2.0/24", "3fff::/20"}} {
		rt := Runtime{Interface: "ranet0", Steered: true, MeshAddresses: []netip.Addr{ownMesh[0].Addr(), ownMesh[1].Addr()}}
		overlayOf(overlay...)(&rt)
		rules := newTranslator(egress.Egress{}, rt, &fakeBackend{}).desired()
		for _, stands := range [][]uint8{nil, {egress.FamilyIPv4}, {egress.FamilyIPv6}, families} {
			held := []string{guardChains[0].Name, guardChains[1].Name}
			for _, family := range stands {
				held = append(held, guardAnswers(family).Name)
			}
			batch, err := guardBatch(families, rules, held)
			if err != nil {
				t.Fatal(err)
			}
			for _, family := range families {
				chain := guardAnswers(family)
				writes := slices.ContainsFunc(rules, func(r Rule) bool { return r.Family == family && r.Overlay != "" })
				made, deleted := count(batch, chain.Create(unix.NFPROTO_INET)), count(batch, chain.Delete(unix.NFPROTO_INET))
				if made != once[writes] || deleted != once[slices.Contains(stands, family) && !writes] {
					t.Errorf("under the overlay %v and over %v the write makes %s %d times and deletes it %d times", overlay, held, chain.Name, made, deleted)
				}
			}
		}
	}
}

// While a transaction makes a chain, a list of chains that another reader is
// taking can repeat some. A pass that reads the guard's so, or without one of
// them, writes the guard once more, and the next writes nothing. Where every list
// reads so, each pass still writes once.
func TestGuardWritesOnceMoreOverAListThatRepeatsChains(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the netlink network needs root in an empty namespace")
	}
	withdrawn := 0
	tr, _ := guardLab(t, "ranet0", overlayOf("192.0.2.0/24", "3fff::/20"), func(rt *Runtime) { rt.Withdraw = func() { withdrawn++ } })
	guard := tr.be.(*natTables).guard
	batch, written := guard.batch, 0
	guard.batch = func(requests []nftables.Request) error {
		written++
		return batch(requests)
	}
	// bend changes the names of as many lists as bent counts
	var bend func([]string) []string
	list, bent := guard.list, 0
	guard.list = func(conn *nftables.Conn, contents nftables.Contents) (nftables.Readback, error) {
		read, err := list(conn, contents)
		if bent > 0 {
			bent--
			read.Chains = bend(read.Chains)
		}
		return read, err
	}
	without := func(name string) func([]string) []string {
		return func(chains []string) []string {
			return slices.DeleteFunc(chains, func(chain string) bool { return chain == name })
		}
	}
	before := tr.Status()
	for _, c := range []struct {
		name string
		bend func([]string) []string
	}{
		{"with each chain twice", func(chains []string) []string { return slices.Repeat(chains, 2) }},
		{"with one chain twice", func(chains []string) []string { return append(chains, chains[0]) }},
		{"without the guard chain", without(guardChains[1].Name)},
		{"without an answers chain", without(guardAnswers(egress.FamilyIPv6).Name)},
	} {
		bend = c.bend
		// a pass that writes reads two lists, so these are one pass's first and every one of three
		for _, lists := range []int{1, 6} {
			bent, written, withdrawn = lists, 0, 0
			for pass := range 4 {
				if err := tr.reconcile(); err != nil {
					t.Fatalf("%d lists %s: pass %d: %v", lists, c.name, pass, err)
				}
				if want := min(pass+1, (lists+1)/2); written != want || withdrawn != 1 {
					t.Errorf("%d lists %s: past pass %d the guard was written %d times, want %d, and the exit withdrawn %d times, want once", lists, c.name, pass, written, want, withdrawn)
				}
			}
			if after := tr.Status(); after.Ready4 != before.Ready4 || after.Ready6 != before.Ready6 || after.Unready != before.Unready {
				t.Errorf("%d lists %s leave the exit ready %t and %t (%s), want %t and %t (%s)", lists, c.name, after.Ready4, after.Ready6, after.Unready, before.Ready4, before.Ready6, before.Unready)
			}
		}
	}
}

// chainsLab is a guardLab's exit under an overlay in both families. written
// counts the transactions the guard sends and withdrawn the withdrawals of the
// exit.
type chainsLab struct {
	tr                 *Translator
	guard              *sourceGuard
	overlay            []netip.Prefix
	written, withdrawn int
}

func newChainsLab(t *testing.T) *chainsLab {
	t.Helper()
	lab := &chainsLab{overlay: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("3fff::/20")}}
	lab.tr, _ = guardLab(t, "ranet0", func(rt *Runtime) {
		rt.Overlay = func() []netip.Prefix { return lab.overlay }
		rt.Withdraw = func() { lab.withdrawn++ }
	})
	lab.guard = lab.tr.be.(*natTables).guard
	batch := lab.guard.batch
	lab.guard.batch = func(requests []nftables.Request) error {
		lab.written++
		return batch(requests)
	}
	lab.withdrawn = 0
	return lab
}

// The turns of a chainsLab: a pass, one past the overlay's first prefix, IPv4's
// and then IPv6's, went, one past another program's delete of the translator's own
// table, and a stop
const (
	samePass   = "a pass"
	narrowPass = "a pass under one prefix less"
	barePass   = "a pass without the translator's table"
	stopPass   = "a stop"
)

func (l *chainsLab) turn(turn string) error {
	switch turn {
	case narrowPass:
		l.overlay = l.overlay[1:]
	case barePass:
		if err := l.guard.conn.Batch([]nftables.Request{nftables.DeleteTable(unix.NFPROTO_INET, nftables.Table)}); err != nil {
			return err
		}
	case stopPass:
		_, err := l.tr.stop()
		return err
	}
	return l.tr.reconcile()
}

// lose runs a narrowPass whose write of the guard loses its answers, taken by the
// host where committed holds, and whose readback after it fails
func (l *chainsLab) lose(t *testing.T, committed bool) {
	t.Helper()
	batch, read := l.guard.batch, l.guard.read
	l.guard.batch = func(requests []nftables.Request) error {
		// not ahead of the write, since the pass reads the guard there too
		l.guard.read = func([]Rule) (string, error) { return "", unix.ENOBUFS }
		if committed {
			if err := batch(requests); err != nil {
				return err
			}
		}
		return &nftables.CommitUnknown{Err: unix.ENOBUFS}
	}
	err := l.turn(narrowPass)
	if _, lost := errors.AsType[*nftables.CommitUnknown](err); !lost {
		t.Fatalf("the pass returned %v, want the error of a write whose answers were lost", err)
	}
	l.guard.batch, l.guard.read = batch, read
}

// stands fails the test unless the guard's table holds what turn writes and no
// other chain
func (l *chainsLab) stands(t *testing.T, turn string) {
	t.Helper()
	rules := l.tr.desired()
	if turn == stopPass {
		rules = l.tr.stopped()
	}
	fault, err := l.guard.Read(rules)
	if err != nil || fault != "" {
		t.Errorf("past %s the guard reads fault %q (%v)", turn, fault, err)
	}
}

// The guard takes out in one write the chains its rules no longer hold
func TestGuardTakesItsChainsOutInOneWrite(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the netlink network needs root in an empty namespace")
	}
	for _, turn := range []string{narrowPass, stopPass} {
		t.Run(turn, func(t *testing.T) {
			lab := newChainsLab(t)
			if err := lab.turn(turn); err != nil || lab.written != 1 || lab.withdrawn != 0 {
				t.Errorf("it answered %v past %d writes and withdrew the exit %d times, want one write and no withdrawal", err, lab.written, lab.withdrawn)
			}
			lab.stands(t, turn)
		})
	}
}

// A pass that starts over the guard past a write of unknown outcome, and finds the
// translator's own chains as written, leaves them and their counters, so it reports
// no refused packet an earlier pass reported. A later pass that writes those chains
// anew counts from zero again, though it cannot read them back.
func TestGuardStartsOverBesideTheRefusalsAPassReported(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the netlink network needs root in an empty namespace")
	}
	lab, bus, run := newChainsLab(t), events.New(), nftRun(t)
	lab.tr.rt.Events = bus
	limit := regexp.MustCompile(`(?m)^\s*(.*ct count over.* counter )packets 0 bytes 0( .*) # handle (\d+)$`)
	// refuse puts three packets in the counter of the limit's line, which holds none
	refuse := func() {
		t.Helper()
		line := limit.FindStringSubmatch(run("-a", "list chain inet ranet3 forward"))
		if line == nil {
			t.Fatal("the forward chain lists no limit without a packet")
		}
		run("replace rule inet ranet3 forward handle " + line[3] + " " + line[1] + "packets 3 bytes 84" + line[2])
	}
	refuse()
	reported := func(turn string, want ...string) {
		t.Helper()
		var got []string
		for _, event := range bus.Recorded(func(kind, _ string, _ []slog.Attr) bool { return kind == "egress.refused" }, 0) {
			got = append(got, event.Attrs["family"]+" "+event.Attrs["refused"])
		}
		if !slices.Equal(got, want) {
			t.Errorf("past %s the refusals reported are %q, want %q", turn, got, want)
		}
	}
	if err := lab.turn(samePass); err != nil {
		t.Fatal(err)
	}
	reported("a pass that writes nothing", "ipv4 3")
	lab.lose(t, false)
	if err := lab.turn(samePass); err != nil {
		t.Fatal(err)
	}
	reported("the pass that starts over the guard", "ipv4 3")
	run("flush chain inet ranet3 forward")
	batch, read := lab.guard.batch, lab.guard.read
	lab.guard.batch = func(requests []nftables.Request) error {
		lab.guard.read = func([]Rule) (string, error) { return "", unix.ENOBUFS }
		return batch(requests)
	}
	if err := lab.turn(samePass); !errors.Is(err, unix.ENOBUFS) {
		t.Fatalf("the pass that writes the chains anew returned %v, want its failed readback, %v", err, unix.ENOBUFS)
	}
	lab.guard.batch, lab.guard.read = batch, read
	refuse()
	if err := lab.turn(samePass); err != nil {
		t.Fatal(err)
	}
	reported("the pass after the one that writes the chains anew", "ipv4 3", "ipv4 3")
}

// Past a write whose outcome is unknown the guard's table holds that write's
// chains or those before it. The guard then starts over the table at its next
// write, which neither names a chain that went nor leaves one. A pass that writes
// the translator's own table alone first takes the guard's as that write left it.
func TestGuardStartsOverPastAWriteOfUnknownOutcome(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the netlink network needs root in an empty namespace")
	}
	for _, committed := range []bool{false, true} {
		for _, turns := range [][]string{{stopPass}, {samePass, stopPass}, {narrowPass, stopPass}, {barePass, stopPass}} {
			t.Run(fmt.Sprintf("committed %t, then %q", committed, turns), func(t *testing.T) {
				lab := newChainsLab(t)
				lab.lose(t, committed)
				for _, turn := range turns {
					if err := lab.turn(turn); err != nil {
						t.Errorf("%s answered %v", turn, err)
					}
					lab.stands(t, turn)
				}
			})
		}
	}
}

func TestGuardAmbiguousWriteReadback(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the netlink network needs root in an empty namespace")
	}
	for _, committed := range []bool{false, true} {
		name := "not committed"
		if committed {
			name = "committed"
		}
		t.Run(name, func(t *testing.T) {
			netnstest.EnterEmpty(t)
			rt := Runtime{Interface: "ranet0", Steered: true, Forwarding: func() (*bool, *bool) { return new(true), new(true) }, Sysctl: readsNothing, Hooks: unheard}
			be, err := newBackend(egress.Egress{}, rt)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = be.Close() })
			n := be.(*natTables)
			rules := newTranslator(egress.Egress{}, rt, be).desired()
			actual := n.guard.batch
			calls := 0
			n.guard.batch = func(requests []nftables.Request) error {
				calls++
				if calls == 1 {
					if committed {
						if err := actual(requests); err != nil {
							return err
						}
					}
					return unix.ENOBUFS
				}
				return actual(requests)
			}
			err = be.Apply(rules, false)
			if committed {
				if err != nil {
					t.Fatalf("committed guard write was not recovered: %v", err)
				}
			} else {
				if err == nil || n.guard.started {
					t.Fatalf("uncommitted guard write admitted the translator: %v", err)
				}
				if held := ownTables(t); !slices.Equal(held, []string{guardTable}) {
					t.Errorf("after an uncommitted guard write the host holds %v, want the guard's table alone", held)
				}
				if err := be.Apply(rules, false); err != nil {
					t.Fatalf("guard did not recover on retry: %v", err)
				}
			}
			if calls != 1 && committed || calls != 2 && !committed {
				t.Fatalf("guard wrote %d times", calls)
			}
			if fault, err := n.guard.Read(rules); err != nil || fault != "" {
				t.Fatalf("guard readback fault %q (%v)", fault, err)
			}
			tables, err := nftables.Tables(n.conn, nftables.Table)
			if err != nil {
				t.Fatal(err)
			}
			if _, present := tables[unix.NFPROTO_INET]; !present {
				t.Fatal("translator rules were not installed")
			}
		})
	}
}

func TestGuardRetryAfterCommittedWriteWithFailedReadback(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the netlink network needs root in an empty namespace")
	}
	for _, changed := range []bool{false, true} {
		name := "adopt"
		if changed {
			name = "replace"
		}
		t.Run(name, func(t *testing.T) {
			netnstest.EnterEmpty(t)
			rt := Runtime{Interface: "ranet0", Steered: true, Forwarding: func() (*bool, *bool) { return new(true), new(true) }, Sysctl: readsNothing, Hooks: unheard}
			be, err := newBackend(egress.Egress{}, rt)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = be.Close() })
			n := be.(*natTables)
			rules := newTranslator(egress.Egress{}, rt, be).desired()
			actual := n.guard.batch
			writes := 0
			n.guard.batch = func(requests []nftables.Request) error {
				writes++
				if err := actual(requests); err != nil {
					return err
				}
				if writes == 1 {
					return unix.ENOBUFS
				}
				return nil
			}
			reads := 0
			n.guard.read = func(desired []Rule) (string, error) {
				reads++
				if reads == 1 {
					return "", unix.ENOBUFS
				}
				return n.guard.Read(desired)
			}
			if err := be.Apply(rules, false); err == nil || n.guard.started {
				t.Fatalf("failed guard readback admitted translation: %v", err)
			}
			if changed {
				if err := n.guard.conn.Batch([]nftables.Request{guardChains[1].Flush(unix.NFPROTO_INET)}); err != nil {
					t.Fatal(err)
				}
			}
			if err := be.Apply(rules, false); err != nil {
				t.Fatalf("guard retry did not admit translation: %v", err)
			}
			wantWrites := 1
			if changed {
				wantWrites++
			}
			if !n.guard.started || reads != 2 || writes != wantWrites {
				t.Fatalf("guard started %t, read %d times, wrote %d times", n.guard.started, reads, writes)
			}
			if fault, err := n.guard.Read(rules); err != nil || fault != "" {
				t.Fatalf("guard readback fault %q (%v)", fault, err)
			}
			tables, err := nftables.Tables(n.conn, nftables.Table)
			if err != nil {
				t.Fatal(err)
			}
			if _, present := tables[unix.NFPROTO_INET]; !present {
				t.Fatal("translator rules were not installed")
			}
		})
	}
}

// ownMesh is the exit's own mesh addresses in a guardLab, IPv4's and IPv6's in
// turn
var ownMesh = []netip.Prefix{
	netip.MustParsePrefix("192.0.2.1/32"), netip.MustParsePrefix("3fff::1/128"),
	netip.MustParsePrefix("192.0.2.2/32"), netip.MustParsePrefix("3fff::2/128"),
}

// ownMeshOf is ownMesh's addresses in the family i counts, IPv4 at 0
func ownMeshOf(i int) []netip.Addr { return []netip.Addr{ownMesh[i].Addr(), ownMesh[i+2].Addr()} }

// guardNetwork is a guardLab's network, whose exit has yet to start
func guardNetwork(t *testing.T, link string) *netnstest.Thread {
	t.Helper()
	netnstest.EnterEmpty(t)
	far := netnstest.StartThread(t)
	netlink, err := netnstest.OpenNetlink()
	if err != nil {
		t.Fatal(err)
	}
	defer netlink.Close()
	p := netip.MustParsePrefix
	if err := errors.Join(
		netlink.AddVeth("ranet0", "leaf0", 0, far.Path),
		netlink.AddVeth("up0", "far0", 0, far.Path),
		netlink.AddAddresses(link, ownMesh...),
		netlink.AddAddresses("up0", p("203.0.113.1/24"), p("2001:db8:1::1/64")),
		netlink.AddAddresses("ranet0", p("198.51.100.1/24"), p("2001:db8:2::1/64")),
	); err != nil {
		t.Fatalf("make the exit's links: %v", err)
	}
	if err := far.Do(func() error {
		there, err := netnstest.OpenNetlink()
		if err != nil {
			return err
		}
		defer there.Close()
		end, err := net.InterfaceByName("far0")
		if err != nil {
			return err
		}
		return errors.Join(there.AddAddresses("far0", p("203.0.113.9/24"), p("2001:db8:1::9/64"), p("3fff::9/64")),
			there.AddAddresses("leaf0", p("198.51.100.9/24"), p("2001:db8:2::9/64")),
			there.RouteVia(end.Index, p("0.0.0.0/0"), netip.MustParseAddr("203.0.113.1")))
	}); err != nil {
		t.Fatalf("address the far end: %v", err)
	}
	return far
}

// guardLab makes this test's namespace an exit's under options, whose link holds
// ownMesh and whose uplink is up0, and runs its first pass. The far end of up0,
// at 203.0.113.9, 2001:db8:1::9 and 3fff::9, and a leaf behind ranet0, at
// 198.51.100.9 and 2001:db8:2::9, are in the namespace of the thread it
// answers, which routes back through the uplink.
func guardLab(t *testing.T, link string, options ...func(*Runtime)) (*Translator, *netnstest.Thread) {
	t.Helper()
	far := guardNetwork(t, link)
	return guardExit(t, options...), far
}

// guardExit starts a guardLab's exit under options and runs its first pass
func guardExit(t *testing.T, options ...func(*Runtime)) *Translator {
	t.Helper()
	rt := Runtime{Interface: "ranet0", Steered: true, Forwarding: func() (*bool, *bool) { return new(true), new(true) }, Sysctl: readsNothing, Hooks: unheard}
	for _, own := range ownMesh {
		rt.MeshAddresses = append(rt.MeshAddresses, own.Addr())
	}
	for _, option := range options {
		option(&rt)
	}
	be, err := newBackend(egress.Egress{}, rt)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = be.Close() })
	tr := newTranslator(egress.Egress{}, rt, be)
	if err := tr.reconcile(); err != nil {
		t.Fatalf("the first pass: %v", err)
	}
	return tr
}
