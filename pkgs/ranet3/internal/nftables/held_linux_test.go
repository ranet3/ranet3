// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package nftables

import (
	"errors"
	"os"
	"os/exec"
	"reflect"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/netlink"
	"ranet3.com/pkgs/ranet3/internal/netnstest"
)

// heldTable is a table holding an owner's chain mine, another writer's
// chain other and a named verdict map, object map and counter of another
// writer's, and of the owner's: the chains loose and free, which only
// mine and loose go to, jumped, which other jumps to, and mapped, which the
// verdict map holds, the set freeset, which only mine reads, lookedup and
// added, which other looks up and adds to, and objects, the object map, which
// other reads, the ct timeout freeobj, which only mine attaches and whose name
// the counter other counts by shares, attached, which other attaches, and
// inmap, which the object map holds
const heldTable = `table inet ranet3 {
	ct timeout freeobj { protocol udp; l3proto ip; policy = { unreplied: 120s, replied: 120s }; }
	ct timeout attached { protocol udp; l3proto ip; policy = { unreplied: 120s, replied: 120s }; }
	ct timeout inmap { protocol udp; l3proto ip; policy = { unreplied: 120s, replied: 120s }; }
	counter freeobj { }
	set freeset { type ipv4_addr; }
	set lookedup { type ipv4_addr; }
	set added { type ipv4_addr; flags dynamic; }
	chain free { }
	chain loose { jump free; }
	chain jumped { }
	chain mapped { }
	map verdicts { type inet_service : verdict; elements = { 80 : jump mapped } }
	chain mine { jump free; ip saddr @freeset accept; meta l4proto udp ct timeout set "freeobj"; }
	chain other { jump jumped; ip saddr @lookedup accept; add @added { ip saddr }; meta l4proto udp ct timeout set "attached"; counter name "freeobj"; }
}
`

// What holds a chain, a set or a ct timeout once the owner's chains are flushed
// is another writer's rule or named map for a chain, its lookup, dynset or
// objref map for a set, and its objref or a map's element for a ct timeout,
// while a rule of a chain the owner flushes holds nothing, nor does an objref of
// an object of another type under the timeout's name.
func TestNftablesFindsWhatHoldsAnObject(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	netnstest.EnterEmpty(t)
	nft, err := exec.LookPath("nft")
	if err != nil {
		t.Fatal("the table is written through nft, which is not on the path")
	}
	load := exec.Command(nft, "-f", "-")
	load.Stdin = strings.NewReader(heldTable)
	if out, err := load.CombinedOutput(); err != nil {
		t.Fatalf("nft -f: %v\n%s", err, out)
	}
	conn := dial(t)
	// nft writes no map of ct timeouts, so the object map is made by its requests
	objects, err := Set{Table: Table, Name: "objects", ID: 1, KeyType: TypeInetService, KeyLen: 2, Flags: unix.NFT_SET_OBJECT}.Create(unix.NFPROTO_INET)
	if err != nil {
		t.Fatal(err)
	}
	objects.Body = PutAttrBE32(objects.Body, unix.NFTA_SET_OBJ_TYPE, unix.NFT_OBJECT_CT_TIMEOUT)
	element := netlink.PutAttr(nil, unix.NFTA_SET_ELEM_KEY|unix.NLA_F_NESTED, netlink.PutAttr(nil, unix.NFTA_DATA_VALUE, []byte{0, 53}))
	element = netlink.PutAttrString(element, unix.NFTA_SET_ELEM_OBJREF, "inmap")
	elements := netlink.PutAttrString(netlink.PutAttrString(PutNfgenmsg(nil, unix.NFPROTO_INET), unix.NFTA_SET_ELEM_LIST_TABLE, Table), unix.NFTA_SET_ELEM_LIST_SET, "objects")
	elements = netlink.PutAttr(elements, unix.NFTA_SET_ELEM_LIST_ELEMENTS|unix.NLA_F_NESTED, netlink.PutAttr(nil, unix.NFTA_LIST_ELEM|unix.NLA_F_NESTED, element))
	if err := conn.Batch([]Request{objects, {Kind: Command(unix.NFT_MSG_NEWSETELEM), Flags: unix.NLM_F_CREATE, Body: elements}}); err != nil {
		t.Fatalf("make the map of objects: %v", err)
	}
	// other's rule attaching the timeout its UDP destination port maps to in objects
	mapped := PutAttrBE32(nil, unix.NFTA_OBJREF_SET_SREG, unix.NFT_REG_1)
	mapped = netlink.PutAttrString(mapped, unix.NFTA_OBJREF_SET_NAME, "objects")
	reads, err := Chain{Table: Table, Name: "other"}.Rule(unix.NFPROTO_INET, "udp dport map @objects", [][]byte{TransportLoad(2, 2), Expression("objref", mapped)})
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.Batch([]Request{reads}); err != nil {
		t.Fatalf("write the rule reading the map of objects: %v", err)
	}
	uses := map[string]uint32{}
	dumped, err := conn.Dump(Command(unix.NFT_MSG_GETOBJ), netlink.PutAttrString(PutNfgenmsg(nil, unix.NFPROTO_INET), unix.NFTA_OBJ_TABLE, Table))
	if err != nil {
		t.Fatal(err)
	}
	for _, reply := range dumped {
		if timeout, ok := DecodeTimeout(reply); ok {
			uses[timeout.Name] = objectUse(reply)
		}
	}
	owner := Scope{Chains: []string{"mine", "loose", "free", "jumped", "mapped"}}
	for _, c := range []struct{ kind, name, by string }{
		{"chain", "loose", ""}, {"chain", "free", ""}, {"chain", "jumped", "chain other"}, {"chain", "mapped", "map verdicts"},
		{"set", "freeset", ""}, {"set", "lookedup", "chain other"}, {"set", "added", "chain other"}, {"set", "objects", "chain other"},
		{"ct timeout", "freeobj", ""}, {"ct timeout", "attached", "chain other"}, {"ct timeout", "inmap", "a map"},
	} {
		if got, err := hold(conn, unix.NFPROTO_INET, Table, c.kind, c.name, uses[c.name], owner.chain); err != nil || got.by != c.by {
			t.Errorf("%s %s is held by %q (%v), want %q", c.kind, c.name, got.by, err, c.by)
		}
	}
}

// bindingTo is another writer's transaction that makes a binding chain under
// name holding line, and binds it by a goto at the head of from
func bindingTo(t *testing.T, from Chain, name string, line [][]byte) []Request {
	t.Helper()
	chain := Chain{Table: Table, Name: name, Hook: NoHook}
	create := chain.Create(unix.NFPROTO_INET)
	create.Body = PutAttrBE32(create.Body, chainFlags, chainBinding)
	held, err := chain.Rule(unix.NFPROTO_INET, "theirs", line)
	if err != nil {
		t.Fatal(err)
	}
	return []Request{create, held, headLine(t, from, [][]byte{Goto(name)})}
}

// headLine is another writer's line at the head of chain
func headLine(t *testing.T, chain Chain, line [][]byte) Request {
	t.Helper()
	rule, err := chain.Rule(unix.NFPROTO_INET, "theirs", line)
	if err != nil {
		t.Fatal(err)
	}
	// with no NLM_F_APPEND nf_tables puts the line at the head of the chain
	rule.Flags = unix.NLM_F_CREATE
	return rule
}

// sendLoopback sends one datagram from 127.0.0.1 to 127.0.0.2, which a drop at
// output refuses with EPERM
func sendLoopback() error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	return unix.Sendto(fd, []byte("probe"), 0, &unix.SockaddrInet4{Port: 9, Addr: [4]byte{127, 0, 0, 2}})
}

// A binding chain under a name of the owner's that another writer binds from a
// chain of its own is no chain the owner's transaction flushes, so the regular
// chain it goes to and the set it reads are held by it, named by the chain that
// binds it, and the regular chain stays through the withdrawal. Nor is a
// regular chain of that writer's that a line of the owner's chain goes to, so a
// set it reads is held by it. The withdrawal commits, and takes out the drop
// that writer put at the head of the owner's chain.
func TestNftablesCountsABindingChainFlushedOnlyWithItsBinder(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	netnstest.EnterEmpty(t)
	conn, another := dial(t), dial(t)
	mine := Chain{Table: Table, Name: "mine", Type: "filter", Hook: unix.NF_INET_LOCAL_OUT, Priority: 0}
	other := Chain{Table: Table, Name: "other", Type: "filter", Hook: unix.NF_INET_LOCAL_OUT, Priority: 1}
	if err := conn.Batch([]Request{NewTable(unix.NFPROTO_INET, Table), mine.Create(unix.NFPROTO_INET)}); err != nil {
		t.Fatalf("the owner's chain: %v", err)
	}
	reading := Chain{Table: Table, Name: "reading", Hook: NoHook}
	oldset := Set{Table: Table, Name: "oldset", ID: 1, KeyType: TypeIPv4Addr, KeyLen: 4}
	madeSet, err := oldset.Create(unix.NFPROTO_INET)
	if err != nil {
		t.Fatal(err)
	}
	boundset := Set{Table: Table, Name: "boundset", ID: 2, KeyType: TypeIPv4Addr, KeyLen: 4}
	madeBound, err := boundset.Create(unix.NFPROTO_INET)
	if err != nil {
		t.Fatal(err)
	}
	looksUp := func(set Set) [][]byte {
		return slices.Concat(NFProto(unix.NFPROTO_IPV4), [][]byte{DestinationLoad(unix.NFPROTO_IPV4), Lookup(set, false)})
	}
	reads, err := reading.Rule(unix.NFPROTO_INET, "theirs", looksUp(oldset))
	if err != nil {
		t.Fatal(err)
	}
	requests := slices.Concat([]Request{other.Create(unix.NFPROTO_INET), Chain{Table: Table, Name: "kept", Hook: NoHook}.Create(unix.NFPROTO_INET)},
		[]Request{reading.Create(unix.NFPROTO_INET), madeSet, madeBound, reads, headLine(t, mine, [][]byte{Goto(reading.Name)})},
		bindingTo(t, other, "bound", [][]byte{Goto("kept")}), bindingTo(t, other, "looking", looksUp(boundset)), []Request{headLine(t, mine, CountedDrop())})
	if err := another.Batch(requests); err != nil {
		t.Fatalf("another writer's chains, binding chains, set and drop: %v", err)
	}
	if err := sendLoopback(); !errors.Is(err, unix.EPERM) {
		t.Fatalf("with the drop a datagram left with %v, want EPERM", err)
	}
	owner := Scope{Chains: []string{"mine", "bound", "looking", "kept"}}
	for _, c := range []struct{ kind, name, by string }{
		{"chain", "bound", "chain other"}, {"chain", "kept", "chain other"}, {"set", oldset.Name, "chain reading"}, {"set", boundset.Name, "chain other"},
	} {
		if got, err := hold(conn, unix.NFPROTO_INET, Table, c.kind, c.name, 0, owner.chain); err != nil || got.by != c.by {
			t.Errorf("%s %s is held by %q (%v), want %q", c.kind, c.name, got.by, err, c.by)
		}
	}
	var hold Hold
	if _, err := hold.Withdraw(conn, owner); err != nil {
		t.Errorf("the withdrawal: %v", err)
	}
	if err := sendLoopback(); err != nil {
		t.Errorf("after the withdrawal a datagram left with %v, want sent", err)
	}
	if names := chainNames(t, conn); !slices.Equal(names, []string{"other", "kept", "reading", "bound", "looking"}) {
		t.Errorf("after the withdrawal the table holds the chains %v, want other, kept, reading, bound and looking", names)
	}
}

// chainNames is the name of every chain of Table a dump lists, binding chains
// among them
func chainNames(t *testing.T, conn *Conn) []string {
	t.Helper()
	replies, err := conn.Dump(Command(unix.NFT_MSG_GETCHAIN), PutNfgenmsg(nil, unix.NFPROTO_INET))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, reply := range replies {
		if table, name, _, _, _ := DecodeChain(reply); table == Table {
			out = append(out, name)
		}
	}
	return out
}

// A binding chain another writer makes under an owner's name is left out of
// what TableChains lists. A flush of the owner's chain takes out the binding
// chain a line in it binds and keeps the one a line in another writer's chain
// binds, and a withdrawal of names some of which binding chains carry commits
// the same way.
func TestNftablesLeavesWhatItsFlushTakesOutToIt(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	netnstest.EnterEmpty(t)
	conn, another := dial(t), dial(t)
	mine := Chain{Table: Table, Name: "mine", Type: "filter", Hook: unix.NF_INET_LOCAL_OUT, Priority: 0}
	other := Chain{Table: Table, Name: "other", Type: "filter", Hook: unix.NF_INET_LOCAL_OUT, Priority: 1}
	if err := conn.Batch([]Request{NewTable(unix.NFPROTO_INET, Table), mine.Create(unix.NFPROTO_INET)}); err != nil {
		t.Fatalf("the owner's chain: %v", err)
	}
	requests := slices.Concat([]Request{other.Create(unix.NFPROTO_INET)},
		bindingTo(t, mine, "gone", CountedDrop()), bindingTo(t, other, "kept", CountedDrop()))
	if err := another.Batch(requests); err != nil {
		t.Fatalf("another writer's binding chains: %v", err)
	}
	if listed, err := TableChains(conn, unix.NFPROTO_INET, Table); err != nil || !slices.Equal(listed, []string{"mine", "other"}) {
		t.Errorf("TableChains lists %v (%v), want mine and other", listed, err)
	}
	if err := conn.Batch([]Request{mine.Flush(unix.NFPROTO_INET)}); err != nil {
		t.Errorf("the owner's transaction: %v", err)
	}
	if names := chainNames(t, conn); !slices.Equal(names, []string{"mine", "other", "kept"}) {
		t.Errorf("after the owner's transaction the table holds the chains %v, want mine, other and kept", names)
	}
	if err := another.Batch(bindingTo(t, mine, "again", CountedDrop())); err != nil {
		t.Fatalf("another writer's binding chain again: %v", err)
	}
	var hold Hold
	if _, err := hold.Withdraw(conn, Scope{Chains: []string{"mine", "gone", "again", "kept"}}); err != nil {
		t.Fatalf("the withdrawal: %v", err)
	}
	if names := chainNames(t, conn); !slices.Equal(names, []string{"other", "kept"}) {
		t.Errorf("after the withdrawal the table holds the chains %v, want other and kept", names)
	}
}

// A stale object's fault says what holds it and until when, where anything does
func TestHoldingSaysHowLongAnObjectStays(t *testing.T) {
	const fault = "its object reads back otherwise"
	for _, c := range []struct {
		held heldBy
		want string
	}{
		{heldBy{kind: "chain"}, fault},
		{heldBy{"chain", "chain other"}, fault + ", and chain other holds a rule going to it, so it stays until that rule goes"},
		{heldBy{"chain", "map verdicts"}, fault + ", and map verdicts holds an element going to it, so it stays until that element goes"},
		{heldBy{"set", "chain other"}, fault + ", and chain other holds a rule using it, so it stays until that rule goes"},
		{heldBy{"ct timeout", "a map"}, fault + ", and a map holds an element using it, so it stays until that element goes"},
	} {
		if got := c.held.stays(fault); got != c.want {
			t.Errorf("%+v reads %q, want %q", c.held, got, c.want)
		}
	}
}

// staleTable holds, beside the owner's chain mine, a regular chain c where the
// owner writes a base chain, the sets s with a size, small with a size of one,
// f with no interval flag and free with a size, and the ct timeouts t and m
// with other timeouts and p of another protocol than the owner writes: another
// writer's chain other goes to c, uses s, small and f and attaches t and p,
// mine alone uses free, and no rule attaches m
const staleTable = `table inet ranet3 {
	ct timeout t { protocol udp; l3proto ip; policy = { unreplied: 30s, replied: 30s }; }
	ct timeout m { protocol udp; l3proto ip; policy = { unreplied: 30s, replied: 30s }; }
	ct timeout p { protocol tcp; l3proto ip; policy = { established: 100s }; }
	set s { type ipv4_addr; size 10; }
	set small { type ipv4_addr; size 1; }
	set f { type ipv4_addr; }
	set free { type ipv4_addr; size 10; }
	chain c { }
	chain mine { ip daddr @free accept; ip daddr @s accept; }
	chain other { jump c; ip saddr @s accept; ip saddr @small accept; ip saddr @f accept; meta l4proto udp ct timeout set "t"; meta l4proto tcp ct timeout set "p"; }
}
`

// A stale chain, set or ct timeout another writer's rule holds reads back with
// what holds it, and stays stale, but for a set that differs in its size alone
// where that size holds the owner's elements, and a ct timeout in its timeouts
// alone, which the read leaves out of stale, the timeout m among them, which
// an element of another writer's map of objects alone holds, so the owner's
// transaction over m with its create commits. A set whose size is below the
// count of the owner's elements stays stale with its holder named. One only
// the owner's own chain uses stays stale with no holder. The owner's
// transaction over what stays stale is refused, and once the other writer's
// chain is flushed every one of them reads stale with no holder and the
// transaction commits.
func TestNftablesReadNamesWhatHoldsAStaleObject(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	netnstest.EnterEmpty(t)
	nft, err := exec.LookPath("nft")
	if err != nil {
		t.Fatal("the table is written through nft, which is not on the path")
	}
	load := exec.Command(nft, "-f", "-")
	load.Stdin = strings.NewReader(staleTable)
	if out, err := load.CombinedOutput(); err != nil {
		t.Fatalf("nft -f: %v\n%s", err, out)
	}
	conn := dial(t)
	// nft writes no map of ct timeouts, so the object map is made by its requests
	objects, err := Set{Table: Table, Name: "objects", ID: 1, KeyType: TypeInetService, KeyLen: 2, Flags: unix.NFT_SET_OBJECT}.Create(unix.NFPROTO_INET)
	if err != nil {
		t.Fatal(err)
	}
	objects.Body = PutAttrBE32(objects.Body, unix.NFTA_SET_OBJ_TYPE, unix.NFT_OBJECT_CT_TIMEOUT)
	element := netlink.PutAttr(nil, unix.NFTA_SET_ELEM_KEY|unix.NLA_F_NESTED, netlink.PutAttr(nil, unix.NFTA_DATA_VALUE, []byte{0, 53}))
	element = netlink.PutAttrString(element, unix.NFTA_SET_ELEM_OBJREF, "m")
	elements := netlink.PutAttrString(netlink.PutAttrString(PutNfgenmsg(nil, unix.NFPROTO_INET), unix.NFTA_SET_ELEM_LIST_TABLE, Table), unix.NFTA_SET_ELEM_LIST_SET, "objects")
	elements = netlink.PutAttr(elements, unix.NFTA_SET_ELEM_LIST_ELEMENTS|unix.NLA_F_NESTED, netlink.PutAttr(nil, unix.NFTA_LIST_ELEM|unix.NLA_F_NESTED, element))
	if err := conn.Batch([]Request{objects, {Kind: Command(unix.NFT_MSG_NEWSETELEM), Flags: unix.NLM_F_CREATE, Body: elements}}); err != nil {
		t.Fatalf("make the map of objects: %v", err)
	}
	c := Chain{Table: Table, Name: "c", Type: "filter", Hook: unix.NF_INET_LOCAL_OUT, Priority: 0}
	mine := Chain{Table: Table, Name: "mine", Hook: NoHook}
	set := func(name string, flags uint32) Set {
		return Set{Table: Table, Name: name, ID: 1, KeyType: TypeIPv4Addr, KeyLen: 4, Flags: flags}
	}
	s, f, free := set("s", 0), set("f", unix.NFT_SET_INTERVAL), set("free", 0)
	timeout := func(name string) Timeout {
		return Timeout{Table: Table, Name: name, L3Proto: unix.NFPROTO_IPV4, L4Proto: unix.IPPROTO_UDP, Policy: []uint32{120, 120}}
	}
	contents := Contents{Chains: []Chain{c, mine}, Sets: []Set{s, f, free}, Timeouts: []Timeout{timeout("t"), timeout("p")}}
	read := func(of Contents) Readback {
		t.Helper()
		tables, err := Tables(conn, Table)
		if err != nil {
			t.Fatal(err)
		}
		read, err := of.Read(conn, tables, unix.NFPROTO_INET, contents.Scope())
		if err != nil {
			t.Fatal(err)
		}
		return read
	}
	rule := ", and chain other holds a rule using it, so it stays until that rule goes"
	two := []Interval{Key([]byte{192, 0, 2, 1}), Key([]byte{192, 0, 2, 2})}
	for _, x := range []struct {
		name  string
		of    Contents
		stale bool
		held  string
	}{
		{"chain c", Contents{Chains: []Chain{c}}, true, ", and chain other holds a rule going to it, so it stays until that rule goes"},
		{"set s", Contents{Sets: []Set{s}}, false, rule},
		{"set s of size 10 for two elements", Contents{Sets: []Set{s}, Elements: map[string][]Interval{"s": two}}, false, rule},
		{"set small of size 1 for two elements", Contents{Sets: []Set{set("small", 0)}, Elements: map[string][]Interval{"small": two}}, true, rule},
		{"set f", Contents{Sets: []Set{f}}, true, rule},
		{"set free", Contents{Sets: []Set{free}}, true, `size 0 and comment "" were written`},
		{"ct timeout t", Contents{Timeouts: []Timeout{timeout("t")}}, false, rule},
		{"ct timeout p", Contents{Timeouts: []Timeout{timeout("p")}}, true, rule},
		{"ct timeout m", Contents{Timeouts: []Timeout{timeout("m")}}, false, ", and a map holds an element using it, so it stays until that element goes"},
	} {
		if got := read(x.of); got.Remake() != x.stale || !strings.HasSuffix(got.Fault, x.held) {
			t.Errorf("%s reads back with %q, stale %v, want stale %v and a fault ending %q", x.name, got.Fault, got.Remake(), x.stale, x.held)
		}
	}
	mapped := Contents{Timeouts: []Timeout{timeout("m")}}
	if err := conn.Batch(append(mapped.Rewrite(unix.NFPROTO_INET, read(mapped).Stale), timeout("m").Create(unix.NFPROTO_INET))); err != nil {
		t.Errorf("the owner's transaction over ct timeout m with its create: %v", err)
	}
	got := read(contents)
	want := Contents{Chains: []Chain{c}, Sets: []Set{f, free}, Timeouts: []Timeout{timeout("p")}}
	if !reflect.DeepEqual(got.Stale, want) {
		t.Errorf("the owner's read finds stale %+v, want %+v", got.Stale, want)
	}
	if err := conn.Batch(contents.Rewrite(unix.NFPROTO_INET, got.Stale)); !errors.Is(err, unix.EBUSY) {
		t.Errorf("the owner's transaction over what reads stale: %v, want %v", err, unix.EBUSY)
	}
	if err := conn.Batch([]Request{Chain{Table: Table, Name: "other"}.Flush(unix.NFPROTO_INET)}); err != nil {
		t.Fatalf("another writer flushes its chain: %v", err)
	}
	got = read(contents)
	want = Contents{Chains: []Chain{c}, Sets: []Set{s, f, free}, Timeouts: []Timeout{timeout("t"), timeout("p")}}
	if !reflect.DeepEqual(got.Stale, want) || strings.Contains(got.Fault, "holds") {
		t.Errorf("with the other chain flushed the owner's read finds stale %+v with %q, want %+v and no holder", got.Stale, got.Fault, want)
	}
	if err := conn.Batch(contents.Rewrite(unix.NFPROTO_INET, got.Stale)); err != nil {
		t.Errorf("with the other chain flushed the owner's transaction: %v", err)
	}
}

// A stale chain that a rule another writer put in one of the owner's own
// chains goes to reads back with that chain of the owner's as what holds it,
// since Rewrite deletes a stale chain before it flushes any, and the owner's
// transaction is refused
func TestNftablesReadNamesTheOwnersChainThatHoldsAStaleChain(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	netnstest.EnterEmpty(t)
	nft, err := exec.LookPath("nft")
	if err != nil {
		t.Fatal("the table is written through nft, which is not on the path")
	}
	load := exec.Command(nft, "-f", "-")
	load.Stdin = strings.NewReader("table inet ranet3 {\n\tchain c { }\n\tchain mine { jump c; }\n}\n")
	if out, err := load.CombinedOutput(); err != nil {
		t.Fatalf("nft -f: %v\n%s", err, out)
	}
	conn := dial(t)
	contents := Contents{Chains: []Chain{{Table: Table, Name: "c", Type: "filter", Hook: unix.NF_INET_LOCAL_OUT, Priority: 0}, {Table: Table, Name: "mine", Hook: NoHook}}}
	tables, err := Tables(conn, Table)
	if err != nil {
		t.Fatal(err)
	}
	read, err := contents.Read(conn, tables, unix.NFPROTO_INET, contents.Scope())
	if err != nil {
		t.Fatal(err)
	}
	if want := ", and chain mine holds a rule going to it, so it stays until that rule goes"; !read.Remake() || !strings.HasSuffix(read.Fault, want) {
		t.Errorf("the owner's read finds stale %+v with %q, want chain c and a fault ending %q", read.Stale, read.Fault, want)
	}
	if err := conn.Batch(contents.Rewrite(unix.NFPROTO_INET, read.Stale)); !errors.Is(err, unix.EBUSY) {
		t.Errorf("the owner's transaction over chain c: %v, want %v", err, unix.EBUSY)
	}
}
