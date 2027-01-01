// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package nftables

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/netlink"
	"ranet3.com/pkgs/ranet3/internal/netnstest"
)

// ownerRequests is a chain of the owner's at index owner at forward and a
// named set of its own, as the model's names give them, in one transaction
// that makes the table where table holds
func ownerRequests(t *testing.T, owner int, table bool) []Request {
	t.Helper()
	var requests []Request
	if table {
		requests = append(requests, NewTable(unix.NFPROTO_INET, Table))
	}
	o := owners[owner]
	set := Set{Table: Table, Name: o.sets[0], ID: 1, KeyType: TypeIPv4Addr, KeyLen: 4}
	made, err := set.Create(unix.NFPROTO_INET)
	if err != nil {
		t.Fatal(err)
	}
	return append(requests, Chain{Table: Table, Name: o.chains[0], Type: "filter", Hook: unix.NF_INET_FORWARD}.Create(unix.NFPROTO_INET), made)
}

// writeOwners writes each owner's chain and set through a holder of its own,
// which makes the table where table holds, beside regular chains of another
// writer's named others, and answers the holders, which hold nothing past the
// test
func writeOwners(t *testing.T, conn *Conn, table bool, others ...string) []Hold {
	t.Helper()
	hs := make([]Hold, len(owners))
	t.Cleanup(func() { release(hs) })
	for i := range owners {
		if err := hs[i].Write(conn, ownerRequests(t, i, table)); err != nil {
			t.Fatalf("write the %s's chain and set: %v", owners[i].name, err)
		}
	}
	var requests []Request
	for _, name := range others {
		requests = append(requests, Chain{Table: Table, Name: name, Hook: NoHook}.Create(unix.NFPROTO_INET))
	}
	if err := conn.Batch(requests); err != nil {
		t.Fatalf("write another writer's chains: %v", err)
	}
	return hs
}

// release ends each of hs's hold, as its owner's end does
func release(hs []Hold) {
	for i := range hs {
		hs[i].Release()
	}
}

// held is the chains and named sets the table holds, nil where it is gone
func held(t *testing.T, conn *Conn) []string {
	t.Helper()
	tables, err := Tables(conn, Table)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := tables[unix.NFPROTO_INET]; !ok {
		return nil
	}
	l, err := list(conn)
	if err != nil {
		t.Fatal(err)
	}
	out := slices.Concat(l.chains, l.sets)
	slices.Sort(out)
	return out
}

// counted is how many Holds hold the table in the namespace of conn's socket
func counted(t *testing.T, conn *Conn) int {
	t.Helper()
	ns, pin, err := conn.namespace()
	if err != nil {
		t.Fatal(err)
	}
	_ = pin.Close()
	holders.Lock()
	defer holders.Unlock()
	if s, ok := holders.held[ns]; ok {
		return s.count
	}
	return 0
}

// tableGone is whether no table named Table is there in any family
func tableGone(t *testing.T, conn *Conn) bool {
	t.Helper()
	tables, err := Tables(conn, Table)
	if err != nil {
		t.Fatal(err)
	}
	return len(tables) == 0
}

// The last holder deletes an own-only table, including its chain and set.
// A chain of another writer's keeps the table after every owner withdraws.
func TestNftablesLastHolderDeletesOwnOnlyTableAndKeepsForeignChain(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	netnstest.EnterEmptyLoopbackDown(t)
	conn := dial(t)
	hs := writeOwners(t, conn, true)
	for _, step := range []struct {
		owner int
		left  []string
	}{
		{2, []string{"antispoof", "carved4", "flows4", "forward"}},
		{0, []string{"antispoof", "carved4"}},
		{1, nil},
	} {
		if removed, err := hs[step.owner].Withdraw(conn, ownerScope(step.owner)); err != nil || !removed {
			t.Fatalf("the %s's withdrawal answered %v, %v", owners[step.owner].name, removed, err)
		}
		if got := held(t, conn); !slices.Equal(got, step.left) {
			t.Errorf("after the %s's withdrawal the table holds %q, want %q", owners[step.owner].name, got, step.left)
		}
	}
	if got := held(t, conn); len(got) != 0 || !tableGone(t, conn) {
		t.Fatalf("after the last owner's withdrawal the table holds %q and is gone %v, want it gone", got, tableGone(t, conn))
	}
	var never Hold
	if removed, err := never.Withdraw(conn, ownerScope(1)); err != nil || removed {
		t.Errorf("a withdrawal with no owned objects answered %v, %v, want nothing removed", removed, err)
	}

	hs = writeOwners(t, conn, true, "other")
	var logs bytes.Buffer
	original := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(original) })
	for _, owner := range []int{0, 2, 1} {
		if _, err := hs[owner].Withdraw(conn, ownerScope(owner)); err != nil {
			t.Fatalf("the %s's withdrawal beside another writer's chain: %v", owners[owner].name, err)
		}
	}
	slog.SetDefault(original)
	if !strings.Contains(logs.String(), `"reason":"a foreign chain"`) {
		t.Errorf("last withdrawal did not log the foreign chain: %s", logs.String())
	}
	if got := held(t, conn); !slices.Equal(got, []string{"other"}) {
		t.Errorf("after every owner's withdrawal beside another writer's chain the table holds %q, want that chain alone", got)
	}
}

// Each reason identifies the object preventing deletion of a table.
func TestNftablesKeptTableReasons(t *testing.T) {
	scope := Scope{Chains: []string{"owned"}, Sets: []string{"ownedset"}, Timeouts: []string{"ownedtimeout"}}
	for _, step := range []struct {
		name string
		list listing
		want string
	}{
		{"flags", listing{flags: tablePersist}, "table flags"},
		{"flowtable", listing{flowtables: true}, "a flowtable"},
		{"chain", listing{chains: []string{"foreign"}}, "a foreign chain"},
		{"set", listing{sets: []string{"foreign"}}, "a foreign set"},
		{"object", listing{objects: []object{{kind: unix.NFT_OBJECT_CT_TIMEOUT, name: "foreign"}}}, "a foreign object"},
		{"binding_chain", listing{bindings: []string{"foreign"}}, "a foreign binding chain"},
		{"anonymous_set", listing{anonymous: []string{"__set0"}}, "a foreign anonymous set"},
	} {
		t.Run(step.name, func(t *testing.T) {
			var logs bytes.Buffer
			original := slog.Default()
			slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
			defer slog.SetDefault(original)
			warnKeptTable(step.list, scope)
			if !strings.Contains(logs.String(), `"reason":"`+step.want+`"`) {
				t.Fatalf("kept table warning = %s, want reason %q", logs.String(), step.want)
			}
		})
	}
}

// A failed acknowledgment must not claim that a withdrawal kept the table.
func TestNftablesForeignSetWarningWaitsForCommit(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	netnstest.EnterEmptyLoopbackDown(t)
	conn, other := dial(t), dial(t)
	var h Hold
	t.Cleanup(h.Release)
	chain := Chain{Table: Table, Name: "owned", Hook: NoHook}
	if err := h.Write(conn, []Request{NewTable(unix.NFPROTO_INET, Table), chain.Create(unix.NFPROTO_INET)}); err != nil {
		t.Fatal(err)
	}
	set := Set{Table: Table, Name: "foreign", ID: 1, KeyType: TypeIPv4Addr, KeyLen: 4}
	create, err := set.Create(unix.NFPROTO_INET)
	if err != nil {
		t.Fatal(err)
	}
	if err := other.Batch([]Request{create}); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	original := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(original) })
	// Reject acknowledgments but accept dumps so the kernel can commit the batch.
	kind := uint32(binary.BigEndian.Uint16(binary.NativeEndian.AppendUint16(nil, unix.NLMSG_ERROR)))
	filter := []unix.SockFilter{
		{Code: unix.BPF_LD | unix.BPF_H | unix.BPF_ABS, K: 4},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: kind, Jf: 1},
		{Code: unix.BPF_RET | unix.BPF_K, K: 0},
		{Code: unix.BPF_RET | unix.BPF_K, K: ^uint32(0)},
	}
	if err := unix.SetsockoptSockFprog(conn.link.Fd(), unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}); err != nil {
		t.Fatal(err)
	}
	removed, err := h.Withdraw(conn, Scope{Chains: []string{chain.Name}})
	if removed || err == nil {
		t.Fatalf("lost acknowledgment answered removed=%v, err=%v", removed, err)
	}
	if strings.Contains(logs.String(), "kept the nftables table after withdrawal") {
		t.Fatalf("unconfirmed withdrawal claimed the foreign set was kept: %s", logs.String())
	}
	if got := held(t, other); !slices.Equal(got, []string{set.Name}) || tableGone(t, other) {
		t.Fatalf("lost acknowledgment left %q, table gone %v", got, tableGone(t, other))
	}
	logs.Reset()
	if removed, err := h.Withdraw(other, Scope{Chains: []string{chain.Name}}); removed || err != nil {
		t.Fatalf("the next pass over the foreign set answered removed=%v, err=%v", removed, err)
	}
	if !strings.Contains(logs.String(), `"reason":"a foreign set"`) {
		t.Fatalf("confirmed withdrawal did not name the foreign set: %s", logs.String())
	}
	if counted(t, other) != 0 {
		t.Fatal("the next pass left a stale holder")
	}
}

// Losing the acknowledgment after the kernel commits must leave the hold for
// a fresh pass, which sees the absent table and clears the holder record.
func TestNftablesLostDeleteAcknowledgmentConverges(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	netnstest.EnterEmptyLoopbackDown(t)
	conn, other := dial(t), dial(t)
	var h Hold
	t.Cleanup(h.Release)
	chain := Chain{Table: Table, Name: "owned", Hook: NoHook}
	if err := h.Write(conn, []Request{NewTable(unix.NFPROTO_INET, Table), chain.Create(unix.NFPROTO_INET)}); err != nil {
		t.Fatal(err)
	}
	kind := uint32(binary.BigEndian.Uint16(binary.NativeEndian.AppendUint16(nil, unix.NLMSG_ERROR)))
	filter := []unix.SockFilter{
		{Code: unix.BPF_LD | unix.BPF_H | unix.BPF_ABS, K: 4},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: kind, Jf: 1},
		{Code: unix.BPF_RET | unix.BPF_K, K: 0},
		{Code: unix.BPF_RET | unix.BPF_K, K: ^uint32(0)},
	}
	if err := unix.SetsockoptSockFprog(conn.link.Fd(), unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}); err != nil {
		t.Fatal(err)
	}
	removed, err := h.Withdraw(conn, Scope{Chains: []string{chain.Name}})
	if removed || err == nil || !strings.Contains(err.Error(), "commit outcome unknown") {
		t.Fatalf("lost delete acknowledgment answered removed=%v, err=%v, want unknown commit", removed, err)
	}
	if !tableGone(t, other) || counted(t, other) != 1 || h.ns == (namespace{}) {
		t.Fatal("the committed but unacknowledged delete lost its holder record or left the table")
	}
	if removed, err := h.Withdraw(other, Scope{Chains: []string{chain.Name}}); removed || err != nil {
		t.Fatalf("the next pass over an absent table answered removed=%v, err=%v", removed, err)
	}
	if counted(t, other) != 0 {
		t.Fatal("the next pass left a stale holder")
	}
	if err := h.Write(other, []Request{NewTable(unix.NFPROTO_INET, Table), chain.Create(unix.NFPROTO_INET)}); err != nil {
		t.Fatal(err)
	}
	if removed, err := h.Withdraw(other, Scope{Chains: []string{chain.Name}}); !removed || err != nil || !tableGone(t, other) {
		t.Fatalf("a later write and delete answered removed=%v, err=%v", removed, err)
	}
}

// Three changed generations abandon the delete without releasing the hold or
// keeping the namespace mutex, so a later pass can use a fresh listing.
func TestNftablesWithdrawalExhaustsGenerationRetries(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	netnstest.EnterEmptyLoopbackDown(t)
	conn := dial(t)
	var h Hold
	chain := Chain{Table: Table, Name: "owned", Hook: NoHook}
	if err := h.Write(conn, []Request{NewTable(unix.NFPROTO_INET, Table), chain.Create(unix.NFPROTO_INET)}); err != nil {
		t.Fatal(err)
	}
	calls := uint32(0)
	movingGeneration := func() (uint32, error) {
		gen, err := conn.Generation()
		calls++
		return gen + calls, err
	}
	removed, err := h.withdraw(conn, Scope{Chains: []string{chain.Name}}, nil, movingGeneration)
	if _, unread := errors.AsType[*Unread](err); !errors.Is(err, unix.EAGAIN) || unread || removed || calls != 6 {
		t.Fatalf("generation retry exhaustion answered removed=%v, err=%v after %d reads, want EAGAIN after six", removed, err, calls)
	}
	if !holders.TryLock() {
		t.Fatal("generation retry exhaustion held the namespace mutex")
	}
	holders.Unlock()
	t.Cleanup(h.Release)
	if counted(t, conn) != 1 || tableGone(t, conn) || !slices.Equal(held(t, conn), []string{chain.Name}) {
		t.Fatal("generation retry exhaustion deleted a chain or table or released the holder")
	}
	if removed, err := h.Withdraw(conn, Scope{Chains: []string{chain.Name}}); !removed || err != nil || !tableGone(t, conn) {
		t.Fatalf("a fresh pass answered removed=%v, err=%v", removed, err)
	}
}

// A withdrawal that judges what it deletes outlasts ten listings another
// program's transactions overtake, judging each anew, and deletes behind the
// first that none does.
func TestNftablesJudgedWithdrawalOutlastsAMovingGeneration(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	netnstest.EnterEmptyLoopbackDown(t)
	conn := dial(t)
	var h Hold
	t.Cleanup(h.Release)
	chain := Chain{Table: Table, Name: "owned", Hook: NoHook}
	if err := h.Write(conn, []Request{NewTable(unix.NFPROTO_INET, Table), chain.Create(unix.NFPROTO_INET)}); err != nil {
		t.Fatal(err)
	}
	calls, judged := uint32(0), 0
	moving := func() (uint32, error) {
		generation, err := conn.Generation()
		// two reads of the generation go with each listing
		if calls++; calls <= 20 {
			generation += calls
		}
		return generation, err
	}
	judge := func([]string, []Installed) error { judged++; return nil }
	if removed, err := h.withdraw(conn, Scope{Chains: []string{chain.Name}}, judge, moving); !removed || err != nil || judged != 11 || !tableGone(t, conn) {
		t.Errorf("the withdrawal answered removed=%v, err=%v after %d judgments, want the table gone after eleven", removed, err, judged)
	}
}

// A delete of the table that the kernel refuses, while the generation reads as
// it did at the listing, fails the last holder's withdrawal with the kernel's
// error. The chain, the table and the hold stay, so the next withdrawal deletes
// them.
func TestNftablesLastWithdrawalReportsTheKernelsRefusal(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	netnstest.EnterEmptyLoopbackDown(t)
	conn := dial(t)
	var h Hold
	t.Cleanup(h.Release)
	chain := Chain{Table: Table, Name: "owned", Hook: NoHook}
	if err := h.Write(conn, []Request{NewTable(unix.NFPROTO_INET, Table), chain.Create(unix.NFPROTO_INET)}); err != nil {
		t.Fatal(err)
	}
	generation, err := conn.Generation()
	if err != nil {
		t.Fatal(err)
	}
	// the kernel has not reached this one, so it refuses a transaction guarded by it, and it reads the same each time
	ahead := func() (uint32, error) { return generation + 1, nil }
	if removed, err := h.withdraw(conn, Scope{Chains: []string{chain.Name}}, nil, ahead); removed || !errors.Is(err, unix.ERESTART) {
		t.Errorf("the withdrawal whose delete the kernel refused answered removed=%v, err=%v, want ERESTART", removed, err)
	}
	if n, got := counted(t, conn), held(t, conn); n != 1 || !slices.Equal(got, []string{chain.Name}) {
		t.Errorf("the withdrawal whose delete the kernel refused left %q with %d holders, want the chain with one", got, n)
	}
	if removed, err := h.Withdraw(conn, Scope{Chains: []string{chain.Name}}); !removed || err != nil || !tableGone(t, conn) {
		t.Errorf("the next withdrawal answered removed=%v, err=%v, want the table gone", removed, err)
	}
}

// A silent socket cannot hold the namespace lock past the withdrawal budget.
// No transaction is sent, so the owner keeps its hold and the table remains.
func TestNftablesLastWithdrawalExpiresWithoutDeletingTable(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	netnstest.EnterEmptyLoopbackDown(t)
	conn, other := dial(t), dial(t)
	var h Hold
	t.Cleanup(h.Release)
	chain := Chain{Table: Table, Name: owners[1].chains[0], Hook: NoHook}
	if err := h.Write(conn, []Request{NewTable(unix.NFPROTO_INET, Table), chain.Create(unix.NFPROTO_INET)}); err != nil {
		t.Fatal(err)
	}
	filter := []unix.SockFilter{{Code: unix.BPF_RET | unix.BPF_K, K: 0}}
	if err := unix.SetsockoptSockFprog(conn.link.Fd(), unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &unix.SockFprog{Len: 1, Filter: &filter[0]}); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	removed, err := h.Withdraw(conn, Scope{Chains: []string{chain.Name}})
	if _, unread := errors.AsType[*Unread](err); removed || !unread || !errors.Is(err, os.ErrDeadlineExceeded) || !strings.Contains(err.Error(), "withdrawal timed out") {
		t.Fatalf("silent withdrawal answered removed=%v, err=%v, want an Unread of the deadline", removed, err)
	}
	if elapsed := time.Since(start); elapsed > withdrawalBudget+time.Second {
		t.Errorf("withdrawal took %v, want at most %v", elapsed, withdrawalBudget+time.Second)
	}
	if counted(t, other) != 1 || tableGone(t, other) || !slices.Equal(held(t, other), []string{chain.Name}) {
		t.Fatal("expired withdrawal changed the hold or table")
	}
}

// A named set of an owner's that another writer's rule looks up fails that
// owner's withdrawal with EBUSY and changes nothing, the table and every
// owner's chain and set left as they were, and the owner holds the table as
// before. Once the other writer's chain goes, the last owner deletes the table.
func TestNftablesWithdrawalOfASetAnotherWriterUsesFails(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	netnstest.EnterEmptyLoopbackDown(t)
	conn := dial(t)
	hs := writeOwners(t, conn, true, "other")
	lan4 := Set{Table: Table, Name: "lan4"}
	rule, err := Chain{Table: Table, Name: "other"}.Rule(unix.NFPROTO_INET, "another writer's",
		slices.Concat(NFProto(unix.NFPROTO_IPV4), [][]byte{DestinationLoad(unix.NFPROTO_IPV4), Lookup(lan4, false), Verdict(Accept)}))
	if err != nil {
		t.Fatal(err)
	}
	if err := dial(t).Batch([]Request{rule}); err != nil {
		t.Fatalf("another writer's rule looking lan4 up: %v", err)
	}
	before := held(t, conn)
	removed, err := hs[2].Withdraw(conn, ownerScope(2))
	if _, unread := errors.AsType[*Unread](err); !errors.Is(err, unix.EBUSY) || unread || removed {
		t.Errorf("the kill switch's withdrawal under another writer's lookup answered %v, %v, want EBUSY of the delete", removed, err)
	}
	if got := held(t, conn); !slices.Equal(got, before) {
		t.Errorf("after the failed withdrawal the table holds %q, want %q", got, before)
	}
	other := Chain{Table: Table, Name: "other"}
	if err := dial(t).Batch([]Request{other.Flush(unix.NFPROTO_INET), other.Delete(unix.NFPROTO_INET)}); err != nil {
		t.Fatalf("delete another writer's chain: %v", err)
	}
	for _, owner := range []int{0, 1} {
		if _, err := hs[owner].Withdraw(conn, ownerScope(owner)); err != nil {
			t.Fatalf("the %s's withdrawal: %v", owners[owner].name, err)
		}
	}
	if got := held(t, conn); !slices.Equal(got, []string{"fallback", "lan4"}) {
		t.Errorf("after the other two withdrew beside the kill switch's failed withdrawal the table holds %q, want the switch's chain and set", got)
	}
	if removed, err := hs[2].Withdraw(conn, ownerScope(2)); err != nil || !removed {
		t.Errorf("the kill switch's second withdrawal answered %v, %v", removed, err)
	}
	if got := held(t, conn); len(got) != 0 || !tableGone(t, conn) {
		t.Errorf("after the kill switch's second withdrawal the table holds %q and is gone %v, want it gone", got, tableGone(t, conn))
	}
}

// tablePersist is NFT_TABLE_F_PERSIST
const tablePersist = 0x4

// orphanedFix, liveOwner and livePersistentOwner end the fault a read notes
// for a table that outlived its owner under the persist flag, for one a socket
// still open owns, and for one it owns under the persist flag
const (
	orphanedFix         = "only deleting the table clears another, which takes every chain in it, those of a kill switch too, and can open the host: nft delete table inet " + Table
	liveOwner           = "another program's open socket owns it until that program closes the socket or stops, which deletes the table"
	livePersistentOwner = "another program's open socket owns it until that program closes the socket or stops, after which its persist flag keeps it until someone deletes it, which takes every chain in it, those of a kill switch too, and can open the host: nft delete table inet " + Table
)

// flaggedTable makes the table with flags through a socket of its own, which
// it answers open and closes at the test's end
func flaggedTable(t *testing.T, flags uint32) (*Conn, error) {
	t.Helper()
	setter, err := Dial()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = setter.Close() })
	made := Request{Kind: Command(unix.NFT_MSG_NEWTABLE), Flags: unix.NLM_F_CREATE,
		Body: PutAttrBE32(netlink.PutAttrString(PutNfgenmsg(nil, unix.NFPROTO_INET), unix.NFTA_TABLE_NAME, Table), unix.NFTA_TABLE_FLAGS, flags)}
	return setter, setter.Batch([]Request{made})
}

// A table carrying the persist flag past the socket that set it with the
// owner flag reads back as a fault naming the operator's delete for every
// owner, which no rewrite mends, since nf_tables refuses any owner's NewTable
// of flags 0 over it, and no owner's withdrawal deletes it, the last holder's
// included
func TestNftablesPersistentTableIsNeverDeleted(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	netnstest.EnterEmptyLoopbackDown(t)
	setter, err := flaggedTable(t, tableOwner|tablePersist)
	if errors.Is(err, unix.EOPNOTSUPP) {
		t.Skipf("this kernel takes no persist flag: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	if err := setter.Close(); err != nil {
		t.Fatal(err)
	}
	conn := dial(t)
	hs := writeOwners(t, conn, false)
	if err := conn.Batch([]Request{NewTable(unix.NFPROTO_INET, Table)}); err == nil {
		t.Error("an owner's NewTable of flags 0 over the persistent table went through")
	}
	tables, err := Tables(conn, Table)
	if err != nil || tables[unix.NFPROTO_INET]&tablePersist == 0 {
		t.Fatalf("the table outlived its owner with the flags %#x (%v), want persist", tables[unix.NFPROTO_INET], err)
	}
	for i, o := range owners {
		chain := Chain{Table: Table, Name: o.chains[0], Type: "filter", Hook: unix.NF_INET_FORWARD}
		read, err := Contents{Chains: []Chain{chain}}.Read(conn, tables, unix.NFPROTO_INET, Scope{Chains: []string{chain.Name}})
		if err != nil || !strings.Contains(read.Fault, orphanedFix) || read.Remake() {
			t.Errorf("the %s reads the persistent table back as %+v (%v), want a fault naming the delete and nothing to remake", owners[i].name, read, err)
		}
	}
	for _, owner := range []int{2, 0, 1} {
		if _, err := hs[owner].Withdraw(conn, ownerScope(owner)); err != nil {
			t.Fatalf("the %s's withdrawal from the persistent table: %v", owners[owner].name, err)
		}
	}
	if tables, err := Tables(conn, Table); err != nil || tables[unix.NFPROTO_INET]&tablePersist == 0 {
		t.Errorf("after every owner's withdrawal the table is held with %v (%v), want it with its persist flag", tables, err)
	}
}

// A table a socket still open owns, with the persist flag or without it,
// reads back for every owner as a fault saying what that socket's close will
// leave of it, read from its flags, since nf_tables refuses another socket's
// delete of it with EPERM, and at that socket's close it goes, or under
// persist keeps that flag alone
func TestNftablesTableALiveSocketOwnsReadsAsThatSocketsOwn(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	for _, c := range []struct {
		name  string
		flags uint32
		fault string
		after map[uint8]uint32
	}{
		{"an owned table", tableOwner, liveOwner, nil},
		{"an owned persistent table", tableOwner | tablePersist, livePersistentOwner, map[uint8]uint32{unix.NFPROTO_INET: tablePersist}},
	} {
		t.Run(c.name, func(t *testing.T) {
			netnstest.EnterEmptyLoopbackDown(t)
			setter, err := flaggedTable(t, c.flags)
			if c.flags&tablePersist != 0 && errors.Is(err, unix.EOPNOTSUPP) {
				t.Skipf("this kernel takes no persist flag: %v", err)
			}
			if err != nil {
				t.Fatal(err)
			}
			conn := dial(t)
			tables, err := Tables(conn, Table)
			if err != nil {
				t.Fatal(err)
			}
			for i, o := range owners {
				chain := Chain{Table: Table, Name: o.chains[0], Type: "filter", Hook: unix.NF_INET_FORWARD}
				read, err := Contents{Chains: []Chain{chain}}.Read(conn, tables, unix.NFPROTO_INET, Scope{Chains: []string{chain.Name}})
				if err != nil || !strings.Contains(read.Fault, c.fault) {
					t.Errorf("the %s reads the owned table back as %+v (%v), want a fault naming the socket that owns it", owners[i].name, read, err)
				}
			}
			if err := conn.Batch([]Request{DeleteTable(unix.NFPROTO_INET, Table)}); !errors.Is(err, unix.EPERM) {
				t.Errorf("another socket's delete of the owned table answered %v, want EPERM", err)
			}
			if err := setter.Close(); err != nil {
				t.Fatal(err)
			}
			if tables, err := Tables(conn, Table); err != nil || !maps.Equal(tables, c.after) {
				t.Errorf("after the socket that owns it closed, the table is held with %v (%v), want %v", tables, err, c.after)
			}
		})
	}
}

// concurrentTurns is how many times a test sends two holders' writes or
// withdrawals at once
const concurrentTurns = 20

// The last two holders withdrawing at once, each through a socket of its own,
// both succeed and remove their table.
func TestNftablesLastTwoWithdrawalsAtOnceLeaveEmptyTable(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	netnstest.EnterEmptyLoopbackDown(t)
	conn := dial(t)
	sockets := []*Conn{dial(t), dial(t)}
	for turn := range concurrentTurns {
		hs := writeOwners(t, conn, true)
		if _, err := hs[2].Withdraw(conn, ownerScope(2)); err != nil {
			t.Fatalf("turn %d: the kill switch's withdrawal: %v", turn, err)
		}
		start := make(chan struct{})
		removed, errs := make([]bool, 2), make([]error, 2)
		var wg sync.WaitGroup
		for i, owner := range []int{0, 1} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				removed[i], errs[i] = hs[owner].Withdraw(sockets[i], ownerScope(owner))
			}()
		}
		close(start)
		wg.Wait()
		for i, owner := range []int{0, 1} {
			if errs[i] != nil || !removed[i] {
				t.Errorf("turn %d: the %s's withdrawal answered %v, %v", turn, owners[owner].name, removed[i], errs[i])
			}
		}
		if got := held(t, conn); len(got) != 0 || !tableGone(t, conn) {
			t.Fatalf("turn %d: after both withdrawals the table holds %q and is gone %v, want it gone", turn, got, tableGone(t, conn))
		}
	}
}

// The kill switch's first write at once with the filter's withdrawal keeps
// the switch's chain and set in the shared table whichever transaction wins.
func TestNftablesFirstWriteBesideAnotherWithdrawalKeepsItsChain(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	netnstest.EnterEmptyLoopbackDown(t)
	conn := dial(t)
	sockets := []*Conn{dial(t), dial(t)}
	for turn := range concurrentTurns {
		hs := make([]Hold, len(owners))
		t.Cleanup(func() { release(hs) })
		if err := hs[1].Write(conn, ownerRequests(t, 1, true)); err != nil {
			t.Fatalf("turn %d: write the filter's chain and set: %v", turn, err)
		}
		written := ownerRequests(t, 2, true)
		start := make(chan struct{})
		var writeErr, withdrawErr error
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			writeErr = hs[2].Write(sockets[0], written)
		}()
		go func() {
			defer wg.Done()
			<-start
			_, withdrawErr = hs[1].Withdraw(sockets[1], ownerScope(1))
		}()
		close(start)
		wg.Wait()
		if writeErr != nil || withdrawErr != nil {
			t.Fatalf("turn %d: the switch's write answered %v and the filter's withdrawal %v", turn, writeErr, withdrawErr)
		}
		if got := held(t, conn); !slices.Equal(got, []string{"fallback", "lan4"}) {
			t.Fatalf("turn %d: after the switch's first write beside the filter's withdrawal the table holds %q, want the switch's chain and set", turn, got)
		}
		if _, err := hs[2].Withdraw(conn, ownerScope(2)); err != nil {
			t.Fatalf("turn %d: the switch's withdrawal: %v", turn, err)
		}
		if got := held(t, conn); len(got) != 0 || !tableGone(t, conn) {
			t.Fatalf("turn %d: after the switch's withdrawal the table holds %q and is gone %v, want it gone", turn, got, tableGone(t, conn))
		}
	}
}

// A holder that never wrote withdraws what it finds of its own and leaves the
// table to the filter. A refused write does not create a hold. A holder that
// never held can withdraw what an earlier instance left in the table.
func TestNftablesHolderThatNeverWroteOrFailedDoesNotHoldTheTable(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	netnstest.EnterEmptyLoopbackDown(t)
	conn := dial(t)
	hs := make([]Hold, len(owners))
	t.Cleanup(func() { release(hs) })
	if err := hs[1].Write(conn, ownerRequests(t, 1, true)); err != nil {
		t.Fatalf("write the filter's chain and set: %v", err)
	}
	// a rule in a chain that is not there, which nf_tables refuses with the whole transaction
	refused, err := Chain{Table: Table, Name: owners[2].chains[0]}.Rule(unix.NFPROTO_INET, "drop", [][]byte{Verdict(Drop)})
	if err != nil {
		t.Fatal(err)
	}
	if err := hs[2].Write(conn, []Request{refused}); !errors.Is(err, unix.ENOENT) {
		t.Fatalf("the kill switch's write into a chain that is not there answered %v, want ENOENT", err)
	}
	// the translator's chain and set as an earlier instance left them, written through no holder
	if err := dial(t).Batch(ownerRequests(t, 0, false)); err != nil {
		t.Fatalf("write the translator's leftover chain and set: %v", err)
	}
	if removed, err := hs[0].Withdraw(conn, ownerScope(0)); err != nil || !removed {
		t.Errorf("the translator's withdrawal of its leftovers answered %v, %v", removed, err)
	}
	if got := held(t, conn); !slices.Equal(got, []string{"antispoof", "carved4"}) {
		t.Errorf("beside the filter's hold the table holds %q, want the filter's chain and set", got)
	}
	// the switch has not withdrawn, so its refused write alone could count as a hold
	if removed, err := hs[1].Withdraw(conn, ownerScope(1)); err != nil || !removed {
		t.Errorf("the filter's withdrawal answered %v, %v", removed, err)
	}
	if got := held(t, conn); len(got) != 0 || !tableGone(t, conn) {
		t.Errorf("after the filter withdrew the table holds %q and is gone %v, want it gone", got, tableGone(t, conn))
	}
	if removed, err := hs[2].Withdraw(conn, ownerScope(2)); err != nil || removed {
		t.Errorf("the kill switch's withdrawal after its refused write answered %v, %v, want nothing removed", removed, err)
	}

	if err := dial(t).Batch(ownerRequests(t, 2, true)); err != nil {
		t.Fatalf("write the kill switch's leftover chain and set: %v", err)
	}
	var never Hold
	if removed, err := never.Withdraw(conn, ownerScope(2)); err != nil || !removed {
		t.Errorf("the withdrawal of the switch's leftovers through a holder that never held answered %v, %v", removed, err)
	}
	if got := held(t, conn); len(got) != 0 || tableGone(t, conn) {
		t.Errorf("after the withdrawal of the switch's leftovers alone in the table, through a holder that never held, the table holds %q or is gone, want it there and empty", got)
	}
}

// Holders that find chains and sets an earlier instance left hold the table,
// each once however often they find them. Their last withdrawal deletes it.
func TestNftablesHoldersThatFoundTheirObjectsHoldTheTable(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	netnstest.EnterEmptyLoopbackDown(t)
	conn := dial(t)
	// written through no holder
	earlier := dial(t)
	for _, owner := range []int{1, 2} {
		if err := earlier.Batch(ownerRequests(t, owner, true)); err != nil {
			t.Fatalf("write the %s's chain and set as an earlier instance left them: %v", owners[owner].name, err)
		}
	}
	hs := make([]Hold, len(owners))
	t.Cleanup(func() { release(hs) })
	for _, owner := range []int{1, 2, 1} {
		if err := hs[owner].Found(conn); err != nil {
			t.Fatalf("the %s's find: %v", owners[owner].name, err)
		}
	}
	if _, err := hs[2].Withdraw(conn, ownerScope(2)); err != nil {
		t.Fatalf("the kill switch's withdrawal: %v", err)
	}
	if got := held(t, conn); !slices.Equal(got, []string{"antispoof", "carved4"}) {
		t.Errorf("after the kill switch's withdrawal the table holds %q, want the filter's chain and set", got)
	}
	if removed, err := hs[1].Withdraw(conn, ownerScope(1)); err != nil || !removed {
		t.Errorf("the filter's withdrawal answered %v, %v", removed, err)
	}
	if got := held(t, conn); len(got) != 0 || !tableGone(t, conn) {
		t.Errorf("after the filter withdrew what it found the table holds %q and is gone %v, want it gone", got, tableGone(t, conn))
	}
}

// A holder that withdraws and then writes again holds the table again. Its
// next withdrawal deletes its own-only table.
func TestNftablesHolderWritingAgainAfterItsWithdrawalHoldsTheTable(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	netnstest.EnterEmptyLoopbackDown(t)
	conn := dial(t)
	hs := writeOwners(t, conn, true)
	for _, owner := range []int{2, 0} {
		if _, err := hs[owner].Withdraw(conn, ownerScope(owner)); err != nil {
			t.Fatalf("the %s's withdrawal: %v", owners[owner].name, err)
		}
	}
	if err := hs[0].Write(conn, ownerRequests(t, 0, true)); err != nil {
		t.Fatalf("the translator's second write: %v", err)
	}
	if n := counted(t, conn); n != 2 {
		t.Fatalf("after the translator's second write %d holders hold the table, want the translator and the filter", n)
	}
	if _, err := hs[1].Withdraw(conn, ownerScope(1)); err != nil {
		t.Fatalf("the filter's withdrawal: %v", err)
	}
	if got := held(t, conn); !slices.Equal(got, []string{"flows4", "forward"}) {
		t.Errorf("after the filter's withdrawal beside the translator's second write the table holds %q, want the translator's chain and set", got)
	}
	if removed, err := hs[0].Withdraw(conn, ownerScope(0)); err != nil || !removed {
		t.Errorf("the translator's second withdrawal answered %v, %v", removed, err)
	}
	if got := held(t, conn); len(got) != 0 || !tableGone(t, conn) {
		t.Errorf("after the translator's second withdrawal the table holds %q and is gone %v, want it gone", got, tableGone(t, conn))
	}
}

// A holder whose objects another writer deleted ends its hold at a withdrawal
// that finds none. The filter then withdraws its objects and deletes the table.
func TestNftablesHolderWhoseObjectsAreGoneEndsItsHoldAtItsWithdrawal(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	netnstest.EnterEmptyLoopbackDown(t)
	conn := dial(t)
	hs := make([]Hold, len(owners))
	t.Cleanup(func() { release(hs) })
	for _, owner := range []int{1, 2} {
		if err := hs[owner].Write(conn, ownerRequests(t, owner, true)); err != nil {
			t.Fatalf("write the %s's chain and set: %v", owners[owner].name, err)
		}
	}
	chain, set := Chain{Table: Table, Name: owners[2].chains[0]}, Set{Table: Table, Name: owners[2].sets[0]}
	if err := dial(t).Batch([]Request{chain.Flush(unix.NFPROTO_INET), chain.Delete(unix.NFPROTO_INET), set.Delete(unix.NFPROTO_INET)}); err != nil {
		t.Fatalf("delete the kill switch's chain and set through another socket: %v", err)
	}
	if removed, err := hs[2].Withdraw(conn, ownerScope(2)); err != nil || removed {
		t.Errorf("the kill switch's withdrawal with its chain and set gone answered %v, %v, want nothing removed", removed, err)
	}
	if n := counted(t, conn); n != 1 {
		t.Errorf("after the kill switch's withdrawal %d holders hold the table, want the filter alone", n)
	}
	if removed, err := hs[1].Withdraw(conn, ownerScope(1)); err != nil || !removed {
		t.Errorf("the filter's withdrawal answered %v, %v", removed, err)
	}
	if got := held(t, conn); len(got) != 0 || !tableGone(t, conn) {
		t.Errorf("after the filter's withdrawal the table holds %q and is gone %v, want it gone", got, tableGone(t, conn))
	}
}

const (
	// procCover names, in the environment of a process that
	// TestNftablesProcIsReadForTheKeyOnceAtTheFirstAsk runs itself in, when
	// that process covers /proc: "after" its first ask or "before" it
	procCover = "RANET3_NFTABLES_PROC_COVER"
	// procCoverParent names, in the same environment, the mount namespace of
	// the process that started it, as its /proc/self/ns/mnt link reads
	procCoverParent = "RANET3_NFTABLES_PROC_COVER_PARENT"
	// procCoverRefusal begins the failure of a process that refuses to cover
	// /proc
	procCoverRefusal = "refusing to cover /proc: "
)

// A process reads /proc for its key once, at its first ask: one whose /proc is
// covered after that ask keys its next ask as its first, and one whose /proc is
// covered before it keys soleNamespace with nothing opened, its socket not
// asked. Each runs in a process of its own, as root in a user, mount and
// network namespace of its own, since the answer is taken once a process.
// Before any mount it proves its mount namespace is not its parent's, by the
// link /proc/self/ns/mnt, which asks nothing and leaves the read of
// /proc/self/ns/net to the first ask. A third process, started in its
// parent's mount namespace, refuses, and could not mount there anyway: a
// mount needs CAP_SYS_ADMIN in the user namespace that owns the mount
// namespace, and its own user namespace, a descendant of that one, gives none
// there.
func TestNftablesProcIsReadForTheKeyOnceAtTheFirstAsk(t *testing.T) {
	if cover := os.Getenv(procCover); cover != "" {
		if err := ownMountNamespace(cover, os.Getenv(procCoverParent)); err != nil {
			t.Fatal(procCoverRefusal + err.Error())
		}
		askAcrossACoveredProc(t, cover)
		return
	}
	if os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	parent, err := os.Readlink("/proc/self/ns/mnt")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		cover string
		flags uintptr
		// refused is whether the process runs in its parent's mount namespace
		// and so refuses to cover /proc
		refused bool
	}{
		{"after", syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS | syscall.CLONE_NEWNET, false},
		{"before", syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS | syscall.CLONE_NEWNET, false},
		{"after", syscall.CLONE_NEWUSER | syscall.CLONE_NEWNET, true},
	} {
		helper := exec.Command(executable, "-test.run=^"+t.Name()+"$", "-test.count=1", "-test.v")
		helper.Env = append(os.Environ(), procCover+"="+c.cover, procCoverParent+"="+parent)
		helper.SysProcAttr = &syscall.SysProcAttr{
			Cloneflags:  c.flags,
			UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
			GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}},
		}
		out, err := helper.CombinedOutput()
		if c.refused {
			if err == nil || !strings.Contains(string(out), procCoverRefusal+"this process runs in its parent's mount namespace") {
				t.Errorf("the process in its parent's mount namespace ended with %v, want its refusal:\n%s", err, out)
			}
			if _, err := os.Stat("/proc/self/ns/net"); err != nil {
				t.Errorf("after the refusal this process's /proc/self/ns/net does not stat: %v", err)
			}
			continue
		}
		if err != nil || !strings.Contains(string(out), "--- PASS: "+t.Name()+" ") {
			t.Errorf("the process whose /proc is covered %s its first ask ended with %v:\n%s", c.cover, err, out)
		}
	}
}

// ownMountNamespace refuses, with the reason, unless cover is "before" or
// "after", parent reads as a mount namespace's link, and this process's mount
// namespace is another
func ownMountNamespace(cover, parent string) error {
	if cover != "before" && cover != "after" {
		return fmt.Errorf("the case %q is neither before nor after", cover)
	}
	inode, prefixed := strings.CutPrefix(parent, "mnt:[")
	inode, closed := strings.CutSuffix(inode, "]")
	if _, err := strconv.ParseUint(inode, 10, 64); !prefixed || !closed || err != nil {
		return fmt.Errorf("the parent's mount namespace %q reads as no mnt:[inode]", parent)
	}
	own, err := os.Readlink("/proc/self/ns/mnt")
	if err != nil {
		return fmt.Errorf("read this process's mount namespace: %w", err)
	}
	if own == parent {
		return fmt.Errorf("this process runs in its parent's mount namespace %s", own)
	}
	return nil
}

// askAcrossACoveredProc asks for the key of a socket of its own on each side of
// a tmpfs it mounts over /proc in this process's mount namespace alone, the
// cover after the first ask or before it
func askAcrossACoveredProc(t *testing.T, cover string) {
	conn := dial(t)
	coverProc := func() {
		if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
			t.Fatalf("keep this mount namespace's mounts to itself: %v", err)
		}
		if err := unix.Mount("ranet3", "/proc", "tmpfs", 0, ""); err != nil {
			t.Fatalf("cover /proc: %v", err)
		}
		if _, err := os.Stat("/proc/self/ns/net"); err == nil {
			t.Fatal("under the cover /proc/self/ns/net still stats")
		}
	}
	ask := func() namespace {
		ns, pin, err := conn.namespace()
		if err != nil {
			t.Fatal(err)
		}
		if (pin == nil) != (ns == soleNamespace) {
			t.Errorf("the key %+v comes with the descriptor %v", ns, pin)
		}
		_ = pin.Close()
		return ns
	}
	if cover == "before" {
		coverProc()
		if ns := ask(); ns != soleNamespace {
			t.Errorf("with /proc covered before the first ask the key is %+v, want soleNamespace with the socket not asked", ns)
		}
		return
	}
	first := ask()
	if first == soleNamespace {
		t.Fatal("with /proc there the first ask keys soleNamespace, want the namespace's own key")
	}
	coverProc()
	if second := ask(); second != first {
		t.Errorf("after /proc was covered the second ask keys %+v, the first %+v: one namespace under two keys", second, first)
	}
}

// notificationQuiet is how long a read of the notification group waits for
// another datagram once the withdrawal it watches has been answered
const notificationQuiet = 200 * time.Millisecond

// The last holder's withdrawal reaches the kernel as one transaction: the
// notification group sees the deletions of its chain, its set and the table
// before the one generation that transaction ends with, and no other
func TestNftablesLastHoldersWithdrawalDeletesTheTableInItsOwnTransaction(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	netnstest.EnterEmptyLoopbackDown(t)
	conn := dial(t)
	hs := make([]Hold, len(owners))
	t.Cleanup(func() { release(hs) })
	if err := hs[1].Write(conn, ownerRequests(t, 1, true)); err != nil {
		t.Fatalf("write the filter's chain and set: %v", err)
	}
	group, err := netlink.Subscribe("nftables-test", unix.NETLINK_NETFILTER, 1<<(unix.NFNLGRP_NFTABLES-1), receiveBuffer)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = group.Close() })
	if removed, err := hs[1].Withdraw(conn, ownerScope(1)); err != nil || !removed {
		t.Fatalf("the filter's withdrawal, the last, answered %v, %v", removed, err)
	}
	var kinds []uint16
	buf := make([]byte, notificationReadSize)
	for {
		if err := group.SetReadDeadline(time.Now().Add(notificationQuiet)); err != nil {
			t.Fatal(err)
		}
		n, err := group.Read(buf)
		if errors.Is(err, os.ErrDeadlineExceeded) {
			break
		}
		if err != nil {
			t.Fatalf("read the notification group: %v", err)
		}
		messages, err := netlink.ParseMessages(buf[:n])
		if err != nil {
			t.Fatal(err)
		}
		for _, message := range messages {
			kinds = append(kinds, message.Kind)
		}
	}
	kind := func(command int) int { return slices.Index(kinds, Command(command)) }
	generations := 0
	for _, k := range kinds {
		if k == Command(unix.NFT_MSG_NEWGEN) {
			generations++
		}
	}
	end := kind(unix.NFT_MSG_NEWGEN)
	for _, command := range []int{unix.NFT_MSG_DELCHAIN, unix.NFT_MSG_DELSET, unix.NFT_MSG_DELTABLE} {
		if at := kind(command); at < 0 || at > end {
			t.Errorf("the withdrawal's notifications %v carry the deletion %d at %d, want it before the generation at %d", kinds, command, at, end)
		}
	}
	if generations != 1 {
		t.Errorf("the withdrawal's notifications %v end %d generations, want 1", kinds, generations)
	}
}

// A transaction the kernel refuses at two of its requests leaves the
// namespace as it was, and Batch names the earlier of the two, which a caller
// judges the refusal by
func TestNftablesBatchNamesTheFirstRequestTheKernelRefused(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	netnstest.EnterEmptyLoopbackDown(t)
	conn := dial(t)
	// a chain of a table no request makes
	orphan := func(name string) Request {
		return Chain{Table: "absent", Name: name, Hook: NoHook}.Create(unix.NFPROTO_INET)
	}
	err := conn.Batch([]Request{NewTable(unix.NFPROTO_INET, Table), orphan("first"), orphan("second")})
	if refused, ok := errors.AsType[*Refused](err); !ok || refused.Request != 1 || refused.Err != unix.ENOENT {
		t.Errorf("a transaction refused at its second and third requests ended with %v, want the second named, refused with ENOENT", err)
	}
	if tables, err := Tables(conn, Table); err != nil || len(tables) != 0 {
		t.Errorf("after the refusal the namespace holds the tables %v (%v), want none", tables, err)
	}
}
