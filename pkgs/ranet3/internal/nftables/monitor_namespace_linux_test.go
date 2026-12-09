// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package nftables

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/netlink"
	"ranet3.com/pkgs/ranet3/internal/netnstest"
)

// The tests of this file read a real kernel's notifications through the
// monitor OpenMonitor opens, each in a network namespace it made itself and
// refusing any other, and run as root in the netlink VM check and under
// unshare -rn.

// floodTransactions is how many transactions of other tables a test commits
// at most before the kernel drops a notification, floodKeys the set elements
// of each and wholeKeys those of the one transaction after the drain, one
// notification per element. wakeRoom is the room a test gives Changed, past
// a wake for each notification of that transaction.
const (
	floodTransactions = 50
	floodKeys         = 256
	wholeKeys         = 1024
	wakeRoom          = 4 * wholeKeys
)

// parkPoll is how often a test looks for the monitor waiting in the poller
const parkPoll = 10 * time.Millisecond

// Once the monitor has read an overflow's backlog, another writer's whole
// transaction to its scope wakes Changed once, at its end, however many
// datagrams it fills. A read that never tells run of the empty queue would
// leave the monitor in the span after its first loss for good, waking Changed
// for each change message it reads. Changed holds every wake here, so the
// count does not depend on when the scheduler runs the test.
func TestMonitorWakesOnceForATransactionAfterAnOverflowDrains(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	netnstest.EnterEmptyLoopbackDown(t)
	owner, another := dial(t), dial(t)
	monitor, err := openMonitor(owner, Scope{Sets: []string{keysSet}})
	if err != nil {
		t.Fatal(err)
	}
	// no read has started, so Changed can still be swapped for one with room for every wake
	monitor.changed = make(chan struct{}, wakeRoom)
	go monitor.run()
	t.Cleanup(func() { _ = monitor.Close() })
	raw, err := monitor.file.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	socket := func(what string, f func(fd int) error) {
		t.Helper()
		var err error
		if controlErr := raw.Control(func(fd uintptr) { err = f(int(fd)) }); controlErr != nil || err != nil {
			t.Fatalf("%s: %v %v", what, controlErr, err)
		}
	}
	socket("shrink the monitor's receive buffer", func(fd int) error {
		return unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 1)
	})
	// a reader the scheduler favors can keep up with one transaction's notifications, so transactions go on until the kernel has dropped one
	transactions := 0
	for socketDropped(t, raw) == 0 {
		if transactions == floodTransactions {
			t.Fatalf("after %d transactions of %d keys the kernel had dropped no notification", transactions, floodKeys)
		}
		if err := another.Batch(keysTable(t, fmt.Sprintf("flood%d", transactions), floodKeys)); err != nil {
			t.Fatalf("commit another table's transaction: %v", err)
		}
		transactions++
	}
	select {
	case <-monitor.Missed():
	case <-time.After(monitorWait):
		t.Fatalf("the kernel dropped a notification after %d transactions and Missed never woke", transactions)
	}
	for deadline := time.Now().Add(monitorWait); !monitorParked(); time.Sleep(parkPoll) {
		if time.Now().After(deadline) {
			t.Fatalf("the monitor never waited for a datagram within %s of the overflow", monitorWait)
		}
	}
	if n := len(monitor.changed); n != 0 {
		t.Fatalf("another table's transactions woke Changed %d times", n)
	}
	woke(monitor.Missed())
	socket("grow the monitor's receive buffer back", func(fd int) error {
		if unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, receiveBuffer) != nil {
			return unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, receiveBuffer)
		}
		return nil
	})

	if err := another.Batch(keysTable(t, Table, wholeKeys)); err != nil {
		t.Fatalf("commit another writer's transaction to the scope: %v", err)
	}
	wakes := 0
	quiet := time.After(monitorWait)
count:
	for {
		select {
		case <-monitor.Changed():
			wakes++
			quiet = time.After(rootWait)
		case <-quiet:
			break count
		}
	}
	if woke(monitor.Missed()) {
		t.Fatalf("another writer's transaction of %d keys overflowed the monitor's socket again, so its wakes cannot be counted", wholeKeys)
	}
	if wakes != 1 {
		t.Errorf("another writer's one transaction of %d keys after the overflow drained woke Changed %d times, want once", wholeKeys, wakes)
	}
	t.Logf("the kernel dropped a notification after %d transactions of %d keys", transactions, floodKeys)
}

// keysSet is the set keysTable makes, the one set of the monitor's scope
const keysSet = "addresses"

// keysTable is one transaction that makes table in the inet family with the
// set keysSet of count IPv6 addresses
func keysTable(t *testing.T, table string, count int) []Request {
	t.Helper()
	set := Set{Table: table, Name: keysSet, ID: 1, KeyType: TypeIPv6Addr, KeyLen: 16}
	made, err := set.Create(unix.NFPROTO_INET)
	if err != nil {
		t.Fatal(err)
	}
	keys := make([]Interval, 0, count)
	for i := range count {
		keys = append(keys, Key([]byte{0x20, 0x01, 0x0d, 0xb8, 14: byte(i >> 8), 15: byte(i)}))
	}
	filled, err := set.Fill(unix.NFPROTO_INET, keys)
	if err != nil {
		t.Fatal(err)
	}
	return append([]Request{NewTable(unix.NFPROTO_INET, table), made}, filled...)
}

// socketDropped is how many datagrams the kernel has dropped for the socket
// raw controls
func socketDropped(t *testing.T, raw syscall.RawConn) uint32 {
	t.Helper()
	var meminfo [unix.SK_MEMINFO_VARS]uint32
	size := uint32(unsafe.Sizeof(meminfo))
	var errno syscall.Errno
	err := raw.Control(func(fd uintptr) {
		// x/sys wraps no getsockopt that reads SO_MEMINFO's array
		_, _, errno = unix.Syscall6(unix.SYS_GETSOCKOPT, fd, unix.SOL_SOCKET, unix.SO_MEMINFO,
			uintptr(unsafe.Pointer(&meminfo)), uintptr(unsafe.Pointer(&size)), 0)
	})
	if err != nil || errno != 0 {
		t.Fatalf("read the monitor's socket memory: %v %v", err, errno)
	}
	return meminfo[unix.SK_MEMINFO_DROPS]
}

// monitorParked is whether the goroutine running a monitor's reads waits in
// the poller, which the read OpenMonitor installs does only after it has told
// run of an empty queue
func monitorParked() bool {
	buf := make([]byte, 1<<22)
	for stack := range strings.SplitSeq(string(buf[:runtime.Stack(buf, true)]), "\n\n") {
		if strings.Contains(stack, ".(*Monitor).run(") {
			header, _, _ := strings.Cut(stack, "\n")
			return strings.Contains(header, "[IO wait")
		}
	}
	return false
}

// A chain of the scope that another writer deletes and makes again under a new
// handle while the monitor's subscription is down reads back as written after
// the rejoin, so its owner writes nothing. Another writer's rename of that
// chain out of the scope's names and its flush after wake Changed, by the
// handle the read after the rejoin found. The monitor rejoins on its own
// goroutine, so the test runs in a process of its own namespace.
func TestMonitorWakesForAChainMadeAgainWhileUnsubscribedThenRenamedAway(t *testing.T) {
	netnstest.RunIsolated(t, func(t *testing.T) {
		owner, another := dial(t), dial(t)
		commit := func(conn *Conn, what string, requests ...Request) {
			t.Helper()
			if err := conn.Batch(requests); err != nil {
				t.Fatalf("%s: %v", what, err)
			}
		}
		chain := Chain{Table: Table, Name: "forward", Hook: NoHook}
		rule, err := chain.Rule(unix.NFPROTO_INET, "drop", CountedDrop())
		if err != nil {
			t.Fatal(err)
		}
		commit(owner, "write the chain", NewTable(unix.NFPROTO_INET, Table), chain.Create(unix.NFPROTO_INET), rule)
		t.Cleanup(func() { _ = owner.Batch([]Request{DeleteTable(unix.NFPROTO_INET, Table)}) })
		first := handleOf(t, owner, chain.Name)
		monitor, err := openMonitor(owner, Scope{Chains: []string{chain.Name}})
		if err != nil {
			t.Fatal(err)
		}
		// no read has started, so the rejoin can still be held until the chain is made again
		remade := make(chan struct{})
		rejoin := monitor.reopen
		monitor.reopen = func() error {
			select {
			case <-remade:
				return rejoin()
			case <-monitor.stop:
				return os.ErrClosed
			}
		}
		go monitor.run()
		t.Cleanup(func() { _ = monitor.Close() })
		woken := func(signal <-chan struct{}, what string) {
			t.Helper()
			select {
			case <-signal:
			case <-time.After(monitorWait):
				t.Fatalf("%s within %s", what, monitorWait)
			}
		}
		monitor.mu.Lock()
		err = monitor.file.Close()
		monitor.file = nil
		monitor.mu.Unlock()
		if err != nil {
			t.Fatalf("close the monitor's socket: %v", err)
		}
		woken(monitor.Missed(), "the subscription's loss woke no Missed")
		commit(another, "delete the chain as another writer", chain.Delete(unix.NFPROTO_INET))
		commit(another, "make the chain again as another writer", chain.Create(unix.NFPROTO_INET), rule)
		again := handleOf(t, owner, chain.Name)
		if again == first {
			t.Fatalf("the chain made again kept its handle %d", first)
		}
		close(remade)
		woken(monitor.Missed(), "the rejoin woke no Missed")
		woke(monitor.Changed())
		const away = "elsewhere"
		commit(another, "rename the chain made again out of the scope's names as another writer", renameRequest(again, away))
		commit(another, "flush the renamed chain as another writer", Chain{Table: Table, Name: away}.Flush(unix.NFPROTO_INET))
		woken(monitor.Changed(), "another writer's rename of the chain made again while the subscription was down and its flush woke no Changed")
	})
}

// handleOf is the handle a dump through conn finds chain of Table under
func handleOf(t *testing.T, conn *Conn, chain string) uint64 {
	t.Helper()
	replies, err := conn.Dump(Command(unix.NFT_MSG_GETCHAIN), PutNfgenmsg(nil, unix.NFPROTO_INET))
	if err != nil {
		t.Fatalf("dump the chains: %v", err)
	}
	for _, reply := range replies {
		if table, name, handle, ok := chainHandle(reply); ok && table == Table && name == chain {
			return handle
		}
	}
	t.Fatalf("the table holds no chain %s", chain)
	return 0
}

// renameRequest renames the chain of Table under handle to name, as nft's
// rename sends it
func renameRequest(handle uint64, name string) Request {
	body := netlink.PutAttrString(PutNfgenmsg(nil, unix.NFPROTO_INET), unix.NFTA_CHAIN_TABLE, Table)
	body = netlink.PutAttr(body, unix.NFTA_CHAIN_HANDLE, binary.BigEndian.AppendUint64(nil, handle))
	body = netlink.PutAttrString(body, unix.NFTA_CHAIN_NAME, name)
	return Request{Kind: Command(unix.NFT_MSG_NEWCHAIN), Body: body}
}

// heldQuiet is how long a test watches Changed for a wake it must not make
// while the socket that owns the table stays open, past two of the monitor's
// polls, and releaseWait bounds the wait for the wake that socket's close
// brings, a few of them
const (
	heldQuiet   = 2500 * time.Millisecond
	releaseWait = 5 * time.Second
)

// The close of the socket that owns the table deletes it, or clears the owner
// flag where the persist flag keeps it, and nf_tables notifies neither. The
// monitor reads the table's flags until it finds the flag cleared and wakes
// Changed within a few of its polls of the close: where the read at the start
// found the table owned, and where another program's NEWTABLE set the flag
// after. While the socket stays open, no poll wakes Changed.
func TestMonitorWakesChangedAtTheCloseThatReleasesAnOwnedTable(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	for _, c := range []struct {
		name  string
		flags uint32
		early bool
	}{
		{"a table owned before the monitor opened", tableOwner, true},
		{"a table owned after the monitor opened", tableOwner, false},
		{"a persistent table owned before the monitor opened", tableOwner | tablePersist, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			netnstest.EnterEmptyLoopbackDown(t)
			owner := dial(t)
			var release func() error
			if c.early {
				release = ownTable(t, c.flags)
			}
			monitor, err := OpenMonitor(owner, Scope{Chains: []string{"forward"}})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = monitor.Close() })
			if !c.early {
				release = ownTable(t, c.flags)
				// a NEWTABLE that sets a flag wakes Changed
				select {
				case <-monitor.Changed():
				case <-time.After(monitorWait):
					t.Fatalf("the table made owned woke no Changed within %s", monitorWait)
				}
			}
			select {
			case <-monitor.Changed():
				t.Fatal("Changed woke while the socket that owns the table stayed open")
			case <-time.After(heldQuiet):
			}
			closed := time.Now()
			if err := release(); err != nil {
				t.Fatal(err)
			}
			select {
			case <-monitor.Changed():
				t.Logf("Changed woke %s after the close", time.Since(closed))
			case <-time.After(releaseWait):
				t.Fatalf("the close of the socket that owned the table woke no Changed within %s", releaseWait)
			}
			// the persist flag keeps the table, whose owner flag went with the socket
			want, kept := uint32(0), c.flags&tablePersist != 0
			if kept {
				want = tablePersist
			}
			tables, err := Tables(owner, Table)
			if flags, held := tables[unix.NFPROTO_INET]; err != nil || held != kept || flags != want {
				t.Errorf("after the close the table is held %v with the flags %#x (%v), want held %v with %#x", held, flags, err, kept, want)
			}
		})
	}
}

// ownTable makes the table with flags through a socket of its own, and
// answers that socket's close, which the test's end makes where the test does
// not
func ownTable(t *testing.T, flags uint32) func() error {
	t.Helper()
	setter, err := Dial()
	if err != nil {
		t.Fatal(err)
	}
	release := sync.OnceValue(setter.Close)
	t.Cleanup(func() { _ = release() })
	made := Request{Kind: Command(unix.NFT_MSG_NEWTABLE), Flags: unix.NLM_F_CREATE,
		Body: PutAttrBE32(netlink.PutAttrString(PutNfgenmsg(nil, unix.NFPROTO_INET), unix.NFTA_TABLE_NAME, Table), unix.NFTA_TABLE_FLAGS, flags)}
	if err := setter.Batch([]Request{made}); err != nil {
		if errors.Is(err, unix.EOPNOTSUPP) && flags&tablePersist != 0 {
			t.Skipf("this kernel takes no persist flag: %v", err)
		}
		t.Fatalf("make the table with flags %#x: %v", flags, err)
	}
	return release
}
