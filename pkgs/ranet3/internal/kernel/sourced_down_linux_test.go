// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/logtest"
	"ranet3.com/pkgs/ranet3/internal/netlink"
	"ranet3.com/pkgs/ranet3/internal/netnstest"
	"ranet3.com/pkgs/ranet3/internal/nftables"
	"ranet3.com/pkgs/ranet3/schema"
)

const (
	// sourcedDownPasses is how many passes in a row a test runs that wants no write and one warning
	sourcedDownPasses = 3
	// sourcedRaceTurns is how often each step of another writer comes between a read and its write
	sourcedRaceTurns  = 25
	sourcedDownDevice = "ranetdown0"
)

// downFilter is the sourced filter of a node that is down, with a socket of
// another writer's
type downFilter struct {
	plat   *netlinkPlatform
	filter sourcedFilter
	other  *nftables.Conn
	logs   *capturedLogs
}

// openDownFilter stands the filter as the last pass of a running node does,
// then has a pass of the node that is down read it
func openDownFilter(t *testing.T) *downFilter {
	t.Helper()
	d := standDownFilter(t)
	d.plat.mendSourcedFilter()
	d.told(t, 0)
	return d
}

func standDownFilter(t *testing.T) *downFilter {
	t.Helper()
	d := &downFilter{logs: captureKernelLogs(t), plat: rootRulePlatform(t, sourcedDownDevice),
		filter: sourcedFilter{to: []netip.Prefix{prefix("2001:db8:1::/64")}, from: []netip.Prefix{prefix("2001:db8:2::/64")}, tun: sourcedDownDevice}}
	var err error
	if d.other, err = nftables.Dial(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.other.Close() })
	d.stand(t)
	return d
}

// stand stands the filter as a pass of a running node does
func (d *downFilter) stand(t *testing.T) {
	t.Helper()
	d.plat.forgetSourcedFilter()
	if err := d.plat.standSourcedFilter(d.filter.tun, d.filter.to, d.filter.from); err != nil {
		t.Fatal(err)
	}
	if err := d.settle(); err != nil {
		t.Fatal(err)
	}
}

// settle waits until the filter's monitor has read the end of the last
// transaction with no loss open, and commits one of another table where that end
// does not come. Linux before it batched notifications sends each element of a
// write of the filter in a datagram of its own, which can overflow the monitor
// and take the end with it.
func (d *downFilter) settle() error {
	const table = "settling"
	monitor := d.plat.sourcedWatch.monitor
	for deadline := time.Now().Add(waitBudget); time.Now().Before(deadline); {
		generation, err := d.other.Generation()
		if err != nil {
			return err
		}
		if monitor.Ended(generation, sourcedPoll) {
			if _, reading := monitor.Reading(); reading {
				return nil
			}
		}
		if err := d.other.Batch([]nftables.Request{nftables.NewTable(unix.NFPROTO_INET, table), nftables.DeleteTable(unix.NFPROTO_INET, table)}); err != nil {
			return err
		}
	}
	return fmt.Errorf("the filter's monitor read no transaction to its end within %s", waitBudget)
}

// learns has a pass read the filter again where the monitor lost what the last
// put back notified, as settle says, since that loss voids the reading back
func (d *downFilter) learns(t *testing.T) {
	t.Helper()
	if err := d.settle(); err != nil {
		t.Fatal(err)
	}
	w := d.plat.sourcedWatch
	if stops, _ := w.monitor.Reading(); stops != w.whole.stops {
		d.passes(t, 1, 0)
	}
}

func (d *downFilter) writes(t *testing.T, requests ...nftables.Request) {
	t.Helper()
	if err := d.other.Batch(requests); err != nil {
		t.Fatalf("another writer's batch: %v", err)
	}
}

func (d *downFilter) generation(t *testing.T) uint32 {
	t.Helper()
	generation, err := d.other.Generation()
	if err != nil {
		t.Fatal(err)
	}
	return generation
}

// passes runs count passes of the node that is down and fails t unless they
// committed want transactions
func (d *downFilter) passes(t *testing.T, count int, want uint32) {
	t.Helper()
	before := d.generation(t)
	for range count {
		d.plat.mendSourcedFilter()
	}
	if got := d.generation(t) - before; got != want {
		t.Fatalf("%d passes committed %d transactions, want %d", count, got, want)
	}
}

// told fails t unless the logs warn of putBack filters put back and of left,
// each reason in turn, and of nothing else
func (d *downFilter) told(t *testing.T, putBack int, left ...string) {
	t.Helper()
	put := 0
	var reasons []string
	for line := range strings.Lines(d.logs.String()) {
		var record struct{ Msg, Reason string }
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			t.Fatalf("a log line is not a json record: %q", line)
		}
		switch record.Msg {
		case sourcedPutBack:
			put++
		case sourcedNotPutBack:
			reasons = append(reasons, record.Reason)
		}
	}
	if put != putBack || !slices.Equal(reasons, left) {
		t.Errorf("the logs warn of %d filters put back and leave one for %q, want %d and %q\n%s", put, reasons, putBack, left, d.logs)
	}
}

func (d *downFilter) state(t *testing.T, want string) {
	t.Helper()
	if got := d.plat.readSourcedFilter(); got.State != want {
		t.Errorf("the filter reads %s (%q), want %s", got.State, got.Error, want)
	}
}

// chainsDeleted flushes every chain of the filter and deletes chains, in an
// order nf_tables takes
func chainsDeleted(chains ...nftables.Chain) []nftables.Request {
	var requests []nftables.Request
	for _, chain := range sourcedContents.Chains {
		requests = append(requests, chain.Flush(unix.NFPROTO_INET))
	}
	for _, chain := range chains {
		requests = append(requests, chain.Delete(unix.NFPROTO_INET))
	}
	return requests
}

func filterDeleted() []nftables.Request { return chainsDeleted(sourcedContents.Chains...) }

func chainDeleted(chain nftables.Chain) []nftables.Request {
	return []nftables.Request{chain.Flush(unix.NFPROTO_INET), chain.Delete(unix.NFPROTO_INET)}
}

func tableDeleted() []nftables.Request {
	return []nftables.Request{nftables.DeleteTable(unix.NFPROTO_INET, nftables.Table)}
}

// tableRemade deletes the table and makes one of its name again, empty
func tableRemade() []nftables.Request {
	return append(tableDeleted(), nftables.NewTable(unix.NFPROTO_INET, nftables.Table))
}

// rivalFilter is the filter of another daemon, for the same pairs and a tun of
// its own, and rivalPass the transaction a pass of it writes that filter in,
// over a table it read dormant where dormant is set
func rivalFilter(d *downFilter) sourcedFilter {
	return sourcedFilter{to: d.filter.to, from: d.filter.from, tun: "ranetother0"}
}

func rivalPass(t testing.TB, d *downFilter, dormant bool) []nftables.Request {
	t.Helper()
	requests, err := rivalFilter(d).batch(nftables.Contents{}, dormant)
	if err != nil {
		t.Fatal(err)
	}
	return requests
}

// chainsRenamed renames each chain of the filter by its handle, as nft does
func chainsRenamed(t *testing.T, conn *nftables.Conn) []nftables.Request {
	t.Helper()
	replies, err := conn.Dump(nftables.Command(unix.NFT_MSG_GETCHAIN), nftables.PutNfgenmsg(nil, unix.NFPROTO_INET))
	if err != nil {
		t.Fatal(err)
	}
	var requests []nftables.Request
	for _, reply := range replies {
		table, name, _, _, _ := nftables.DecodeChain(reply)
		if table != nftables.Table || !slices.Contains(sourcedScope.Chains, name) {
			continue
		}
		for kind, value := range reply.Attributes(nftables.SizeofNfgenmsg) {
			if kind != unix.NFTA_CHAIN_HANDLE {
				continue
			}
			body := netlink.PutAttrString(nftables.PutNfgenmsg(nil, unix.NFPROTO_INET), unix.NFTA_CHAIN_TABLE, table)
			body = netlink.PutAttr(body, unix.NFTA_CHAIN_HANDLE, value)
			body = netlink.PutAttrString(body, unix.NFTA_CHAIN_NAME, "was"+name)
			requests = append(requests, nftables.Request{Kind: nftables.Command(unix.NFT_MSG_NEWCHAIN), Body: body})
		}
	}
	if len(requests) != len(sourcedContents.Chains) {
		t.Fatalf("the table lists %d chains of the filter, want %d", len(requests), len(sourcedContents.Chains))
	}
	return requests
}

// A filter another writer deletes whole, in one transaction or chain by chain,
// is written again whole, in one transaction, by one pass of a node that is
// down, with one warning. The passes after it write nothing. The filter put
// back holds the table as before, so its clear deletes the table with it.
func TestNetlinkDeletedSourcedFilterIsPutBackOnceOnANodeThatIsDown(t *testing.T) {
	for _, c := range []struct {
		name  string
		steps [][]nftables.Request
		left  []string
	}{
		{"in one transaction", [][]nftables.Request{filterDeleted()}, nil},
		{"chain by chain", [][]nftables.Request{chainDeleted(sourcedChain), chainDeleted(sourcedOutput), chainDeleted(sourcedCheck)}, []string{sourcedStands}},
		{"emptied first", [][]nftables.Request{chainsDeleted(), filterDeleted()}, []string{sourcedStands}},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := openDownFilter(t)
			last := len(c.steps) - 1
			for _, step := range c.steps[:last] {
				d.writes(t, step...)
				d.passes(t, 1, 0)
			}
			d.told(t, 0, c.left...)
			d.writes(t, c.steps[last]...)
			d.state(t, "absent")
			d.passes(t, 1, 1)
			d.state(t, "held")
			d.passes(t, sourcedDownPasses, 0)
			d.told(t, 1, c.left...)
			if err := d.plat.clearSourcedFilter(); err != nil {
				t.Fatal(err)
			}
			if tables, err := nftables.Tables(d.other, nftables.Table); err != nil || len(tables) != 0 {
				t.Errorf("the clear of the filter put back left the table %v (%v), want it deleted by its last holder", tables, err)
			}
		})
	}
}

// Whatever else a node that is down finds, a chain that stands, one missing or
// changed beside others, a flag on the table, no table or an empty one made
// again under its name, its passes commit nothing and warn once.
func TestNetlinkSourcedFilterThatWasNotDeletedWholeIsLeftOnANodeThatIsDown(t *testing.T) {
	pass, err := sourcedCheck.Rule(unix.NFPROTO_INET, "accept", [][]byte{nftables.Verdict(nftables.Accept)})
	if err != nil {
		t.Fatal(err)
	}
	regular := nftables.Chain{Table: nftables.Table, Name: sourcedOutput.Name, Hook: nftables.NoHook}
	flagged := func(flags uint32, live bool) func(t *testing.T, d *downFilter) {
		return func(t *testing.T, _ *downFilter) { flaggedTable(t, flags, live, nil) }
	}
	for _, c := range []struct {
		name    string
		changes []nftables.Request
		then    func(t *testing.T, d *downFilter)
		reason  string
	}{
		{"one chain deleted", chainDeleted(sourcedOutput), nil, sourcedStands},
		{"two chains deleted", append(chainDeleted(sourcedOutput), chainDeleted(sourcedChain)...), nil, sourcedStands},
		{"the check emptied", []nftables.Request{sourcedCheck.Flush(unix.NFPROTO_INET)}, nil, sourcedStands},
		{"every chain emptied", chainsDeleted(), nil, sourcedStands},
		{"a line added to the check", []nftables.Request{pass}, nil, sourcedStands},
		{"a chain made again of another type", append(chainDeleted(sourcedOutput), regular.Create(unix.NFPROTO_INET)), nil, sourcedStands},
		{"another chain alone under one of the names", append(filterDeleted(), regular.Create(unix.NFPROTO_INET)), nil, sourcedStands},
		{"the table dormant", nil, flagged(unix.NFT_TABLE_F_DORMANT, false), sourcedFlagged},
		{"the filter deleted and the table dormant", filterDeleted(), flagged(unix.NFT_TABLE_F_DORMANT, false), sourcedFlagged},
		{"the table replaced by one a socket owns", tableDeleted(), flagged(0x2, true), sourcedFlagged},
		{"the table deleted", tableDeleted(), nil, sourcedNoTable},
		{"the table deleted and made again empty", tableRemade(), nil, sourcedOtherTable},
		{"the table deleted, then made again empty", tableDeleted(), func(t *testing.T, d *downFilter) {
			d.writes(t, nftables.NewTable(unix.NFPROTO_INET, nftables.Table))
		}, sourcedOtherTable},
		{"the filter deleted, then its table, made again empty", filterDeleted(), func(t *testing.T, d *downFilter) {
			d.writes(t, tableRemade()...)
		}, sourcedOtherTable},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := openDownFilter(t)
			d.writes(t, c.changes...)
			if c.then != nil {
				c.then(t, d)
			}
			before, err := nftables.Tables(d.other, nftables.Table)
			if err != nil {
				t.Fatal(err)
			}
			d.passes(t, sourcedDownPasses, 0)
			d.told(t, 0, c.reason)
			if got := d.plat.readSourcedFilter(); got.State == "held" {
				t.Errorf("the filter reads held over %s", c.name)
			}
			after, err := nftables.Tables(d.other, nftables.Table)
			if err != nil {
				t.Fatal(err)
			}
			if fmt.Sprint(before) != fmt.Sprint(after) {
				t.Errorf("the passes moved the table's flags from %v to %v", before, after)
			}
		})
	}
}

// A filter deleted after another daemon wrote its own over it is not put back,
// whether a pass read the other's in between or not, and neither is one whose
// chains were renamed, one deleted while the monitor lost notifications, and
// one a running node wrote again since.
func TestNetlinkSourcedFilterNotKnownToBeItsOwnIsNotPutBack(t *testing.T) {
	for _, c := range []struct {
		name string
		take func(t *testing.T, d *downFilter)
		left []string
	}{
		{"another daemon's, read in between", func(t *testing.T, d *downFilter) {
			d.writes(t, rivalPass(t, d, false)...)
			d.passes(t, 1, 0)
			d.writes(t, filterDeleted()...)
		}, []string{sourcedStands, sourcedNotOurs}},
		{"another daemon's, between two reads", func(t *testing.T, d *downFilter) {
			d.writes(t, rivalPass(t, d, false)...)
			d.writes(t, filterDeleted()...)
		}, []string{sourcedNotOurs}},
		{"another daemon's, in the place of the one deleted", func(t *testing.T, d *downFilter) {
			d.writes(t, filterDeleted()...)
			d.writes(t, rivalPass(t, d, false)...)
			d.writes(t, filterDeleted()...)
		}, []string{sourcedNotOurs}},
		{"its own, renamed", func(t *testing.T, d *downFilter) {
			d.writes(t, chainsRenamed(t, d.other)...)
		}, []string{sourcedNotOurs}},
		{"any, where the monitor stopped reading in between", func(t *testing.T, d *downFilter) {
			d.plat.sourcedWatch.whole.stops += 2
			d.writes(t, filterDeleted()...)
		}, []string{sourcedNotOurs}},
		{"its own, written again since", func(t *testing.T, d *downFilter) {
			d.writes(t, filterDeleted()...)
			d.stand(t)
			d.writes(t, filterDeleted()...)
		}, []string{sourcedNotOurs}},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := openDownFilter(t)
			c.take(t, d)
			if err := d.settle(); err != nil {
				t.Fatal(err)
			}
			d.state(t, "absent")
			d.passes(t, sourcedDownPasses, 0)
			d.told(t, 0, c.left...)
			d.state(t, "absent")
		})
	}
}

// monitorSocket is the descriptor and the port of the filter's monitor, the one
// netfilter socket of the process that has joined a group
func monitorSocket(t *testing.T) (socket int, port uint32) {
	t.Helper()
	joined := 0
	for fd := range netfilterSockets(t) {
		address, err := unix.Getsockname(fd)
		if err != nil {
			t.Fatal(err)
		}
		if bound, ok := address.(*unix.SockaddrNetlink); ok && bound.Groups != 0 {
			socket, port = fd, bound.Pid
			joined++
		}
	}
	if joined != 1 {
		t.Fatalf("precondition: %d netfilter sockets have joined a group, want the monitor's alone", joined)
	}
	return socket, port
}

// withhold has the kernel drop each datagram for socket that begins with a
// notification of one of commands and pass every other, in place of what it
// withheld before. The kernel reports no loss for a datagram a filter drops.
func withhold(t *testing.T, socket int, commands ...int) {
	t.Helper()
	filter := []unix.SockFilter{{Code: unix.BPF_LD | unix.BPF_H | unix.BPF_ABS, K: 4}}
	for _, command := range commands {
		kind := binary.BigEndian.Uint16(binary.NativeEndian.AppendUint16(nil, nftables.Command(command)))
		filter = append(filter,
			unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: uint32(kind), Jf: 1},
			unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: 0})
	}
	filter = append(filter, unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: ^uint32(0)})
	if err := unix.SetsockoptSockFprog(socket, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}); err != nil {
		t.Fatal(err)
	}
}

// unread is whether the kernel holds datagrams for the netfilter socket at port,
// by the Rmem column of /proc/net/netlink (netlink_seq_show in af_netlink.c)
func unread(t *testing.T, port uint32) bool {
	t.Helper()
	raw, err := os.ReadFile("/proc/thread-self/net/netlink")
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.Lines(string(raw)) {
		// sk, Eth, Pid, Groups, Rmem, then other counters
		fields := strings.Fields(line)
		if len(fields) > 4 && fields[1] == strconv.Itoa(unix.NETLINK_NETFILTER) && fields[2] == strconv.FormatUint(uint64(port), 10) {
			return fields[4] != "0"
		}
	}
	t.Fatalf("no netfilter socket has port %d", port)
	return false
}

// Another daemon's write whose end a loss took is older than the filter the node
// wrote over it, whether the monitor read no end since or that of the last
// transaction alone. So once a pass of the node that is down read its filter
// whole, one deleted since is put back.
func TestNetlinkSourcedFilterWrittenBehindALossIsKnownToBeItsOwn(t *testing.T) {
	for _, c := range []struct {
		name string
		// ended has the monitor read the end of the transaction the whole read begins at
		ended bool
	}{
		{"no end read since", false},
		{"the last end read alone", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := openDownFilter(t)
			monitor := d.plat.sourcedWatch.monitor
			socket, port := monitorSocket(t)
			size, err := unix.GetsockoptInt(socket, unix.SOL_SOCKET, unix.SO_RCVBUF)
			if err != nil {
				t.Fatal(err)
			}
			withhold(t, socket, unix.NFT_MSG_NEWGEN)
			if err := unix.SetsockoptInt(socket, unix.SOL_SOCKET, unix.SO_RCVBUF, 1); err != nil {
				t.Fatal(err)
			}
			before, _ := monitor.Reading()
			waitFor(t, func() bool {
				d.writes(t, rivalPass(t, d, false)...)
				stops, _ := monitor.Reading()
				return stops != before
			})
			// the kernel reports the size doubled
			if unix.SetsockoptInt(socket, unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, size/2) != nil {
				if err := unix.SetsockoptInt(socket, unix.SOL_SOCKET, unix.SO_RCVBUF, size/2); err != nil {
					t.Fatal(err)
				}
			}
			// Linux before it batched notifications sends each element by itself, and without them the node's write fits the queue
			withhold(t, socket, unix.NFT_MSG_NEWGEN, unix.NFT_MSG_NEWSETELEM)
			d.plat.forgetSourcedFilter()
			if err := d.plat.standSourcedFilter(d.filter.tun, d.filter.to, d.filter.from); err != nil {
				t.Fatal(err)
			}
			// a loss is read ahead of the node's own notifications, so none is left to read behind them
			waitFor(t, func() bool { return !unread(t, port) })
			waitFor(t, func() bool {
				_, reading := monitor.Reading()
				return reading
			})
			withhold(t, socket)
			if monitor.Ended(d.generation(t), 0) {
				t.Fatal("precondition: the monitor read the end of the node's write")
			}
			if c.ended {
				if err := d.settle(); err != nil {
					t.Fatal(err)
				}
			}
			d.passes(t, 1, 0)
			d.writes(t, filterDeleted()...)
			d.passes(t, 1, 1)
			d.told(t, 1)
			d.state(t, "held")
		})
	}
}

// A filter deleted ahead of the first pass of the node that is down is not put
// back, since nothing tells that pass whose it was, and is warned of each time
// the node goes down so. One such pass that reads it whole is enough for the
// next.
func TestNetlinkSourcedFilterDeletedAheadOfTheFirstPassOfANodeThatIsDownIsNotPutBack(t *testing.T) {
	d := standDownFilter(t)
	left := []string{sourcedNotOurs, sourcedNotOurs}
	for down := range left {
		d.writes(t, filterDeleted()...)
		d.passes(t, sourcedDownPasses, 0)
		d.told(t, 0, left[:down+1]...)
		d.state(t, "absent")
		d.stand(t)
	}
	d.passes(t, 1, 0)
	d.writes(t, filterDeleted()...)
	d.passes(t, 1, 1)
	d.told(t, 1, left...)
	d.state(t, "held")
}

// The first read of a down follows no whole read, so no write can follow it and
// it waits for no end on the monitor. It gives a deleted filter the same reason
// ahead of that end and behind it. Where it finds the filter whole, the next pass
// puts back one deleted since.
func TestNetlinkFirstReadOfTheSourcedFilterOnADownWaitsForNoEnd(t *testing.T) {
	// first runs that pass beside a monitor that has read no end, as nothing committed since it opened
	first := func(t *testing.T, changes ...nftables.Request) *downFilter {
		t.Helper()
		d := standDownFilter(t)
		if err := d.plat.unwatchSourced(); err != nil {
			t.Fatal(err)
		}
		d.writes(t, changes...)
		if _, err := d.plat.watchSourced(); err != nil {
			t.Fatal(err)
		}
		monitor := d.plat.sourcedWatch.monitor
		if _, reading := monitor.Reading(); !reading || monitor.Ended(d.generation(t), 0) {
			t.Fatalf("the monitor just opened reads %t, want it to read and to have read no end", reading)
		}
		began := time.Now()
		d.passes(t, 1, 0)
		if took := time.Since(began); took >= sourcedEndWait {
			t.Errorf("the first pass of a down took %s, want it to wait for no end", took)
		}
		return d
	}
	t.Run("the filter in place", func(t *testing.T) {
		d := first(t)
		d.told(t, 0)
		d.writes(t, filterDeleted()...)
		d.passes(t, 1, 1)
		d.told(t, 1)
		d.state(t, "held")
	})
	t.Run("the filter deleted", func(t *testing.T) {
		d := first(t, filterDeleted()...)
		d.told(t, 0, sourcedNotOurs)
		if err := d.settle(); err != nil {
			t.Fatal(err)
		}
		d.passes(t, sourcedDownPasses, 0)
		d.told(t, 0, sourcedNotOurs)
		d.state(t, "absent")
	})
}

// A dump can miss a transaction that the generation of its read already counts,
// and so find a filter whole that is not. That transaction counts as done since
// the read. A filter another writer wrote over or renamed in it is not put back
// once it is gone, and one deleted in it is, as one deleted right behind the
// read.
func TestNetlinkSourcedFilterChangedInATransactionItsReadMissed(t *testing.T) {
	for _, c := range []struct {
		name   string
		missed func(t *testing.T, d *downFilter) []nftables.Request
		// stands is whether the next pass finds a chain, all of which another writer deletes behind that pass
		stands bool
		put    int
		left   []string
	}{
		{"deleted", func(*testing.T, *downFilter) []nftables.Request { return filterDeleted() }, false, 1, nil},
		{"written over", func(t *testing.T, d *downFilter) []nftables.Request { return rivalPass(t, d, false) }, true, 0, []string{sourcedStands, sourcedNotOurs}},
		{"renamed", func(t *testing.T, d *downFilter) []nftables.Request { return chainsRenamed(t, d.other) }, false, 0, []string{sourcedNotOurs}},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := openDownFilter(t)
			d.writes(t, c.missed(t, d)...)
			// as a read leaves it that began behind the transaction and whose dump came ahead of it
			d.plat.sourcedWatch.whole.generation = d.generation(t)
			if err := d.settle(); err != nil {
				t.Fatal(err)
			}
			if c.stands {
				d.passes(t, 1, 0)
				d.writes(t, filterDeleted()...)
			}
			d.passes(t, 1, uint32(c.put))
			d.passes(t, sourcedDownPasses, 0)
			d.told(t, c.put, c.left...)
		})
	}
}

// Once a pass has put the filter back, or has read it whole again with no write
// of its own, the next loss of the same kind is warned of again. Once one has
// read it whole, a filter another daemon had written over before is known to be
// the node's own and put back.
func TestNetlinkSourcedFilterReadWholeAgainForgetsWhatWasLeft(t *testing.T) {
	d := openDownFilter(t)
	flush := sourcedCheck.Flush(unix.NFPROTO_INET)
	left := []string{sourcedStands, sourcedStands}
	for turn := range left {
		d.writes(t, flush)
		d.passes(t, sourcedDownPasses, 0)
		d.told(t, turn, left[:turn+1]...)
		d.writes(t, filterDeleted()...)
		d.passes(t, 1, 1)
		d.learns(t)
	}
	put := len(left)
	for range 2 {
		if err := makeFlaggedTable(d.other, unix.NFT_TABLE_F_DORMANT, nil); err != nil {
			t.Fatalf("set the table dormant: %v", err)
		}
		d.passes(t, sourcedDownPasses, 0)
		left = append(left, sourcedFlagged)
		d.told(t, put, left...)
		// awake again, the filter reads whole
		d.writes(t, nftables.NewTable(unix.NFPROTO_INET, nftables.Table))
		d.passes(t, 1, 0)
	}
	d.writes(t, rivalPass(t, d, false)...)
	d.stand(t)
	d.passes(t, 1, 0)
	d.writes(t, filterDeleted()...)
	d.passes(t, 1, 1)
	d.state(t, "held")
	d.told(t, put+1, left...)
}

// Another writer's transaction that commits between the read that found the
// filter deleted and the write stands: the kernel refuses the write whole with
// ERESTART, whatever the transaction did, so no two filters meet and no chain of
// the other writer's changes. Where the filter is still gone from the table it
// was read in, the next pass puts it back.
func TestNetlinkSourcedFilterWriteIsRefusedBehindAnotherWritersTransaction(t *testing.T) {
	made := func(chain nftables.Chain) func(*testing.T, *downFilter, int) []nftables.Request {
		return func(*testing.T, *downFilter, int) []nftables.Request {
			return []nftables.Request{chain.Create(unix.NFPROTO_INET)}
		}
	}
	for _, c := range []struct {
		name  string
		steps func(t *testing.T, d *downFilter, turn int) []nftables.Request
		next  string
	}{
		{"another daemon's filter", func(t *testing.T, d *downFilter, _ int) []nftables.Request { return rivalPass(t, d, false) }, "unknown"},
		{"the forward chain", made(sourcedChain), "unknown"},
		{"the check", made(sourcedCheck), "unknown"},
		{"the output chain", made(sourcedOutput), "unknown"},
		{"the table's deletion", func(*testing.T, *downFilter, int) []nftables.Request { return tableDeleted() }, "absent"},
		{"the table deleted and made again empty", func(*testing.T, *downFilter, int) []nftables.Request { return tableRemade() }, "absent"},
		{"a table of another name", func(_ *testing.T, _ *downFilter, turn int) []nftables.Request {
			return []nftables.Request{nftables.NewTable(unix.NFPROTO_INET, fmt.Sprintf("elsewhere%d", turn))}
		}, "held"},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := openDownFilter(t)
			for turn := range sourcedRaceTurns {
				d.stand(t)
				d.passes(t, 1, 0)
				d.writes(t, filterDeleted()...)
				w := d.plat.sourcedWatch
				generation, deleted, left := w.deleted(d.filter, w.list)
				if !deleted {
					t.Fatalf("turn %d: the read after the deletion leaves the filter: %+v", turn, left)
				}
				d.writes(t, c.steps(t, d, turn)...)
				stood, before := sourcedFilterSpecs(t), d.generation(t)
				if left := d.plat.putSourcedBack(w, d.filter, generation); left.why != sourcedUnwritten || left.found != unix.ERESTART.Error() {
					t.Fatalf("turn %d: the write behind %s was left for %+v, want %q with %v", turn, c.name, left, sourcedUnwritten, unix.ERESTART)
				}
				if after := d.generation(t); after != before {
					t.Fatalf("turn %d: the refused write moved the generation from %d to %d", turn, before, after)
				}
				if held := sourcedFilterSpecs(t); !slices.Equal(held, stood) {
					t.Fatalf("turn %d: the refused write left the lines %q, want %q", turn, held, stood)
				}
				d.plat.mendSourcedFilter()
				d.state(t, c.next)
				d.writes(t, nftables.NewTable(unix.NFPROTO_INET, nftables.Table), nftables.DeleteTable(unix.NFPROTO_INET, nftables.Table))
			}
		})
	}
}

// Another writer that sets the table dormant between the read and the write
// has it stay dormant and without the filter
func TestNetlinkSourcedFilterWriteIsRefusedInATableSetDormantBehindTheRead(t *testing.T) {
	d := openDownFilter(t)
	for turn := range sourcedRaceTurns {
		d.stand(t)
		d.passes(t, 1, 0)
		d.writes(t, filterDeleted()...)
		w := d.plat.sourcedWatch
		generation, deleted, left := w.deleted(d.filter, w.list)
		if !deleted {
			t.Fatalf("turn %d: the read after the deletion leaves the filter: %+v", turn, left)
		}
		if err := makeFlaggedTable(d.other, unix.NFT_TABLE_F_DORMANT, nil); err != nil {
			t.Fatal(err)
		}
		if left := d.plat.putSourcedBack(w, d.filter, generation); left.why != sourcedUnwritten {
			t.Fatalf("turn %d: the write into the dormant table was left for %+v, want %q", turn, left, sourcedUnwritten)
		}
		d.passes(t, 1, 0)
		tables, err := nftables.Tables(d.other, nftables.Table)
		if err != nil {
			t.Fatal(err)
		}
		if tables[unix.NFPROTO_INET] != unix.NFT_TABLE_F_DORMANT || len(sourcedFilterSpecs(t)) != 0 {
			t.Fatalf("turn %d: the table carries the flags %#x and the lines %q, want it dormant with none", turn, tables[unix.NFPROTO_INET], sourcedFilterSpecs(t))
		}
	}
}

// A listing can miss a chain that stands with no error, so the write itself is
// refused beside any chain of the filter's, with EEXIST at the generation in
// force, and changes nothing
func TestNetlinkSourcedFilterWriteIsRefusedBesideAChainItsReadMissed(t *testing.T) {
	for _, c := range []struct {
		name    string
		changes []nftables.Request
	}{
		{"the whole filter", nil},
		{"the forward chain", chainsDeleted(sourcedCheck, sourcedOutput)},
		{"the check", chainsDeleted(sourcedChain, sourcedOutput)},
		{"the output chain", chainsDeleted(sourcedChain, sourcedCheck)},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := openDownFilter(t)
			d.writes(t, c.changes...)
			w := d.plat.sourcedWatch
			generation, deleted, left := w.deleted(d.filter, func() (map[uint8]uint32, nftables.Readback, error) {
				tables, err := nftables.Tables(w.conn, nftables.Table)
				return tables, nftables.Readback{}, err
			})
			if !deleted {
				t.Fatalf("a listing with none of the chains leaves the filter: %+v", left)
			}
			stood, before := sourcedFilterSpecs(t), d.generation(t)
			if left := d.plat.putSourcedBack(w, d.filter, generation); left.why != sourcedUnwritten || left.found != unix.EEXIST.Error() {
				t.Fatalf("the write beside %s was left for %+v, want %q with %v", c.name, left, sourcedUnwritten, unix.EEXIST)
			}
			if after, held := d.generation(t), sourcedFilterSpecs(t); after != before || !slices.Equal(held, stood) {
				t.Errorf("the refused write moved the generation from %d to %d and the lines from %q to %q", before, after, stood, held)
			}
		})
	}
}

// A read that fails, one cut short by a change, and a monitor closed ahead of
// the deletion or behind its end leave the filter deleted, with one warning. No
// pass waits for a monitor that reads nothing.
func TestNetlinkSourcedFilterIsLeftWhereItsReadFailsOnANodeThatIsDown(t *testing.T) {
	t.Run("a dump interrupted by a change", func(t *testing.T) {
		d := openDownFilter(t)
		d.writes(t, filterDeleted()...)
		w := d.plat.sourcedWatch
		_, deleted, left := w.deleted(d.filter, func() (map[uint8]uint32, nftables.Readback, error) {
			tables, err := nftables.Tables(w.conn, nftables.Table)
			if err != nil {
				t.Fatal(err)
			}
			return tables, nftables.Readback{}, netlink.ErrDumpInterrupted
		})
		if deleted || left.why != sourcedUnread || left.found != netlink.ErrDumpInterrupted.Error() {
			t.Errorf("an interrupted dump reads the filter deleted %t and leaves it for %+v, want %q with %v", deleted, left, sourcedUnread, netlink.ErrDumpInterrupted)
		}
	})
	for _, c := range []struct {
		name   string
		breaks func(w *sourcedWatch) error
		// behind has the monitor read the deletion to its end first
		behind bool
		reason string
	}{
		{"a socket that answers nothing", func(w *sourcedWatch) error { return w.conn.Close() }, false, sourcedUnread},
		{"a monitor that reads no more", func(w *sourcedWatch) error { return w.monitor.Close() }, false, sourcedBehind},
		{"a monitor that reads no more behind the deletion", func(w *sourcedWatch) error { return w.monitor.Close() }, true, sourcedNotOurs},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := openDownFilter(t)
			if c.behind {
				d.writes(t, filterDeleted()...)
				if err := d.settle(); err != nil {
					t.Fatal(err)
				}
			}
			if err := c.breaks(d.plat.sourcedWatch); err != nil {
				t.Fatal(err)
			}
			if !c.behind {
				d.writes(t, filterDeleted()...)
			}
			began := time.Now()
			d.passes(t, sourcedDownPasses, 0)
			if took := time.Since(began); took >= sourcedEndWait {
				t.Errorf("%d passes over %s took %s, want none to wait for it", sourcedDownPasses, c.name, took)
			}
			d.told(t, 0, c.reason)
			d.state(t, "absent")
		})
	}
}

// A write of the filter that committed is told as that, and one whose answer was
// lost as that, whatever the reading back finds: no answer, a chain another
// writer emptied since or no filter. Either ends the last reason, and a write the
// kernel refused keeps it, so that one refused at each pass is warned of once.
// The filter written counts as this run's only once a read found it whole. One
// deleted ahead of that stays away with one warning, and one deleted behind it is
// put back once.
func TestNetlinkSourcedFilterWriteIsToldWhateverItsReadingBackFinds(t *testing.T) {
	lost := &nftables.CommitUnknown{Err: unix.ENOBUFS}
	emptied := func(t *testing.T, d *downFilter) { d.writes(t, sourcedCheck.Flush(unix.NFPROTO_INET)) }
	gone := func(t *testing.T, d *downFilter) { d.writes(t, filterDeleted()...) }
	readThenGone := func(t *testing.T, d *downFilter) {
		if err := d.settle(); err != nil {
			t.Fatal(err)
		}
		d.passes(t, 1, 0)
		gone(t, d)
	}
	for _, c := range []struct {
		name      string
		refused   bool
		answer    error
		put, lost int
		// behind runs between the write and its reading back, which fails where unread
		behind func(t *testing.T, d *downFilter)
		unread bool
		left   string
		state  string
		// later runs behind the reading back, ahead of the pass that commits next
		later  func(t *testing.T, d *downFilter)
		next   uint32
		warned []string
	}{
		{"a reading back that fails", false, nil, 1, 0, nil, true, sourcedUnread, "held", nil, 0, nil},
		{"a reading back that fails, then a whole read and a deletion", false, nil, 1, 0, nil, true, sourcedUnread, "held", readThenGone, 1, nil},
		{"a reading back that fails over a chain emptied, then a deletion", false, nil, 1, 0, emptied, true, sourcedUnread, "unknown", gone, 0, []string{sourcedNotOurs}},
		{"a chain emptied since", false, nil, 1, 0, emptied, false, sourcedStands, "unknown", nil, 0, []string{sourcedStands}},
		{"a chain emptied since, then a deletion", false, nil, 1, 0, emptied, false, sourcedStands, "unknown", gone, 0, []string{sourcedNotOurs}},
		{"the filter deleted again", false, nil, 1, 0, gone, false, sourcedNotOurs, "absent", nil, 0, []string{sourcedNotOurs}},
		{"a lost answer to a write that committed", false, lost, 0, 1, nil, false, "", "held", nil, 0, nil},
		{"a lost answer and a reading back that fails, then a whole read and a deletion", false, lost, 0, 1, nil, true, sourcedUnread, "held", readThenGone, 1, nil},
		{"a lost answer and a reading back that fails over a chain emptied, then a deletion", false, lost, 0, 1, emptied, true, sourcedUnread, "unknown", gone, 0, []string{sourcedNotOurs}},
		{"a lost answer and a chain emptied since, then a deletion", false, lost, 0, 1, emptied, false, sourcedStands, "unknown", gone, 0, []string{sourcedNotOurs}},
		{"a lost answer to a write that did not commit", true, lost, 0, 1, nil, false, sourcedNotOurs, "absent", nil, 0, []string{sourcedNotOurs}},
		{"a write the kernel refused", true, unix.ERESTART, 0, 0, nil, false, sourcedUnwritten, "absent", nil, 1, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := openDownFilter(t)
			d.writes(t, filterDeleted()...)
			w := d.plat.sourcedWatch
			generation, deleted, left := w.deleted(d.filter, w.list)
			if !deleted {
				t.Fatalf("the read after the deletion leaves the filter: %+v", left)
			}
			if !c.refused {
				requests, err := d.filter.again()
				if err != nil {
					t.Fatal(err)
				}
				if err := d.plat.sourcedFilterHeld.WriteAt(w.conn, requests, generation); err != nil {
					t.Fatal(err)
				}
			}
			if c.behind != nil {
				c.behind(t, d)
			}
			conn := w.conn
			if c.unread {
				closed, err := nftables.Dial()
				if err != nil {
					t.Fatal(err)
				}
				if err := closed.Close(); err != nil {
					t.Fatal(err)
				}
				w.conn = closed
			}
			const last = "the reason of an earlier pass"
			w.left = last
			left = w.wrote(d.filter, c.answer)
			w.conn = conn
			if left.why != c.left {
				t.Errorf("behind the write the filter is left for %+v, want %q", left, c.left)
			}
			if kept := w.left == last; kept != (c.put+c.lost == 0) {
				t.Errorf("the write keeps the last reason %t, want %t", kept, !kept)
			}
			d.told(t, c.put)
			if got := strings.Count(d.logs.String(), sourcedUnanswered); got != c.lost {
				t.Errorf("the logs warn of a lost answer %d times, want %d\n%s", got, c.lost, d.logs)
			}
			d.state(t, c.state)
			if c.later != nil {
				c.later(t, d)
			}
			d.passes(t, 1, c.next)
			d.passes(t, sourcedDownPasses, 0)
			d.told(t, c.put+int(c.next), c.warned...)
		})
	}
}

// behindPutBack is a log handler that runs behind once, behind the record of a
// filter put back, which a pass tells ahead of its reading back
type behindPutBack struct {
	slog.Handler
	behind func()
}

func (h *behindPutBack) Handle(ctx context.Context, record slog.Record) error {
	err := h.Handler.Handle(ctx, record)
	// the test's own pass alone logs this record, so no other goroutine touches behind
	if record.Message == sourcedPutBack && h.behind != nil {
		behind := h.behind
		h.behind = nil
		behind()
	}
	return err
}

// A filter put back and deleted again ahead of its reading back stays away with
// one warning, since no read found it whole. One deleted behind that reading is
// put back again.
func TestNetlinkSourcedFilterPutBackIsItsOwnOnlyOnceItReadsWhole(t *testing.T) {
	d := openDownFilter(t)
	d.writes(t, filterDeleted()...)
	d.passes(t, 1, 1)
	d.learns(t)
	d.writes(t, filterDeleted()...)
	logtest.SetDefault(t, slog.New(&behindPutBack{slog.NewJSONHandler(d.logs, nil), func() { d.writes(t, filterDeleted()...) }}))
	d.passes(t, 1, 2)
	d.told(t, 2, sourcedNotOurs)
	d.passes(t, sourcedDownPasses, 0)
	d.told(t, 2, sourcedNotOurs)
	d.state(t, "absent")
}

// What another writer did to the filter ahead of its deletion and does again
// right behind the write that puts it back is warned of both times, so the last
// line never tells of a filter put back that drops nothing. The passes after it
// say nothing more.
func TestNetlinkSourcedFilterSpoiledBehindItsWriteIsWarnedOfAgain(t *testing.T) {
	for _, c := range []struct {
		name  string
		spoil func(t *testing.T, d *downFilter)
		left  string
	}{
		{"a chain emptied", func(t *testing.T, d *downFilter) {
			d.writes(t, sourcedCheck.Flush(unix.NFPROTO_INET))
		}, sourcedStands},
		{"the table dormant", func(t *testing.T, d *downFilter) {
			if err := makeFlaggedTable(d.other, unix.NFT_TABLE_F_DORMANT, nil); err != nil {
				t.Fatalf("set the table dormant: %v", err)
			}
		}, sourcedFlagged},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := openDownFilter(t)
			c.spoil(t, d)
			d.passes(t, 1, 0)
			d.told(t, 0, c.left)
			// a table made with no flag is awake
			d.writes(t, nftables.NewTable(unix.NFPROTO_INET, nftables.Table))
			d.writes(t, filterDeleted()...)
			logtest.SetDefault(t, slog.New(&behindPutBack{slog.NewJSONHandler(d.logs, nil), func() { c.spoil(t, d) }}))
			d.passes(t, 1, 2)
			d.told(t, 1, c.left, c.left)
			d.passes(t, sourcedDownPasses, 0)
			d.told(t, 1, c.left, c.left)
		})
	}
}

// behindDown is one way from a down, whose pass read the filter whole, to the
// next stopped pass, with the filter deleted on it
type behindDown struct {
	name string
	// writes is whether next commits a transaction ahead of the last deletion
	writes bool
	// next has gone delete the filter behind its last stand, and ends with the node down. The loop may run gone only after next returns.
	next func(t *testing.T, r *Reconciler, reads *sourcedReads, gone func() error)
}

// heldUp has r run the whole pass of an up and holds the loop at its answer,
// which nothing buffers, so what the loop alone touches is the test's until
// down. down asks for the node down and lets the loop go on, which runs no pass
// in between.
func heldUp(t *testing.T, r *Reconciler) (down func() error) {
	t.Helper()
	request := &enabling{done: make(chan error)}
	r.wake <- request
	for deadline := time.Now().Add(waitBudget); request.outcome.Load() != enableAnswered; time.Sleep(sourcedPoll) {
		if time.Now().After(deadline) {
			t.Fatalf("the up did not end within %s", waitBudget)
		}
	}
	return func() error { return errors.Join(r.setEnabled(false), <-request.done) }
}

// run fails t unless the stopped passes behind c put the filter back once, by
// one transaction, where it is known to be this run's, and else warn of it once
// and commit nothing
func (c behindDown) run(t *testing.T, known bool) {
	netnstest.RunIsolated(t, func(t *testing.T) {
		logs := captureKernelLogs(t)
		r, _ := sourcedLoop(t, false, nil)
		if err := r.FirstPassError(); err != nil {
			t.Fatal(err)
		}
		quietSourced(t, r)
		asked := time.Now()
		if err := r.setEnabled(false); err != nil {
			t.Fatal(err)
		}
		awaitSourced(t, r, asked, sourcedRestoreBudget, "the down left no withdrawn status over an enforced filter", func(s sourcedSample) bool {
			return s.status.State == "withdrawn" && s.healthy() && s.enforcing && r.Stats().Stopped && s.passAt.After(asked)
		})
		quietSourced(t, r)
		other, err := nftables.Dial()
		if err != nil {
			t.Fatal(err)
		}
		defer other.Close()
		reads, ok := sourcedPassReads.Load(r)
		if !ok {
			t.Fatal("the loop has no hook on its filter reads")
		}
		generation := func() uint32 {
			generation, err := other.Generation()
			if err != nil {
				t.Errorf("read the generation: %v", err)
			}
			return generation
		}
		before := generation()
		var ahead, behind atomic.Uint32
		c.next(t, r, reads.(*sourcedReads), func() error {
			ahead.Store(generation())
			err := other.Batch(filterDeleted())
			behind.Store(generation())
			return err
		})
		// the kernel never counts a generation 0
		for deadline := time.Now().Add(waitBudget); behind.Load() == 0; time.Sleep(sourcedPoll) {
			if time.Now().After(deadline) {
				t.Fatalf("the filter was not deleted within %s", waitBudget)
			}
		}
		if wrote := ahead.Load() - before; (wrote != 0) != c.writes {
			t.Errorf("%s committed %d transactions ahead of the deletion, want any %t", c.name, wrote, c.writes)
		}
		told := func(line string) int { return strings.Count(logs.String(), line) }
		for deadline := time.Now().Add(waitBudget); told(sourcedPutBack)+told(sourcedNotPutBack) == 0; time.Sleep(sourcedPoll) {
			if time.Now().After(deadline) {
				t.Fatalf("no stopped pass told of the deleted filter within %s, and %d transactions followed its deletion\n%s", waitBudget, generation()-behind.Load(), logs)
			}
		}
		quietSourced(t, r)
		wantPut, wantLeft := 0, 1
		if known {
			wantPut, wantLeft = 1, 0
		}
		if put, left := told(sourcedPutBack), told(sourcedNotOurs); put != wantPut || left != wantLeft {
			t.Errorf("behind %s the logs warn of %d filters put back and %d not known to be this run's, want %d and %d\n%s", c.name, put, left, wantPut, wantLeft, logs)
		}
		if wrote := generation() - behind.Load(); wrote != uint32(wantPut) {
			t.Errorf("behind %s %d transactions followed the deletion of the filter, want %d", c.name, wrote, wantPut)
		}
		if enforcing, held := sourcedEnforced(); enforcing != known {
			t.Errorf("behind %s the kernel enforces the filter %t, want %t, %s", c.name, enforcing, known, held)
		}
	})
}

// What the stopped passes read of the filter ends with the next pass of a running
// node, also one that writes nothing or fails at the filter, and with the next
// hold of a stopped one. A filter another writer deletes behind any of them, ahead
// of the next read of a stopped pass, stays away with one warning, and nothing is
// committed after its deletion.
func TestNetlinkSourcedFilterReadOnOneDownIsNotKnownOnTheNext(t *testing.T) {
	for _, c := range []behindDown{
		{"an up that writes nothing", false, func(t *testing.T, r *Reconciler, _ *sourcedReads, gone func() error) {
			// a running pass stands the filter once more behind a read of it, so the deletion waits for the pass to end
			down := heldUp(t, r)
			if err := errors.Join(gone(), down()); err != nil {
				t.Fatal(err)
			}
		}},
		{"an up that fails at the filter", false, func(t *testing.T, r *Reconciler, reads *sourcedReads, gone func() error) {
			fails := func() error { return errors.Join(gone(), unix.EIO) }
			reads.stand.Store(&fails)
			if err := r.setEnabled(true); !errors.Is(err, unix.EIO) {
				t.Fatalf("the up answered %v, want %v", err, unix.EIO)
			}
		}},
		{"a hold with the filter deleted ahead of its read", true, func(t *testing.T, r *Reconciler, reads *sourcedReads, gone func() error) {
			down := heldUp(t, r)
			// one ordinary stopped pass, which reads the filter whole, and one with a hold, both by hand while the loop waits
			err := errors.Join(r.setEnabled(false), r.withdraw(errStopped))
			r.mendSourced()
			reads.stood.Store(&gone)
			err = errors.Join(err, r.holdStopped(errStopped))
			reads.stood.Store(nil)
			r.mendSourced()
			if err := errors.Join(err, down()); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(c.name, func(t *testing.T) { c.run(t, false) })
	}
}

// A hold of a stopped node stands the filter, and the same pass reads it whole,
// whether the hold wrote it or found it in place: one for a reload, one that puts
// the table before a refused reload back, and one that an earlier pass left owed.
// So a filter another writer deletes behind that pass is put back by the next.
func TestNetlinkSourcedFilterOfAHoldIsKnownToTheNextPass(t *testing.T) {
	reload := func(r *Reconciler, change func(*Table)) error {
		next := r.Table()
		change(&next)
		return r.setTable(next, r.rt.Overlay, r.rt.Announced)
	}
	grace := func(next *Table) { next.Grace += schema.Duration(time.Second) }
	for _, c := range []behindDown{
		{"a reload that stands another filter", true, func(t *testing.T, r *Reconciler, reads *sourcedReads, gone func() error) {
			reads.behind.Store(&gone)
			if err := reload(r, func(next *Table) {
				next.Sourced = &Sourced{To: append(slices.Clone(next.Sourced.To), schema.MustPrefix("2001:db8:65::/96")), ID: next.Sourced.ID}
			}); err != nil {
				t.Fatal(err)
			}
		}},
		{"a reload that finds the filter in place", false, func(t *testing.T, r *Reconciler, reads *sourcedReads, gone func() error) {
			reads.behind.Store(&gone)
			if err := reload(r, grace); err != nil {
				t.Fatal(err)
			}
		}},
		{"a reload that is refused", false, func(t *testing.T, r *Reconciler, reads *sourcedReads, gone func() error) {
			// the pass that fails reads no status, so the read is the one of the table put back
			fails := func() error { return unix.EIO }
			reads.stand.Store(&fails)
			reads.behind.Store(&gone)
			if err := reload(r, grace); !errors.Is(err, unix.EIO) || errors.Is(err, ErrUnrestored) {
				t.Fatalf("the reload answered %v, want %v alone", err, unix.EIO)
			}
		}},
		{"a down that still owes a hold", false, func(t *testing.T, r *Reconciler, reads *sourcedReads, gone func() error) {
			down := heldUp(t, r)
			r.holdOwed = true
			reads.behind.Store(&gone)
			if err := down(); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(c.name, func(t *testing.T) { c.run(t, true) })
	}
}

// A reconciler asks for the filter only while its key is in force and nobody
// disabled it, also where the clear that either asks for has not succeeded yet
func TestNetlinkSourcedFilterIsNotPutBackAheadOfItsClear(t *testing.T) {
	d := openDownFilter(t)
	d.writes(t, filterDeleted()...)
	key := &Sourced{To: []schema.Prefix{schema.PrefixFrom(d.filter.to[0])}, ID: 201}
	r := &Reconciler{plat: d.plat}
	pass := func(what string, want uint32) {
		t.Helper()
		before := d.generation(t)
		r.mendSourced()
		if got := d.generation(t) - before; got != want {
			t.Fatalf("a pass %s committed %d transactions, want %d", what, got, want)
		}
	}
	pass("without the key", 0)
	r.table.Sourced = key
	r.dropHold.Store(true)
	pass("after a disable", 0)
	d.told(t, 0)
	r.dropHold.Store(false)
	pass("with the key in force", 1)
	d.told(t, 1)
}

// policyAndRoutes is every policy rule and every route of the namespace
func policyAndRoutes(t *testing.T) []string {
	t.Helper()
	conn, err := dialNetlink()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	rules, err := DumpRules()
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, rule := range rules {
		out = append(out, fmt.Sprintf("rule %+v", rule))
	}
	for _, family := range []uint8{unix.AF_INET, unix.AF_INET6} {
		body := make([]byte, unix.SizeofRtMsg)
		body[0] = family
		replies, err := conn.execute(unix.RTM_GETROUTE, unix.NLM_F_DUMP, body)
		if err != nil {
			t.Fatal(err)
		}
		for _, reply := range replies {
			if reply.Kind != unix.RTM_NEWROUTE || len(reply.Data) < unix.SizeofRtMsg {
				continue
			}
			route, links, err := decodeMatchedRoute(reply)
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, fmt.Sprintf("route %+v by links %v", route, links))
		}
	}
	slices.Sort(out)
	return out
}

// The loop of a node that is down puts a deleted filter back within
// sourcedRestoreBudget of the deletion, which its monitor wakes it for, and
// reads withdrawn over an enforced filter before and after. No policy rule and
// no route moves. A chain deleted alone stays away and reads failing.
func TestNetlinkNodeThatIsDownPutsItsDeletedSourcedFilterBackAlone(t *testing.T) {
	for _, killSwitch := range []bool{false, true} {
		t.Run(fmt.Sprintf("kill switch %t", killSwitch), func(t *testing.T) {
			netnstest.RunIsolated(t, func(t *testing.T) {
				logs := captureKernelLogs(t)
				r, _ := sourcedLoop(t, killSwitch, nil)
				if err := r.FirstPassError(); err != nil {
					t.Fatal(err)
				}
				awaitSourced(t, r, time.Now(), waitBudget, "no healthy status over an enforced filter", func(s sourcedSample) bool { return s.healthy() && s.enforcing })
				quietSourced(t, r)
				down := func(since time.Time, what string) {
					t.Helper()
					awaitSourced(t, r, since, sourcedRestoreBudget, what, func(s sourcedSample) bool {
						return s.status.State == "withdrawn" && s.healthy() && s.enforcing && r.Stats().Stopped && s.passAt.After(since)
					})
					quietSourced(t, r)
				}
				asked := time.Now()
				if err := r.SetEnabled(context.Background(), false); err != nil {
					t.Fatal(err)
				}
				down(asked, "the down left no withdrawn status over an enforced filter")
				before := policyAndRoutes(t)
				write := anotherWriter(t)
				write(filterDeleted()...)
				down(time.Now(), "no pass of the node that is down put the filter back")
				if after := policyAndRoutes(t); !slices.Equal(before, after) {
					t.Errorf("the policy rules and routes moved with the filter\nbefore %q\nafter %q", before, after)
				}
				if got := strings.Count(logs.String(), sourcedPutBack); got != 1 {
					t.Errorf("the logs warn of a filter put back %d times, want once\n%s", got, logs)
				}
				write(chainDeleted(sourcedOutput)...)
				deleted := time.Now()
				awaitSourced(t, r, deleted, sourcedRestoreBudget, "no pass read the deleted chain", func(s sourcedSample) bool {
					return s.status.State == "failing" && !s.enforcing && s.passAt.After(deleted)
				})
				quietSourced(t, r)
				if enforcing, held := sourcedEnforced(); enforcing {
					t.Errorf("a pass of the node that is down put the one chain back, %s", held)
				}
				if got := strings.Count(logs.String(), sourcedNotPutBack); got != 1 {
					t.Errorf("the logs warn of a filter left %d times, want once\n%s", got, logs)
				}
			})
		})
	}
}
