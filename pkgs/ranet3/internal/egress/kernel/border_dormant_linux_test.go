// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"fmt"
	"net"
	"os"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/egress"
	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/netnstest"
	"ranet3.com/pkgs/ranet3/internal/nftables"
)

// While another writer holds the antispoof filter's set carved4, made again
// without the interval flag, the host refuses every write of the filter's, and
// a dormant table runs none of its chains throughout them: no datagram the host
// sends meets the counting chain another writer keeps in the table, and the
// table is dormant after the last write. Once the other writer lets go, the
// next write is taken and wakes the table, the filter reading back as written.
// A write that cleared the flag would
// have nf_tables wake the table's chains as it reads the write and put them to
// sleep again only once it refuses it, the translator's chains among them.
func TestBorderRefusedWritesInADormantTableRunNoChainOfIt(t *testing.T) {
	if runtime.GOOS != "linux" || os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	netnstest.EnterEmpty(t)
	run := nftRun(t)
	be, err := newBorderBackend(nil, egress.BorderRuntime{})
	if err != nil {
		t.Fatalf("open the antispoof filter's backend: %v", err)
	}
	t.Cleanup(func() { _ = be.Close() })
	rt := borderRuntime(events.New())
	rt.Tun, rt.Inside = "ranet3", []string{"ranet3", "lo"}
	desired, sets, _ := newBorderFilter(overlay(t), rt, be).desired()
	stop := watchDormant(t, run, fmt.Sprintf("add set inet %[1]s %[2]s4 { type ipv4_addr; }; add chain inet %[1]s other; add rule inet %[1]s other ip saddr @%[2]s4 counter", nftables.Table, carvedSet))
	for i := range refusedWrites {
		if err := be.(*borderTable).Apply(desired, sets); err == nil {
			t.Fatalf("the host took write %d of the filter's, want it refused for the held set %s4", i, carvedSet)
		}
	}
	sent, counted := stop()
	if sent == 0 {
		t.Fatal("the host sent no datagram")
	}
	if counted != 0 {
		t.Errorf("while the host refused %d writes of the antispoof filter's, %d of the %d datagrams the host sent met a chain of the dormant table", refusedWrites, counted, sent)
	}
	stillDormant(t, run, "the filter's refused writes")

	// once the other writer lets go, the next write is taken and wakes the table, the filter's chains read back as written
	run("delete", "chain", "inet", nftables.Table, "other")
	if err := be.(*borderTable).Apply(desired, sets); err != nil {
		t.Fatalf("the write after the other writer let go: %v", err)
	}
	if listing := run("list", "table", "inet", nftables.Table); strings.Contains(listing, "flags dormant") {
		t.Errorf("after the taken write of the antispoof filter the table still lists the dormant flag:\n%s", listing)
	}
	if read, err := be.Rules(desired, sets); err != nil || read.fault != "" {
		t.Errorf("after the taken write the filter reads back with %q (%v), want as written", read.fault, err)
	}
}

// A chain of borderRetired that another writer holds, mesh_entry by a jump of
// a chain of its own, stays in the table after each write of the antispoof
// filter's, which the host takes. It runs nothing of the filter's, so it keeps
// no dormant table dormant: the taken write wakes the table, and the filter
// names the held chain as its fault until the other writer lets go
func TestBorderTakenWriteWakesADormantTableOverAnEarlierNameAnotherWriterHolds(t *testing.T) {
	if runtime.GOOS != "linux" || os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	netnstest.EnterEmpty(t)
	run := nftRun(t)
	be, err := newBorderBackend(nil, egress.BorderRuntime{})
	if err != nil {
		t.Fatalf("open the antispoof filter's backend: %v", err)
	}
	t.Cleanup(func() { _ = be.Close() })
	rt := borderRuntime(events.New())
	rt.Tun, rt.Inside = "ranet3", []string{"ranet3", "lo"}
	desired, sets, _ := newBorderFilter(overlay(t), rt, be).desired()
	if err := be.(*borderTable).Apply(desired, sets); err != nil {
		t.Fatalf("the first write in an awake table: %v", err)
	}
	held := retiredEntry[0]
	run(fmt.Sprintf("add chain inet %[1]s %[2]s; add chain inet %[1]s other; add rule inet %[1]s other jump %[2]s; add table inet %[1]s { flags dormant; }", nftables.Table, held))
	if err := be.(*borderTable).Apply(desired, sets); err != nil {
		t.Fatalf("the write over the held chain %s: %v", held, err)
	}
	if listing := run("list", "table", "inet", nftables.Table); strings.Contains(listing, "flags dormant") {
		t.Errorf("after the taken write of the antispoof filter over the held chain %s the table still lists the dormant flag:\n%s", held, listing)
	}
	want := fmt.Sprintf("its chain %s is not one the filter writes, and chain other holds a rule going to it, so it stays until that rule goes", held)
	if read, err := be.Rules(desired, sets); err != nil || read.fault != want {
		t.Errorf("after the taken write the filter reads back with %q (%v), want %q", read.fault, err, want)
	}
}

// watchPort is the port the loopback's datagrams go to, which another
// writer's chain counts
const watchPort = 9

// refusedWrites is how many refused writes of one writer a witness of a dormant
// table makes
const refusedWrites = 100

// watchDormant has another writer add to the shared table, in one
// transaction, a chain of its own at the output hook that counts each UDP
// datagram to watchPort, the lines of script, and the dormant flag. Until the
// stop it returns, it sends datagrams to watchPort on the loopback from a socket
// of the test's network namespace as fast as the host takes them. The stop
// reports how many it sent and how many the chain counted.
func watchDormant(t *testing.T, run func(args ...string) string, script string) (stop func() (sent, counted int)) {
	t.Helper()
	run(fmt.Sprintf("add table inet %[1]s; add chain inet %[1]s watch { type filter hook output priority 0; policy accept; }; add rule inet %[1]s watch udp dport %[2]d counter; %[3]s; add table inet %[1]s { flags dormant; }",
		nftables.Table, watchPort, script))
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	to := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: watchPort}
	done := make(chan struct{})
	var sending sync.WaitGroup
	var sent atomic.Int64
	sending.Go(func() {
		for {
			select {
			case <-done:
				return
			default:
			}
			if _, err := conn.WriteToUDP([]byte("watch"), to); err == nil {
				sent.Add(1)
			}
		}
	})
	stopped := sync.OnceFunc(func() {
		close(done)
		sending.Wait()
	})
	t.Cleanup(stopped)
	return func() (int, int) {
		stopped()
		listing := run("list", "chain", "inet", nftables.Table, "watch")
		count := watchCount.FindStringSubmatch(listing)
		if count == nil {
			t.Fatalf("the watch chain lists no counter:\n%s", listing)
		}
		counted, err := strconv.Atoi(count[1])
		if err != nil {
			t.Fatal(err)
		}
		return int(sent.Load()), counted
	}
}

// watchCount reads the packets of the watch chain's counter
var watchCount = regexp.MustCompile(`counter packets (\d+) bytes`)

// stillDormant fails t where the table lists no dormant flag after what
func stillDormant(t *testing.T, run func(args ...string) string, what string) {
	t.Helper()
	if listing := run("list", "table", "inet", nftables.Table); !strings.Contains(listing, "flags dormant") {
		t.Errorf("after %s the table lists no dormant flag:\n%s", what, listing)
	}
}
