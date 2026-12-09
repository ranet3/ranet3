// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/nftables"
)

// While another writer holds the kill switch's set lan4, made again without the
// interval flag, the host refuses every write of the switch's, and a dormant
// table runs none of its chains throughout them: no datagram the host sends
// meets the counting chain another writer keeps in the table, and the table is
// dormant after the last write. Once the other writer lets go, the next write
// is taken and wakes the table, the switch reading back as written. A write
// that cleared the flag would have
// nf_tables wake the table's chains as it reads the write and put them to sleep
// again only once it refuses it, the translator's chains among them.
func TestNetlinkFallbackRefusedWritesInADormantTableRunNoChainOfIt(t *testing.T) {
	plat := rootRulePlatform(t, "ranetsw0")
	run := nftRunner(t)
	stop := watchDormant(t, run, fmt.Sprintf("add set inet %[1]s lan4 { type ipv4_addr; }; add chain inet %[1]s other; add rule inet %[1]s other ip saddr @lan4 counter", nftables.Table))
	for i := range refusedWrites {
		if err := plat.writeFallback(fallbackSample, true); err == nil {
			t.Fatalf("the host took write %d of the switch's, want it refused for the held set lan4", i)
		}
	}
	sent, counted := stop()
	if sent == 0 {
		t.Fatal("the host sent no datagram")
	}
	if counted != 0 {
		t.Errorf("while the host refused %d writes of the kill switch's, %d of the %d datagrams the host sent met a chain of the dormant table", refusedWrites, counted, sent)
	}
	stillDormant(t, run, "the switch's refused writes")

	// once the other writer lets go, the next write is taken and wakes the table, the switch's chains read back as written
	run("delete", "chain", "inet", nftables.Table, "other")
	if err := plat.writeFallback(fallbackSample, true); err != nil {
		t.Fatalf("the write after the other writer let go: %v", err)
	}
	if listing := run("list", "table", "inet", nftables.Table); strings.Contains(listing, "flags dormant") {
		t.Errorf("after the taken write of the kill switch the table still lists the dormant flag:\n%s", listing)
	}
	if read, err := plat.readFallback(fallbackSample); err != nil || read.fault != "" {
		t.Errorf("after the taken write the switch reads back with %q (%v), want as written", read.fault, err)
	}
}

// While another writer holds the sourced filter's chain sourcedoutput, made
// again as a regular chain it jumps to, the host refuses every write of the
// filter's, and a dormant table runs none of its chains throughout them, and
// wakes after the filter's first taken write, as for the kill switch
func TestSourcedFilterRefusedWritesInADormantTableRunNoChainOfIt(t *testing.T) {
	plat := rootRulePlatform(t, "ranetsw0")
	run := nftRunner(t)
	stop := watchDormant(t, run, fmt.Sprintf("add chain inet %[1]s %[2]s; add chain inet %[1]s other; add rule inet %[1]s other jump %[2]s", nftables.Table, sourcedOutput.Name))
	to, from := []netip.Prefix{prefix("2001:db8:1::/64")}, []netip.Prefix{prefix("2001:db8:2::/64")}
	for i := range refusedWrites {
		if err := plat.standSourcedFilter("ranetsw0", to, from); err == nil {
			t.Fatalf("the host took write %d of the filter's, want it refused for the held chain %s", i, sourcedOutput.Name)
		}
	}
	sent, counted := stop()
	if sent == 0 {
		t.Fatal("the host sent no datagram")
	}
	if counted != 0 {
		t.Errorf("while the host refused %d writes of the sourced filter's, %d of the %d datagrams the host sent met a chain of the dormant table", refusedWrites, counted, sent)
	}
	stillDormant(t, run, "the filter's refused writes")

	// once the other writer lets go, the next write is taken and wakes the table, the filter's chains read back as written
	run("delete", "chain", "inet", nftables.Table, "other")
	if err := plat.standSourcedFilter("ranetsw0", to, from); err != nil {
		t.Fatalf("the write after the other writer let go: %v", err)
	}
	if listing := run("list", "table", "inet", nftables.Table); strings.Contains(listing, "flags dormant") {
		t.Errorf("after the taken write of the sourced filter the table still lists the dormant flag:\n%s", listing)
	}
	if got := plat.readSourcedFilter(); got.State != "held" {
		t.Errorf("after the taken write the filter reads %+v, want held", got)
	}
}

// A set of fallbackRetired that another writer holds, own4 by a rule of a
// chain of its own, stays in the table after each write of the kill switch's,
// which the host takes. It serves no line of the switch's, so it keeps no
// dormant table dormant: the taken write wakes the table, and the switch names
// the held set as its fault until the other writer lets go
func TestNetlinkFallbackTakenWriteWakesADormantTableOverAnEarlierNameAnotherWriterHolds(t *testing.T) {
	plat := rootRulePlatform(t, "ranetsw0")
	run := nftRunner(t)
	if err := plat.writeFallback(fallbackSample, true); err != nil {
		t.Fatalf("the first write in an awake table: %v", err)
	}
	held := fallbackRetired.Sets[0]
	run(fmt.Sprintf("add set inet %[1]s %[2]s { type ipv4_addr; }; add chain inet %[1]s other; add rule inet %[1]s other ip saddr @%[2]s counter; add table inet %[1]s { flags dormant; }", nftables.Table, held))
	if err := plat.writeFallback(fallbackSample, true); err != nil {
		t.Fatalf("the write over the held set %s: %v", held, err)
	}
	if listing := run("list", "table", "inet", nftables.Table); strings.Contains(listing, "flags dormant") {
		t.Errorf("after the taken write of the kill switch over the held set %s the table still lists the dormant flag:\n%s", held, listing)
	}
	want := fmt.Sprintf("its set %s is not one the kill switch writes, and chain other holds a rule using it, so it stays until that rule goes", held)
	if read, err := plat.readFallback(fallbackSample); err != nil || read.fault != want {
		t.Errorf("after the taken write the switch reads back with %q (%v), want %q", read.fault, err, want)
	}
}

// nftRunner runs nft with args, failing t where it fails
func nftRunner(t *testing.T) func(args ...string) string {
	t.Helper()
	nft, err := exec.LookPath("nft")
	if err != nil {
		t.Fatal("another writer's changes are made through nft, which is not on the path")
	}
	return func(args ...string) string {
		t.Helper()
		out, err := exec.Command(nft, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("nft %s: %v\n%s", strings.Join(args, " "), err, out)
		}
		return string(out)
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
