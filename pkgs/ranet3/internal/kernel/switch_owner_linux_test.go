// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"errors"
	"fmt"
	"net"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/netlink"
	"ranet3.com/pkgs/ranet3/internal/netnstest"
	"ranet3.com/pkgs/ranet3/internal/nftables"
)

// leavingAlone is the message of the warning a process gives of a switch it leaves alone
const leavingAlone = "kernel is leaving the kill switch there alone"

// The mark of the switch is older where any line ends in the comment of a version without an owner, also where the dump of the chains
// came ahead of that version's write. Otherwise it is absent without the switch's chains, marked where one ends in this version's
// comment, and bare where the chains hold neither. No chain or line of another writer's in the table counts.
func TestSwitchMarkReadsTheLastLines(t *testing.T) {
	line := func(chain, spec string) nftables.Installed { return nftables.Installed{Chain: chain, Spec: spec} }
	all := []string{"fallback", "output", "routed"}
	for _, c := range []struct {
		name   string
		chains []string
		rules  []nftables.Installed
		want   switchMark
	}{
		{"no chain", nil, nil, switchAbsent},
		{"another writer's chain", []string{"antispoof"}, []nftables.Installed{line("antispoof", unmarkedDrop)}, switchAbsent},
		{"an older version's, written behind the dump of the chains", nil, []nftables.Installed{line("output", unmarkedDrop)}, switchOlder},
		{"this version's, written behind the dump of the chains", nil, []nftables.Installed{line("output", fallbackDrop)}, switchAbsent},
		{"this version's", all, []nftables.Installed{line("fallback", fallbackDrop), line("output", fallbackDrop), line("routed", fallbackDrop)}, switchMarked},
		{"one chain of this version's left", []string{"output"}, []nftables.Installed{line("output", fallbackDrop)}, switchMarked},
		{"two flushed", all, []nftables.Installed{line("routed", fallbackDrop)}, switchMarked},
		{"an older version's", all, []nftables.Installed{line("fallback", unmarkedDrop), line("output", unmarkedDrop), line("routed", unmarkedDrop)}, switchOlder},
		{"one of either", all, []nftables.Installed{line("fallback", fallbackDrop), line("output", unmarkedDrop)}, switchOlder},
		{"all flushed", all, nil, switchBare},
		{"another line", all, []nftables.Installed{line("fallback", "counter accept")}, switchBare},
		{"the mark in another writer's chain", append([]string{"antispoof"}, all...), []nftables.Installed{line("antispoof", fallbackDrop)}, switchBare},
	} {
		if got := markOf(c.chains, c.rules); got != c.want {
			t.Errorf("%s reads as %d, want %d", c.name, got, c.want)
		}
	}
}

// A kernel without an owned table is refused by name, with the feature and the version it came with, and any other refusal keeps
// the kernel's error without blaming the version
func TestSwitchRefusalNamesTheKernelThatLacksTheOwner(t *testing.T) {
	var name unix.Utsname
	if err := unix.Uname(&name); err != nil {
		t.Fatal(err)
	}
	running := "Linux " + unix.ByteSliceToString(name.Release[:])
	for refusal, lacks := range map[unix.Errno]bool{unix.EINVAL: true, unix.EOPNOTSUPP: true, unix.EPROTONOSUPPORT: true, unix.ENOBUFS: false, unix.EPERM: false} {
		err := refuseOwnership(fmt.Errorf("netlink receive: %w", refusal))
		if !errors.Is(err, refusal) {
			t.Errorf("the refusal of %v lost the kernel's error: %v", refusal, err)
		}
		for _, want := range []string{"Linux 5.12", running, "an nftables table owned by a socket"} {
			if strings.Contains(err.Error(), want) != lacks {
				t.Errorf("the refusal of %v is %q, want it to name %q %v", refusal, err, want, lacks)
			}
		}
	}
}

// Without CAP_NET_ADMIN the switch is refused for that capability, neither for another instance nor for the kernel's version
func TestSwitchTakenWithoutTheRightNamesIt(t *testing.T) {
	header := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var held [2]unix.CapUserData
	if err := unix.Capget(&header, &held[0]); err != nil {
		t.Fatal(err)
	}
	if held[0].Effective&(1<<unix.CAP_NET_ADMIN) != 0 {
		t.Skip("the process has the right")
	}
	o := OpenSwitch()
	t.Cleanup(func() { _ = o.Close() })
	if withoutNFTables(o.unopened) {
		t.Skipf("this kernel has no nf_tables: %v", o.unopened)
	}
	err := o.Take()
	if err == nil || !strings.Contains(err.Error(), "CAP_NET_ADMIN") || strings.Contains(err.Error(), "5.12") || errors.Is(err, errOwned) {
		t.Errorf("a process without CAP_NET_ADMIN was answered %v, want a refusal that names the capability alone", err)
	}
	if o.conn != nil {
		t.Error("the refused process keeps the socket, which would own a lock made while its answer was lost")
	}
}

// A process on a kernel without nf_tables is refused the switch, and finds none to delete
func TestSwitchWithoutNFTablesIsRefusedAndNothingToDelete(t *testing.T) {
	said := logged(t)
	o := switchless()
	if err := o.Take(); !errors.Is(err, unix.EPROTONOSUPPORT) {
		t.Errorf("the take answered %v, want the kernel's error", err)
	}
	if managed, err := o.claim(nil); managed || err != nil {
		t.Errorf("the claim answered %v, %v, want nothing managed", managed, err)
	}
	if gone, err := o.release(nil); gone || err != nil {
		t.Errorf("the release answered %v, %v, want nothing deleted", gone, err)
	}
	if err := o.settle(); err != nil {
		t.Error(err)
	}
	if err := o.Close(); err != nil {
		t.Error(err)
	}
	if said.Len() != 0 {
		t.Errorf("a process that finds no switch logged:\n%s", said)
	}
}

// readingPlatform is a platform that reads and writes the switch in the calling thread's namespace, as owner lets it
func readingPlatform(t *testing.T, owner *SwitchOwner) *netlinkPlatform {
	t.Helper()
	plat := &netlinkPlatform{switched: owner, monitor: startMonitor("scripted", newScriptedSource(nil), func(netlink.Message) bool { return false })}
	t.Cleanup(func() { _ = errors.Join(plat.unwatchFallback(), plat.monitor.Close()) })
	return plat
}

// openSwitch is a process's part in the switch of the calling thread's namespace, closed with the test
func openSwitch(t *testing.T) *SwitchOwner {
	t.Helper()
	o := OpenSwitch()
	if o.unopened != nil {
		t.Fatal(o.unopened)
	}
	t.Cleanup(func() { _ = o.Close() })
	return o
}

// writeLastLines makes the switch's chains, each holding the drop alone under the comment spec, as conn's writer
func writeLastLines(t *testing.T, conn *nftables.Conn, spec string) {
	t.Helper()
	requests := []nftables.Request{nftables.NewTable(unix.NFPROTO_INET, nftables.Table)}
	for _, chain := range fallbackChains {
		rule, err := chain.Rule(unix.NFPROTO_INET, spec, nftables.CountedDrop())
		if err != nil {
			t.Fatal(err)
		}
		requests = append(requests, chain.Create(unix.NFPROTO_INET), chain.Flush(unix.NFPROTO_INET), rule)
	}
	if err := conn.Batch(requests); err != nil {
		t.Fatalf("write the switch's chains under %q: %v", spec, err)
	}
}

// switchReader opens a socket of the test's own to read the namespace by
func switchReader(t *testing.T) *nftables.Conn {
	t.Helper()
	conn, err := nftables.Dial()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// onePage has the kernel dump to conn, which has read nothing yet, by the page, as it does where memory is short. It dumps by more only
// once the socket has read into more (netlink_recvmsg).
func onePage(conn *nftables.Conn) *nftables.Conn {
	buf := reflect.ValueOf(conn).Elem().FieldByName("link").Elem().FieldByName("buf")
	*(*[]byte)(unsafe.Pointer(buf.UnsafeAddr())) = make([]byte, 1<<10)
	return conn
}

// switchStands is how many of the switch's chains conn's namespace holds, and whether anybody holds the lock there
func switchStands(t *testing.T, conn *nftables.Conn) (chains int, lock nftables.Ownership) {
	t.Helper()
	names, err := nftables.TableChains(conn, unix.NFPROTO_INET, nftables.Table)
	if err != nil {
		t.Fatal(err)
	}
	for _, chain := range fallbackChains {
		if slices.Contains(names, chain.Name) {
			chains++
		}
	}
	if lock, err = nftables.TableOwnership(conn, unix.NFPROTO_INET, switchTable); err != nil {
		t.Fatal(err)
	}
	return chains, lock
}

// One process at a time manages the switch of a network namespace, and one in each of two namespaces. The next takes it as soon as
// the one that did closes.
func TestNetlinkSwitchHasOneOwnerInEachNamespace(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	netnstest.EnterEmpty(t)
	first, second := openSwitch(t), openSwitch(t)
	for range 2 {
		if err := first.Take(); err != nil {
			t.Fatalf("take a free switch, or one held already: %v", err)
		}
	}
	if err := second.Take(); !errors.Is(err, errOwned) {
		t.Errorf("the second take answered %v, want %v", err, errOwned)
	}
	if err := netnstest.StartThread(t).Do(func() error {
		elsewhere := OpenSwitch()
		return errors.Join(elsewhere.Take(), elsewhere.Close())
	}); err != nil {
		t.Errorf("the switch of another namespace: %v", err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	if err := second.Take(); err != nil {
		t.Errorf("take the switch once its owner closed: %v", err)
	}
}

// A lock table that no socket owns refuses the switch and names the delete that clears it
func TestNetlinkSwitchLockWithoutAnOwnerIsRefused(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	netnstest.EnterEmpty(t)
	reader, o := switchReader(t), openSwitch(t)
	if err := reader.Batch([]nftables.Request{nftables.NewTable(unix.NFPROTO_INET, switchTable)}); err != nil {
		t.Fatal(err)
	}
	if err := o.Take(); !errors.Is(err, errOwnerless) || !strings.Contains(err.Error(), "nft delete table inet "+switchTable) {
		t.Errorf("the take beside a lock table without an owner answered %v, want %v", err, errOwnerless)
	}
	writeLastLines(t, reader, fallbackDrop)
	said := logged(t)
	DeleteFallback(o, DefaultProtocol, nil)
	if chains, lock := switchStands(t, reader); chains != 3 || !lock.Held {
		t.Errorf("a start that asks for none left %d chains and the lock %+v, want all three and the lock", chains, lock)
	}
	if n := strings.Count(said.String(), leavingAlone); n != 1 {
		t.Errorf("a start that asks for none warned %d times, want once:\n%s", n, said)
	}
	if err := reader.Batch([]nftables.Request{nftables.DeleteTable(unix.NFPROTO_INET, switchTable)}); err != nil {
		t.Fatal(err)
	}
	if err := o.Take(); err != nil {
		t.Errorf("take the switch once that table is gone: %v", err)
	}
}

// Where the kernel dumps by the page, a line longer than one in another chain, as an older version's sourced filter holds, hides neither
// mark, and in a chain of the switch's own it fails the read. Either way an older version's switch outlives the delete.
func TestNetlinkSwitchMarkReadsBesideALineLongerThanAPage(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	netnstest.EnterEmpty(t)
	another := switchReader(t)
	long := func(chain nftables.Chain) nftables.Request {
		t.Helper()
		request, err := chain.Rule(unix.NFPROTO_INET, "long", slices.Repeat(nftables.MetaCompare(unix.NFT_META_OIFNAME, unix.NFT_CMP_EQ, Loopback), 60))
		if err != nil {
			t.Fatal(err)
		}
		return request
	}
	write := func(requests ...nftables.Request) {
		t.Helper()
		if err := another.Batch(requests); err != nil {
			t.Fatal(err)
		}
	}
	write(nftables.NewTable(unix.NFPROTO_INET, nftables.Table), sourcedCheck.Create(unix.NFPROTO_INET), long(sourcedCheck))
	outlives := func() error {
		t.Helper()
		var never nftables.Hold
		_, err := never.WithdrawIf(onePage(switchReader(t)), fallbackScope, refuseUnmarked)
		if chains, _ := switchStands(t, another); chains != len(fallbackChains) {
			t.Errorf("the delete left %d chains of an older version's switch, want all %d", chains, len(fallbackChains))
		}
		return err
	}
	for spec, want := range map[string]switchMark{fallbackDrop: switchMarked, unmarkedDrop: switchOlder} {
		writeLastLines(t, another, spec)
		if mark, err := readMark(onePage(switchReader(t))); err != nil || mark != want {
			t.Errorf("behind a long line of another chain %q reads as %d (%v), want %d", spec, mark, err, want)
		}
	}
	writeLastLines(t, another, unmarkedDrop)
	if err := outlives(); !errors.Is(err, errUnmarked) {
		t.Errorf("the delete behind a long line of another chain answered %v, want %v", err, errUnmarked)
	}
	for _, chain := range fallbackChains {
		last, err := chain.Rule(unix.NFPROTO_INET, unmarkedDrop, nftables.CountedDrop())
		if err != nil {
			t.Fatal(err)
		}
		write(chain.Flush(unix.NFPROTO_INET), long(chain), last)
	}
	if mark, err := readMark(onePage(switchReader(t))); err == nil {
		t.Errorf("behind long lines of its own chains the switch reads as %d, want an error", mark)
	}
	if err := outlives(); err == nil {
		t.Error("the delete behind long lines of the switch's own chains answered no error")
	}
	if mark, err := readMark(switchReader(t)); err != nil || mark != switchOlder {
		t.Errorf("dumped by more than a page the switch reads as %d (%v), want %d", mark, err, switchOlder)
	}
}

// A switch whose chains do not carry this version's mark stays whole. A process that asks for the switch is refused and holds no
// lock, and one that asks for none warns once. A marked one whose owner is gone is taken over by the first and deleted by the second.
func TestNetlinkSwitchIsTakenOnlyBehindTheMark(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	for _, c := range []struct {
		name, spec string
		marked     bool
	}{
		{"an older version's", unmarkedDrop, false},
		{"another line", "counter accept", false},
		{"this version's", fallbackDrop, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			netnstest.EnterEmpty(t)
			said, reader := logged(t), switchReader(t)
			writeLastLines(t, reader, c.spec)

			asks := openSwitch(t)
			err := asks.Take()
			if c.marked && err != nil || !c.marked && !errors.Is(err, errUnmarked) {
				t.Errorf("the start that asks was answered %v, want it refused %v", err, !c.marked)
			}
			if chains, lock := switchStands(t, reader); chains != 3 || lock.Owned != c.marked {
				t.Errorf("the start that asks left %d chains and the lock %+v, want all three and the lock held %v", chains, lock, c.marked)
			}
			if err := asks.Close(); err != nil {
				t.Fatal(err)
			}

			none := openSwitch(t)
			for range 2 {
				DeleteFallback(none, DefaultProtocol, nil)
			}
			want, warnings := 3, 1
			if c.marked {
				want, warnings = 0, 0
			}
			if chains, _ := switchStands(t, reader); chains != want {
				t.Errorf("the start that asks for none left %d chains, want %d", chains, want)
			}
			if n := strings.Count(said.String(), leavingAlone); n != warnings {
				t.Errorf("the start that asks for none warned %d times, want %d:\n%s", n, warnings, said)
			}
			if err := none.settle(); err != nil {
				t.Error(err)
			}
			if _, lock := switchStands(t, reader); lock.Held {
				t.Errorf("past both starts the lock reads %+v, want it let go", lock)
			}
		})
	}
}

// A process that asks for no switch and met one that another manages looks for none any more, so it leaves the switch alone in the
// time between that owner's crash and its restart too. Once its own file asks, it takes the switch.
func TestNetlinkSwitchLeftToItsOwnerStaysPastTheOwnersEnd(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	netnstest.EnterEmpty(t)
	said, reader := logged(t), switchReader(t)
	owner, none := openSwitch(t), openSwitch(t)
	if err := owner.Take(); err != nil {
		t.Fatal(err)
	}
	writeLastLines(t, reader, fallbackDrop)
	DeleteFallback(none, DefaultProtocol, nil)
	if err := owner.Close(); err != nil {
		t.Fatal(err)
	}
	DeleteFallback(none, DefaultProtocol, nil)
	if chains, lock := switchStands(t, reader); chains != 3 || lock.Held {
		t.Errorf("past the owner's end the other process left %d chains and the lock %+v, want all three and no lock", chains, lock)
	}
	if n := strings.Count(said.String(), leavingAlone); n != 1 {
		t.Errorf("the other process warned %d times, want once:\n%s", n, said)
	}
	if err := none.Take(); err != nil {
		t.Errorf("the other process, once its file asks for the switch: %v", err)
	}
}

// Where an unmarked switch comes to stand while a process manages the switch, that process neither writes nor deletes it, warns once
// and lets the lock go, since an older version may run
func TestNetlinkSwitchOwnerLeavesAnUnmarkedOneThatCameSince(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	netnstest.EnterEmpty(t)
	said, reader, owner := logged(t), switchReader(t), openSwitch(t)
	if err := owner.writable(); err != nil {
		t.Fatalf("a free switch is not writable: %v", err)
	}
	writeLastLines(t, reader, unmarkedDrop)
	if err := owner.writable(); !errors.Is(err, errUnmarked) {
		t.Errorf("a write over an unmarked switch was answered %v, want %v", err, errUnmarked)
	}
	for range 2 {
		if managed, err := owner.claim(nil); managed || err != nil {
			t.Errorf("the claim of an unmarked switch answered %v, %v, want it left alone", managed, err)
		}
	}
	if owner.manages() {
		t.Error("the owner manages an unmarked switch")
	}
	if n := strings.Count(said.String(), leavingAlone); n != 1 {
		t.Errorf("the owner warned %d times, want once:\n%s", n, said)
	}
	if err := owner.settle(); err != nil {
		t.Error(err)
	}
	if chains, lock := switchStands(t, reader); chains != 3 || lock.Held {
		t.Errorf("the owner left %d chains and the lock %+v, want all three and the lock let go", chains, lock)
	}
}

// An owner that left an unmarked switch alone and then took the switch again, with the lock held all the while, warns of the next
// unmarked one too
func TestNetlinkSwitchOwnerWarnsOfEachUnmarkedOneItLeaves(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	netnstest.EnterEmpty(t)
	said, reader, owner := logged(t), switchReader(t), openSwitch(t)
	for n := 1; n <= 2; n++ {
		if err := owner.Take(); err != nil {
			t.Fatalf("take %d: %v", n, err)
		}
		writeLastLines(t, reader, unmarkedDrop)
		for range 2 {
			if managed, err := owner.claim(nil); managed || err != nil {
				t.Errorf("claim %d of an unmarked switch answered %v, %v, want it left alone", n, managed, err)
			}
		}
		if got := strings.Count(said.String(), leavingAlone); got != n {
			t.Errorf("past unmarked switch %d the owner has warned %d times, want once for each:\n%s", n, got, said)
		}
		var gone []nftables.Request
		for _, chain := range fallbackChains {
			gone = append(gone, chain.Flush(unix.NFPROTO_INET), chain.Delete(unix.NFPROTO_INET))
		}
		if err := reader.Batch(gone); err != nil {
			t.Fatalf("delete the unmarked switch: %v", err)
		}
	}
}

// The switch a reload takes from a process that has ended stays that process's until a pass takes the reload up. Its rules are not
// among this process's own, and once the reload is refused or superseded the lock goes and the switch stays whole. Where a pass takes
// the reload up, this process manages the switch and lets go of it only once it is deleted.
func TestNetlinkSwitchTakenForAReloadIsManagedFromItsPass(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	for name, adopted := range map[string]bool{"a reload no pass takes up": false, "a reload a pass takes up": true} {
		t.Run(name, func(t *testing.T) {
			netnstest.EnterEmpty(t)
			said, reader := logged(t), switchReader(t)
			writeLastLines(t, reader, fallbackDrop)
			rules := killedRules(true)
			plat, _ := killedKernel(DefaultProtocol, rules)
			plat.switched = openSwitch(t)
			if err := plat.takeSwitch(false); err != nil {
				t.Fatalf("the reload that asks beside the switch of a process that ended: %v", err)
			}
			if _, lock := switchStands(t, reader); !lock.Owned || !plat.switchReserved() {
				t.Errorf("while the reload waits the lock reads %+v and waits for it %v, want it owned and waiting", lock, plat.switchReserved())
			}
			listed := func() int {
				t.Helper()
				held, err := plat.Rules()
				if err != nil {
					t.Fatal(err)
				}
				return len(switchRulesOf(held))
			}
			if n := listed(); n != 0 {
				t.Errorf("while the reload waits %d rules of the switch are listed as this process's, want none", n)
			}
			if adopted {
				if managed, err := plat.claimSwitch(true); !managed || err != nil || plat.switchReserved() {
					t.Errorf("the pass that takes the reload up was answered %v, %v with the lock waiting still %v, want it to manage the switch", managed, err, plat.switchReserved())
				}
				if n, want := listed(), len(switchRulesOf(rules)); n != want {
					t.Errorf("past that pass %d rules of the switch are listed, want %d", n, want)
				}
			}
			if err := plat.settleSwitch(); err != nil {
				t.Error(err)
			}
			if chains, lock := switchStands(t, reader); chains != 3 || lock.Owned != adopted {
				t.Errorf("behind the next pass that asks for none %d chains stand with the lock %+v, want all three and the lock held %v", chains, lock, adopted)
			}
			next := openSwitch(t)
			if err := next.Take(); errors.Is(err, errOwned) != adopted || !adopted && err != nil {
				t.Errorf("the next start of the process that ended was answered %v, want it refused %v", err, adopted)
			}
			if strings.Contains(said.String(), leavingAlone) {
				t.Errorf("the reload warned of a switch it leaves alone:\n%s", said)
			}
		})
	}
}

// Beside unmarked chains a process that holds the lock takes a reload whose file in force asked for the switch already, and refuses one
// that begins to ask, with nothing of the chains or the lock changed. It names the conflict while they stand, and none once they are gone.
func TestNetlinkSwitchHolderRefusesAReloadThatBeginsToAskBesideUnmarkedChains(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	netnstest.EnterEmpty(t)
	reader, owner := switchReader(t), openSwitch(t)
	if err := owner.Take(); err != nil {
		t.Fatal(err)
	}
	check := func(when string, want error) {
		t.Helper()
		if err := owner.reserve(true); err != nil {
			t.Errorf("%s the reload of a file that asked already was answered %v, want it taken", when, err)
		}
		if err := owner.reserve(false); !errors.Is(err, want) {
			t.Errorf("%s the reload that begins to ask was answered %v, want %v", when, err, want)
		}
		if err := owner.Conflict(); !errors.Is(err, want) {
			t.Errorf("%s the owner names the conflict %v, want %v", when, err, want)
		}
		if _, lock := switchStands(t, reader); !lock.Owned {
			t.Errorf("%s the lock reads %+v, want it owned", when, lock)
		}
	}
	check("with no chain", nil)
	writeLastLines(t, reader, fallbackDrop)
	check("beside its own chains", nil)
	writeLastLines(t, reader, unmarkedDrop)
	check("beside unmarked chains", errUnmarked)
	if chains, _ := switchStands(t, reader); chains != 3 {
		t.Errorf("past the reloads %d chains stand, want all three", chains)
	}
	if err := reader.Batch([]nftables.Request{nftables.DeleteTable(unix.NFPROTO_INET, nftables.Table)}); err != nil {
		t.Fatal(err)
	}
	check("once the unmarked chains are gone", nil)
}

// Policy rules that cannot be listed keep no process from the switch's chains, neither the one that manages the switch nor one that
// asks for none and finds a switch whose owner is gone. Where no chain stands the claim fails with the listing, since rules of a
// switch may stand alone.
func TestNetlinkSwitchIsClaimedWithTheRulesUnlisted(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	for _, c := range []struct {
		name          string
		holds, stands bool
		managed       bool
	}{
		{"by the process that manages it", true, true, true},
		{"past its owner's end", false, true, true},
		{"where no chain stands", false, false, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			netnstest.EnterEmpty(t)
			reader := switchReader(t)
			plat, conn := killedKernel(DefaultProtocol, killedRules(true))
			plat.switched = openSwitch(t)
			if c.holds {
				if err := plat.switched.Take(); err != nil {
					t.Fatal(err)
				}
			}
			if c.stands {
				writeLastLines(t, reader, fallbackDrop)
			}
			conn.failDump = true
			if managed, err := plat.claimSwitch(false); managed != c.managed || (err == nil) != c.managed {
				t.Errorf("the claim was answered %v, %v, want the switch managed %v and an error where it is not", managed, err, c.managed)
			}
		})
	}
}

// A process whose socket did not open at its start opens it at the next claim or take, and never once it has closed
func TestNetlinkSwitchOpensASocketThatDidNotOpen(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	netnstest.EnterEmpty(t)
	for name, use := range map[string]func(*SwitchOwner) error{
		"claim": func(o *SwitchOwner) error {
			_, err := o.claim(nil)
			return err
		},
		"take": (*SwitchOwner).Take,
	} {
		o := &SwitchOwner{unopened: unix.EMFILE}
		if err := use(o); err != nil {
			t.Errorf("the %s past a socket that did not open: %v", name, err)
		}
		if err := o.Close(); err != nil {
			t.Error(err)
		}
		closed := &SwitchOwner{unopened: unix.EMFILE}
		if err := errors.Join(closed.Close(), use(closed)); !errors.Is(err, net.ErrClosed) || closed.conn != nil {
			t.Errorf("the %s past the close was answered %v with a socket open %v, want %v and none", name, err, closed.conn != nil, net.ErrClosed)
		}
	}
}

// netfilterSockets is the descriptor of each netfilter netlink socket the process holds
func netfilterSockets(t *testing.T) map[int]bool {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	held := map[int]bool{}
	for _, entry := range entries {
		fd, err := strconv.Atoi(entry.Name())
		if err != nil {
			t.Fatal(err)
		}
		domain, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_DOMAIN)
		if err != nil || domain != unix.AF_NETLINK {
			continue
		}
		if protocol, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_PROTOCOL); err == nil && protocol == unix.NETLINK_NETFILTER {
			held[fd] = true
		}
	}
	return held
}

// A take whose lock the kernel made while its answer and the listing behind it were both lost keeps no lock with a process that was
// refused. Another process takes the switch, and once that one has ended this one does.
func TestNetlinkSwitchTakenWithItsAnswersLostIsFree(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	for name, take := range map[string]func(*SwitchOwner) error{
		"a start's":  (*SwitchOwner).Take,
		"a reload's": func(o *SwitchOwner) error { return o.reserve(false) },
	} {
		t.Run(name, func(t *testing.T) {
			netnstest.EnterEmpty(t)
			reader, was := switchReader(t), netfilterSockets(t)
			o := openSwitch(t)
			// each answer reaches the socket cut to its header, which no reader takes for one
			filter := []unix.SockFilter{{Code: unix.BPF_RET | unix.BPF_K, K: unix.SizeofNlMsghdr}}
			cut := 0
			for fd := range netfilterSockets(t) {
				if was[fd] {
					continue
				}
				if err := unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}); err != nil {
					t.Fatal(err)
				}
				cut++
			}
			if cut != 1 {
				t.Fatalf("precondition: the owner opened %d sockets, want one", cut)
			}
			if err := take(o); err == nil || errors.Is(err, errOwned) {
				t.Errorf("the take whose answers are lost was answered %v, want the failure of the read", err)
			}
			if _, lock := switchStands(t, reader); lock.Held {
				t.Errorf("the refused process left the lock %+v, want none", lock)
			}
			other := openSwitch(t)
			if err := errors.Join(other.Take(), other.Close()); err != nil {
				t.Errorf("another process's take behind it: %v", err)
			}
			if err := take(o); err != nil {
				t.Errorf("the next take of the process that was refused: %v", err)
			}
		})
	}
}

// An owner whose delete of the lock landed with its answer lost, and whose lock another process took since, no longer manages the
// switch and leaves the other's lock
func TestNetlinkSwitchLetGoWithItsAnswerLostIsAnothers(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	netnstest.EnterEmpty(t)
	reader, owner, other := switchReader(t), openSwitch(t), openSwitch(t)
	if err := owner.Take(); err != nil {
		t.Fatal(err)
	}
	// the delete as the kernel took it, with nothing of its answer told to the owner
	if err := owner.conn.Batch([]nftables.Request{nftables.DeleteTable(unix.NFPROTO_INET, switchTable)}); err != nil {
		t.Fatal(err)
	}
	if err := other.Take(); err != nil {
		t.Fatalf("the other process's take of the free switch: %v", err)
	}
	if err := owner.settle(); err != nil || owner.manages() {
		t.Errorf("the first owner lets the switch go with %v and manages it %v, want no error and it managed no more", err, owner.manages())
	}
	if err := owner.Take(); !errors.Is(err, errOwned) {
		t.Errorf("the first owner's next take was answered %v, want %v", err, errOwned)
	}
	if _, lock := switchStands(t, reader); !lock.Owned || !other.manages() {
		t.Errorf("the lock reads %+v and the other process manages the switch %v, want it owned and managed", lock, other.manages())
	}
}

// An owner that lost the answer to its delete of the lock and the listing behind it reads the lock again ahead of its next use. It leaves
// whole the switch another process manages since, refuses a reload and a pass that ask, and takes the switch where nobody has.
func TestNetlinkSwitchWhoseLetGoIsNotKnownIsReadAgain(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	for name, taken := range map[string]bool{"another process took it": true, "nobody took it": false} {
		t.Run(name, func(t *testing.T) {
			netnstest.EnterEmpty(t)
			reader, owner, other := switchReader(t), openSwitch(t), openSwitch(t)
			if err := owner.reserve(false); err != nil {
				t.Fatal(err)
			}
			// the end of the socket deletes the lock, and neither the delete nor the listing on it is answered
			if err := owner.conn.Close(); err != nil {
				t.Fatal(err)
			}
			if err := owner.settle(); err == nil {
				t.Fatal("precondition: the owner let the lock go over a closed socket")
			}
			owner.conn = switchReader(t)
			if taken {
				if err := other.Take(); err != nil {
					t.Fatalf("the other process's take of the free switch: %v", err)
				}
				writeLastLines(t, reader, fallbackDrop)
			}
			if owner.manages() {
				t.Error("the owner manages a switch whose lock it let go")
			}
			if managed, err := owner.claim(nil); managed || err != nil {
				t.Errorf("the claim was answered %v, %v, want nothing managed", managed, err)
			}
			for ask, err := range map[string]error{"reload": owner.reserve(false), "pass": owner.Take()} {
				if errors.Is(err, errOwned) != taken || !taken && err != nil {
					t.Errorf("the %s that asks was answered %v, want it refused %v", ask, err, taken)
				}
			}
			if owner.manages() == taken || other.manages() != taken {
				t.Errorf("the owner manages the switch %v and the other process %v, want it managed by one of them, the other %v", owner.manages(), other.manages(), taken)
			}
		})
	}
}

// An owner that has found an older version's chains in the place of its own goes on leaving what stands there alone once their last
// lines are gone, whoever asks, until the chains carry its mark again. One that has seen no older chains mends its own flushed ones.
func TestNetlinkSwitchOfAnOlderVersionStaysItsWithoutItsLines(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	netnstest.EnterEmpty(t)
	reader := switchReader(t)
	plat, _ := killedKernel(DefaultProtocol, killedRules(true))
	plat.switched = openSwitch(t)
	flush := func() {
		t.Helper()
		var requests []nftables.Request
		for _, chain := range fallbackChains {
			requests = append(requests, chain.Flush(unix.NFPROTO_INET))
		}
		if err := reader.Batch(requests); err != nil {
			t.Fatal(err)
		}
	}
	manages := func(when string, want bool) {
		t.Helper()
		if managed, err := plat.claimSwitch(false); managed != want || err != nil {
			t.Errorf("%s the claim was answered %v, %v, want the switch managed %v", when, managed, err, want)
		}
	}
	if err := plat.switched.Take(); err != nil {
		t.Fatal(err)
	}
	writeLastLines(t, reader, fallbackDrop)
	flush()
	manages("over flushed chains of its own", true)
	if err := plat.switched.writable(); err != nil {
		t.Errorf("the write over flushed chains of its own: %v", err)
	}
	writeLastLines(t, reader, unmarkedDrop)
	manages("beside an older version's chains", false)
	flush()
	for _, use := range []struct {
		name string
		do   func() error
		want error
	}{
		{"a pass that asks for the switch", func() error {
			managed, err := plat.claimSwitch(true)
			if managed {
				t.Error("a pass that asks for the switch manages it")
			}
			return errors.Join(err, plat.switched.writable())
		}, errUnmarked},
		{"a reload that begins to ask", func() error { return plat.takeSwitch(false) }, errUnmarked},
		{"the answer of a reload", plat.switched.Conflict, errUnmarked},
		{"a stop on purpose", plat.deleteFallback, nil},
		{"a start that is down", func() error {
			_, err := plat.switched.release(nil)
			return err
		}, nil},
	} {
		if err := use.do(); !errors.Is(err, use.want) {
			t.Errorf("%s was answered %v, want %v", use.name, err, use.want)
		}
		manages("past "+use.name, false)
		held, err := plat.Rules()
		if err != nil {
			t.Fatal(err)
		}
		chains, lock := switchStands(t, reader)
		if chains != len(fallbackChains) || !lock.Owned || len(switchRulesOf(held)) != 0 {
			t.Errorf("past %s %d chains stand with the lock %+v and the rules %v listed as this process's, want every chain, the lock and no rule",
				use.name, chains, lock, switchRulesOf(held))
		}
	}
	writeLastLines(t, reader, fallbackDrop)
	manages("over chains that carry its mark again", true)
}

// Whatever first finds an older version's chains while the process holds the lock, the claim behind it leaves them alone once their last
// lines are gone, and so does the first claim behind a lock whose take was refused and which the kernel then kept
func TestNetlinkSwitchFoundOlderByAnyReadIsLeftWithoutItsLines(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	for name, c := range map[string]struct {
		// late has the process take the lock beside the older version's chains and not ahead of them
		late bool
		find func(*netlinkPlatform) error
		want error
	}{
		"a reload that begins to ask": {find: func(p *netlinkPlatform) error { return p.switched.reserve(false) }, want: errUnmarked},
		"the answer of a reload":      {find: func(p *netlinkPlatform) error { return p.switched.Conflict() }, want: errUnmarked},
		"the end of a pass":           {find: func(p *netlinkPlatform) error { return p.switched.settle() }},
		"a pass's read of the chains": {find: func(p *netlinkPlatform) error {
			_, err := p.readFallback(fallbackSample)
			return err
		}},
		// what a take that the chains refuse leaves where the unlock behind it fails
		"a take that keeps the lock": {late: true, find: func(p *netlinkPlatform) error { return p.switched.lock() }},
	} {
		t.Run(name, func(t *testing.T) {
			netnstest.EnterEmpty(t)
			reader, owner := switchReader(t), openSwitch(t)
			if !c.late {
				if err := owner.Take(); err != nil {
					t.Fatal(err)
				}
			}
			writeLastLines(t, reader, unmarkedDrop)
			if err := c.find(readingPlatform(t, owner)); !errors.Is(err, c.want) {
				t.Errorf("beside an older version's chains %s was answered %v, want %v", name, err, c.want)
			}
			var flushed []nftables.Request
			for _, chain := range fallbackChains {
				flushed = append(flushed, chain.Flush(unix.NFPROTO_INET))
			}
			if err := reader.Batch(flushed); err != nil {
				t.Fatal(err)
			}
			if _, lock := switchStands(t, reader); !lock.Owned {
				t.Fatalf("precondition: past %s the lock reads %+v, want it held", name, lock)
			}
			if managed, err := owner.claim(nil); managed || err != nil || owner.manages() {
				t.Errorf("past %s the claim of the flushed chains was answered %v, %v, want them left alone", name, managed, err)
			}
		})
	}
}

// A write that has to make sets again reads the chains behind the owner's own look at them. Where that read is the first to find an older
// version's, the write is refused, the chains stay as they are, and the owner manages the switch no more.
func TestNetlinkSwitchRemakeIsRefusedOverAnOlderVersionsChains(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	netnstest.EnterEmpty(t)
	// the owner looks at another namespace, as it does where the older version writes between the two reads
	var owner *SwitchOwner
	if err := netnstest.StartThread(t).Do(func() error {
		owner = OpenSwitch()
		return owner.Take()
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = owner.Close() })
	reader := switchReader(t)
	writeLastLines(t, reader, unmarkedDrop)
	if err := readingPlatform(t, owner).writeFallback(fallbackSample, true); !errors.Is(err, errUnmarked) {
		t.Errorf("the write over an older version's chains was answered %v, want %v", err, errUnmarked)
	}
	if mark, err := readMark(reader); mark != switchOlder || err != nil {
		t.Errorf("past the write the chains read as %v, %v, want them as the older version wrote them", mark, err)
	}
	if owner.manages() {
		t.Error("past the write the owner manages the switch, want it left alone")
	}
}

// An owner whose switch lost its mark holds the lock and manages no switch from the write that finds it on, through every pass that
// asks, warns once, and lists none of the switch's rules as its own. Once the unmarked chains are gone the next pass manages it again.
func TestNetlinkSwitchThatLostItsMarkIsManagedAgainOnceItIsGone(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	netnstest.EnterEmpty(t)
	said, reader := logged(t), switchReader(t)
	rules := killedRules(true)
	plat, _ := killedKernel(DefaultProtocol, rules)
	plat.switched = openSwitch(t)
	pass := func(when string, want bool) {
		t.Helper()
		if managed, err := plat.claimSwitch(true); managed != want || err != nil {
			t.Errorf("%s the pass was answered %v, %v, want the switch managed %v", when, managed, err, want)
		}
		held, err := plat.Rules()
		if err != nil {
			t.Fatal(err)
		}
		if n := len(switchRulesOf(held)); (n == len(switchRulesOf(rules))) != want || !want && n != 0 {
			t.Errorf("%s %d rules of the switch are listed as this process's, want them all %v", when, n, want)
		}
		if _, lock := switchStands(t, reader); !lock.Owned {
			t.Errorf("%s the lock reads %+v, want it owned", when, lock)
		}
	}
	pass("over a free switch", true)
	writeLastLines(t, reader, unmarkedDrop)
	for n := range 3 {
		if err := plat.switched.writable(); !errors.Is(err, errUnmarked) {
			t.Errorf("write %d over an unmarked switch was answered %v, want %v", n+1, err, errUnmarked)
		}
		pass("beside an unmarked switch", false)
	}
	if n := strings.Count(said.String(), leavingAlone); n != 1 || !strings.Contains(said.String(), "the rules at 5450 and 5445 stay as they are") {
		t.Errorf("the owner warned %d times, want once with what stays:\n%s", n, said)
	}
	if err := reader.Batch([]nftables.Request{nftables.DeleteTable(unix.NFPROTO_INET, nftables.Table)}); err != nil {
		t.Fatal(err)
	}
	pass("once the unmarked switch is gone", true)
	if err := plat.switched.writable(); err != nil {
		t.Errorf("a write once the unmarked switch is gone: %v", err)
	}
}
