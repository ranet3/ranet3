// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

// Package netnstest holds what a root test needs to build a network of its own
// in network namespaces: a thread in a new and empty namespace, and the route
// netlink requests that make links, addresses and routes there. Test files and
// the test-support packages internal/egress/egresstest, internal/dnstest and
// internal/kubetest import it, and nothing the binary links does.
//
// A network namespace belongs to a thread, and a goroutine runs on any thread
// of the process, so the goroutines a test or the code under test starts run
// in the namespace of the process, whatever namespace the test's thread
// entered. Every package whose root tests use it runs them through Main, and a
// test whose code under test opens sockets, tuns, netlink or nftables from its
// own goroutines runs through RunIsolated.
package netnstest

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/netlink"
)

const (
	// VethPeer is VETH_INFO_PEER of linux/veth.h, which describes the other end of a new pair
	VethPeer = 1
	// querierIPv4Timer and querierIPv6Timer are BRIDGE_QUERIER_IP_OTHER_TIMER and BRIDGE_QUERIER_IPV6_OTHER_TIMER of
	// include/uapi/linux/if_bridge.h
	querierIPv4Timer, querierIPv6Timer = 3, 7
	// portRangePath holds the namespace's automatic range, its first and last port
	portRangePath = "/proc/sys/net/ipv4/ip_local_port_range"
	// threadNamespace is the network namespace of the calling thread, which an unlocked goroutine shares with the
	// process, since a thread moved into another namespace stays locked to its goroutine
	threadNamespace = "/proc/thread-self/ns/net"
	// originNamespace names, in every process of a run of a test binary, the network namespace of the run's first
	// process and that process's pid, which every other process of the run traces back to (tracedOrigin)
	originNamespace = "RANET3_NETNS_ORIGIN"
	// startedLoopback tells the process Main starts whether the loopback was up where Main started it
	startedLoopback = "RANET3_NETNS_LOOPBACK"
	// isolatedTest names, in the process RunIsolated starts, the network namespace, the pid and the thread of the
	// process that started it and the test it runs
	isolatedTest = "RANET3_NETNS_TEST"
	// isolatedMargin is the part of a test's time left to it past the timeout of the process RunIsolated starts, to
	// read that process's end and report it
	isolatedMargin = 5 * time.Second
	// initialLink is the link of the initial network namespace, whose inode Linux fixes from 6.17 on
	// (include/uapi/linux/nsfs.h), and stands in for init's where a process may not read that, as from a user
	// namespace of its own
	initialLink = "net:[4026531833]"
	// initialUserLink is the link of the initial user namespace, whose inode Linux has fixed since 3.8
	// (PROC_USER_INIT_INO of include/linux/proc_ns.h)
	initialUserLink = "user:[4026531837]"
	// ancestryLimit bounds the walk from a process up through its parents to the process that started its run
	ancestryLimit = 64
	// reconcilerProtocol is the route protocol internal/kernel writes its rules with
	reconcilerProtocol = 155
	// downMain and downRefused are the priorities of the down set, the rules internal/kernel leaves when it stops,
	// which hold the overlay's prefixes until the next start (priorityDownMain and priorityDownRefused there)
	downMain, downRefused = 32764, 32765
	// fibRuleHeader is the size of struct fib_rule_hdr of linux/fib_rules.h, which comes before a rule's attributes
	fibRuleHeader = 12
	// nfgenmsgSize is the size of struct nfgenmsg of linux/netfilter/nfnetlink.h, which comes before a table's attributes
	nfgenmsgSize = 4
	// nftablesWait bounds each wait for the kernel's answer to a dump of the nftables tables
	nftablesWait = 5 * time.Second
	// dumpPage is NLMSG_GOODSIZE, the smallest buffer the kernel dumps by: a 4096 byte page less its skb_shared_info,
	// under 45 fragments, the most CONFIG_MAX_SKB_FRAGS takes
	dumpPage = 3328
	// dadWait bounds waiting for the kernel's IPv6 address routes before a snapshot
	dadWait = 10 * time.Second
	dadPoll = 100 * time.Millisecond
)

var (
	// fenced is set in a process that runs outside the network namespace its run started in, as it traces the run's
	// first process to show
	fenced bool
	// runOrigin is the network namespace the run started in
	runOrigin string
	// claimed is set in a process whose namespace a test took for its own through ClaimProcess
	claimed bool
	// isolated is set in the process RunIsolated starts once the namespace the process runs in is the test's own
	isolated bool
)

// Main runs the package's tests, a TestMain's m, and exits with their status. Under root it runs none itself: it
// starts the binary again with its arguments in a process that clone made in a new network namespace, with the
// loopback up where it is up here, exits with that process's status, or with 128 and the number of the signal that
// ended it, and fails the run where no such process is made. It compares all network state in the namespace the run
// started in before and after the tests. The child checks its own namespace before it exits. Only a namespace a test
// took for its own may hold the down set a reconciler leaves when it stops. A process whose run started in another
// network namespace, as that child and every process it starts, and a
// process without root run the tests in place. A process takes its run to have started elsewhere only where it traces
// the marker of the run's first process back to that process (tracedOrigin), and runs as the first of a run where it
// does not.
func Main(m interface{ Run() int }) {
	os.Exit(run(m))
}

func run(m interface{ Run() int }) int {
	here, err := os.Readlink(threadNamespace)
	if err != nil {
		fmt.Fprintf(os.Stderr, "netnstest: read the network namespace of the run: %v\n", err)
		return 1
	}
	origin, starter, traced := tracedOrigin(here)
	fenced = traced
	if !fenced {
		origin, starter = here, os.Getpid()
		if err := os.Setenv(originNamespace, origin+" "+strconv.Itoa(starter)); err != nil {
			fmt.Fprintf(os.Stderr, "netnstest: name the network namespace of the run: %v\n", err)
			return 1
		}
	}
	runOrigin = origin
	loopback, started := os.LookupEnv(startedLoopback)
	if started {
		if err := os.Unsetenv(startedLoopback); err != nil {
			fmt.Fprintf(os.Stderr, "netnstest: %v\n", err)
			return 1
		}
		// the process Main starts is a child of the run's first process, outside that process's namespace
		if !fenced || os.Getppid() != starter {
			fmt.Fprintf(os.Stderr, "netnstest: refusing to run the tests in %s, since Main started this process in no new network namespace\n", here)
			return 1
		}
		if loopback == "up" {
			if err := BringUp("lo"); err != nil {
				fmt.Fprintf(os.Stderr, "netnstest: %v\n", err)
				return 1
			}
		}
		fmt.Fprintf(os.Stderr, "netnstest: the tests run in %s, a new network namespace, and the run started in %s\n", here, origin)
	}
	var before networkState
	if started {
		before, err = networkSnapshot()
		if err != nil {
			fmt.Fprintf(os.Stderr, "netnstest: snapshot the tests' network namespace: %v\n", err)
			return 1
		}
	}
	if !fenced {
		privileged, err := effectivePrivilege()
		if err != nil {
			fmt.Fprintf(os.Stderr, "netnstest: read effective capabilities: %v\n", err)
			return 1
		}
		if privileged {
			before, err := networkSnapshot()
			if err != nil {
				fmt.Fprintf(os.Stderr, "netnstest: snapshot the initial network namespace: %v\n", err)
				return 1
			}
			code := runFenced(here)
			after, err := networkSnapshot()
			if err != nil {
				fmt.Fprintf(os.Stderr, "netnstest: snapshot the initial network namespace after the tests: %v\n", err)
				return 1
			}
			if changed := changedState(before, after); len(changed) != 0 {
				fmt.Fprintf(os.Stderr, "netnstest: the tests changed %s in the initial network namespace: %s\n", strings.Join(changed, ", "), strings.Join(changedEntries(before, after), ", "))
				return 1
			}
			return code
		}
	}
	code := m.Run()
	if started || isolated {
		if err := leftIn(here, isolated || claimed); err != nil {
			fmt.Fprintf(os.Stderr, "netnstest: %v\n", err)
			return 1
		}
		if started && !claimed {
			after, err := networkSnapshot()
			if err != nil {
				fmt.Fprintf(os.Stderr, "netnstest: snapshot the tests' network namespace after the tests: %v\n", err)
				return 1
			}
			if changed := changedState(before, after); len(changed) != 0 {
				fmt.Fprintf(os.Stderr, "netnstest: the tests changed %s in their network namespace: %s\n", strings.Join(changed, ", "), strings.Join(changedEntries(before, after), ", "))
				return 1
			}
		}
	}
	return code
}

func effectivePrivilege() (bool, error) {
	if os.Geteuid() == 0 {
		return true, nil
	}
	header := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if err := unix.Capget(&header, &data[0]); err != nil {
		return false, err
	}
	return needsFence(os.Geteuid(), data[unix.CAP_NET_ADMIN/32].Effective), nil
}

func needsFence(euid int, caps uint32) bool {
	return euid == 0 || caps&(1<<(unix.CAP_NET_ADMIN%32)) != 0
}

// runFenced runs the binary again with its arguments in a process that clone makes in a new network namespace and
// answers that process's exit status
func runFenced(here string) int {
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		fmt.Fprintf(os.Stderr, "netnstest: read the loopback of %s: %v\n", here, err)
		return 1
	}
	loopback := "down"
	if lo.Flags&net.FlagUp != 0 {
		loopback = "up"
	}
	// the death signal follows the thread that starts the process, which stays locked to this goroutine
	runtime.LockOSThread()
	child := exec.Command("/proc/self/exe", os.Args[1:]...)
	child.Args[0] = os.Args[0]
	child.Stdin, child.Stdout, child.Stderr = os.Stdin, os.Stdout, os.Stderr
	child.Env = append(os.Environ(), startedLoopback+"="+loopback)
	child.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET, Pdeathsig: syscall.SIGKILL}
	if err := child.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "netnstest: refusing to run the tests under root in %s, the network namespace the run started in, since no process was made in a new one: %v\n", here, err)
		return 1
	}
	err = child.Wait()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return 0
	case !errors.As(err, &exit):
	case exit.Exited():
		return exit.ExitCode()
	default:
		if status, ok := exit.Sys().(syscall.WaitStatus); ok && status.Signaled() {
			// a shell's status for a command a signal ended
			code := 128 + int(status.Signal())
			fmt.Fprintf(os.Stderr, "netnstest: the process running the tests in a new network namespace ended on %v (signal %d), and this one exits with %d, 128 and its number\n", status.Signal(), int(status.Signal()), code)
			return code
		}
	}
	fmt.Fprintf(os.Stderr, "netnstest: the process running the tests in a new network namespace ended with %v\n", err)
	return 1
}

// tracedOrigin answers the network namespace the run started in and the pid of the process that started it there,
// where this process, which runs in here, traces the origin marker back to that process: the marker names a namespace
// other than here and a live ancestor of this process that runs this executable in that namespace still, and here is
// not the initial network namespace. A marker an environment carried in from elsewhere names no such process, and
// the process that holds one runs as the first of a run.
func tracedOrigin(here string) (string, int, bool) {
	origin, pid, found := strings.Cut(os.Getenv(originNamespace), " ")
	starter, err := strconv.Atoi(pid)
	if !found || err != nil || origin == here || descends(starter) != nil {
		return "", 0, false
	}
	// the process that started the run runs no test, so no thread of it entered another namespace, and /proc names
	// the namespace of its first thread for it
	err = runsThisExecutable(starter)
	link := ""
	if err == nil {
		link, err = os.Readlink(fmt.Sprintf("/proc/%d/ns/net", starter))
	}
	switch {
	// a process in a user namespace of its own may read nothing of the ancestor outside it, and holds no capability
	// over the namespaces of the initial user namespace, the host's among them
	case errors.Is(err, fs.ErrPermission) && outsideInitialUser():
	case err != nil || link != origin:
		return "", 0, false
	}
	if initial, err := initialNamespace(); err != nil || initial == here {
		return "", 0, false
	}
	return origin, starter, true
}

// outsideInitialUser says whether this process runs in a user namespace other than the initial one
func outsideInitialUser() bool {
	link, err := os.Readlink("/proc/self/ns/user")
	return err == nil && link != initialUserLink
}

// descends fails unless process pid is an ancestor of this process, read up through the parents /proc names
func descends(pid int) error {
	parent := os.Getppid()
	for range ancestryLimit {
		if parent == pid {
			return nil
		}
		if parent <= 1 {
			break
		}
		var err error
		if parent, err = parentOf(parent); err != nil {
			return err
		}
	}
	return fmt.Errorf("process %d is no ancestor of this one", pid)
}

// parentOf reads the parent of process pid from its stat, past its command name, which may hold spaces and parentheses
func parentOf(pid int) (int, error) {
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, err
	}
	stat := string(raw)
	fields := strings.Fields(stat[strings.LastIndexByte(stat, ')')+1:])
	if len(fields) < 2 {
		return 0, fmt.Errorf("read the parent of process %d from %q", pid, stat)
	}
	return strconv.Atoi(fields[1])
}

// runsThisExecutable fails unless process pid runs the executable this process runs
func runsThisExecutable(pid int) error {
	self, err := os.Stat("/proc/self/exe")
	if err != nil {
		return err
	}
	other, err := os.Stat(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil {
		return err
	}
	if !os.SameFile(self, other) {
		return fmt.Errorf("process %d runs another executable", pid)
	}
	return nil
}

// initialNamespace reads the initial network namespace, init's, or answers its fixed link where this process may not
// read init's
func initialNamespace() (string, error) {
	link, err := os.Readlink("/proc/1/ns/net")
	if errors.Is(err, fs.ErrPermission) {
		return initialLink, nil
	}
	return link, err
}

type networkState map[string][]string

func waitForDAD() error {
	deadline := time.Now().Add(dadWait)
	timeout := fmt.Errorf("IPv6 duplicate address detection did not settle within %s", dadWait)
	for {
		if !time.Now().Before(deadline) {
			return timeout
		}
		conn, err := netlink.Dial(unix.NETLINK_ROUTE, netlink.Options{Timeout: max(time.Until(deadline), time.Microsecond)})
		if err != nil {
			return fmt.Errorf("dump IPv6 addresses during DAD: %w", err)
		}
		body := make([]byte, unix.SizeofIfAddrmsg)
		body[0] = unix.AF_INET6
		messages, err := conn.Execute(unix.RTM_GETADDR, unix.NLM_F_DUMP, body)
		_ = conn.Close()
		if err != nil {
			if !time.Now().Before(deadline) {
				return timeout
			}
			return fmt.Errorf("dump IPv6 addresses during DAD: %w", err)
		}
		tentative := false
		for _, message := range messages {
			if message.Kind != unix.RTM_NEWADDR {
				continue
			}
			if len(message.Data) < unix.SizeofIfAddrmsg {
				return fmt.Errorf("short IPv6 address message during DAD")
			}
			if message.Data[2]&unix.IFA_F_TENTATIVE != 0 {
				tentative = true
				break
			}
		}
		if !time.Now().Before(deadline) {
			return timeout
		}
		if !tentative {
			return nil
		}
		time.Sleep(dadPoll)
	}
}

func networkSnapshot() (networkState, error) {
	if err := waitForDAD(); err != nil {
		return nil, err
	}
	dumps := []struct {
		name            string
		request, family int
		reply           uint16
		header          int
	}{
		{"links", unix.RTM_GETLINK, unix.AF_UNSPEC, unix.RTM_NEWLINK, unix.SizeofIfInfomsg},
		{"ipv4 addresses", unix.RTM_GETADDR, unix.AF_INET, unix.RTM_NEWADDR, unix.SizeofIfAddrmsg},
		{"ipv6 addresses", unix.RTM_GETADDR, unix.AF_INET6, unix.RTM_NEWADDR, unix.SizeofIfAddrmsg},
		{"ipv4 routes", unix.RTM_GETROUTE, unix.AF_INET, unix.RTM_NEWROUTE, unix.SizeofRtMsg},
		{"ipv6 routes", unix.RTM_GETROUTE, unix.AF_INET6, unix.RTM_NEWROUTE, unix.SizeofRtMsg},
		{"ipv4 rules", unix.RTM_GETRULE, unix.AF_INET, unix.RTM_NEWRULE, fibRuleHeader},
		{"ipv6 rules", unix.RTM_GETRULE, unix.AF_INET6, unix.RTM_NEWRULE, fibRuleHeader},
	}
	state := make(networkState, len(dumps)+1)
	for _, dump := range dumps {
		rib, err := syscall.NetlinkRIB(dump.request, dump.family)
		if err != nil {
			return nil, fmt.Errorf("dump %s: %w", dump.name, err)
		}
		messages, err := syscall.ParseNetlinkMessage(rib)
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", dump.name, err)
		}
		var entries []string
		for _, message := range messages {
			if message.Header.Type != dump.reply {
				continue
			}
			if len(message.Data) < dump.header {
				return nil, fmt.Errorf("short %s message", dump.name)
			}
			entries = append(entries, snapshotEntry(dump.request, message.Data[:dump.header], message.Data[dump.header:]))
		}
		slices.Sort(entries)
		state[dump.name] = entries
	}
	tables, err := nftablesTables()
	if err != nil {
		return nil, fmt.Errorf("dump nftables tables: %w", err)
	}
	slices.Sort(tables)
	state["nftables tables"] = tables
	return state, nil
}

func snapshotEntry(request int, header, attributes []byte) string {
	const volatileAddressFlags = unix.IFA_F_TENTATIVE | unix.IFA_F_DADFAILED | unix.IFA_F_OPTIMISTIC | unix.IFA_F_DEPRECATED
	if request == unix.RTM_GETADDR {
		header[2] &^= byte(volatileAddressFlags)
	}
	if request == unix.RTM_GETLINK {
		flags := binary.NativeEndian.Uint32(header[8:])
		binary.NativeEndian.PutUint32(header[8:], flags&^(unix.IFF_RUNNING|unix.IFF_LOWER_UP|unix.IFF_DORMANT))
	}
	var attrs []string
	for kind, value := range netlink.Attributes(attributes) {
		switch request {
		case unix.RTM_GETLINK:
			switch kind {
			case unix.IFLA_IFNAME, unix.IFLA_ADDRESS, unix.IFLA_BROADCAST, unix.IFLA_MTU, unix.IFLA_LINK, unix.IFLA_MASTER, unix.IFLA_TXQLEN, unix.IFLA_GROUP, unix.IFLA_LINKMODE:
			case unix.IFLA_LINKINFO:
				zeroBridgeTimers(value)
			default:
				continue
			}
		case unix.RTM_GETADDR:
			if kind == unix.IFA_CACHEINFO {
				continue
			}
			if kind == unix.IFA_FLAGS && len(value) == 4 {
				flags := binary.NativeEndian.Uint32(value)
				binary.NativeEndian.PutUint32(value, flags&^volatileAddressFlags)
			}
		case unix.RTM_GETROUTE:
			if kind == unix.RTA_CACHEINFO || kind == unix.RTA_EXPIRES {
				continue
			}
		}
		attrs = append(attrs, fmt.Sprintf("%d:%x", kind, value))
	}
	slices.Sort(attrs)
	return fmt.Sprintf("%x:%s", header, strings.Join(attrs, ","))
}

// zeroBridgeTimers zeroes the spanning tree and garbage collection timers of a bridge and of its port and the timers of
// the other multicast queriers a bridge heard in info, an IFLA_LINKINFO, where each kind comes before its data
// (rtnl_link_slave_info_fill and rtnl_link_info_fill of net/core/rtnetlink.c)
func zeroBridgeTimers(info []byte) {
	var kind string
	for attribute, value := range netlink.Attributes(info) {
		switch {
		case attribute == unix.IFLA_INFO_KIND || attribute == unix.IFLA_INFO_SLAVE_KIND:
			kind = unix.ByteSliceToString(value)
		case kind != "bridge":
		case attribute == unix.IFLA_INFO_DATA:
			zeroAttributes(value, unix.IFLA_BR_HELLO_TIMER, unix.IFLA_BR_TCN_TIMER, unix.IFLA_BR_TOPOLOGY_CHANGE_TIMER, unix.IFLA_BR_GC_TIMER)
			for attribute, state := range netlink.Attributes(value) {
				if attribute == unix.IFLA_BR_MCAST_QUERIER_STATE {
					zeroAttributes(state, querierIPv4Timer, querierIPv6Timer)
				}
			}
		case attribute == unix.IFLA_INFO_SLAVE_DATA:
			zeroAttributes(value, unix.IFLA_BRPORT_MESSAGE_AGE_TIMER, unix.IFLA_BRPORT_FORWARD_DELAY_TIMER, unix.IFLA_BRPORT_HOLD_TIMER)
		}
	}
}

func zeroAttributes(attributes []byte, kinds ...uint16) {
	for kind, value := range netlink.Attributes(attributes) {
		if slices.Contains(kinds, kind) {
			clear(value)
		}
	}
}

func changedState(before, after networkState) []string {
	var changed []string
	for name, entries := range before {
		if !slices.Equal(entries, after[name]) {
			changed = append(changed, name)
		}
	}
	slices.Sort(changed)
	return changed
}

func changedEntries(before, after networkState) []string {
	var changes []string
	for name, old := range before {
		new := after[name]
		for i, j := 0, 0; i < len(old) || j < len(new); {
			switch {
			case j == len(new) || i < len(old) && old[i] < new[j]:
				changes = append(changes, fmt.Sprintf("%s removed %s", name, old[i]))
				i++
			case i == len(old) || new[j] < old[i]:
				changes = append(changes, fmt.Sprintf("%s added %s", name, new[j]))
				j++
			default:
				i++
				j++
			}
		}
	}
	slices.Sort(changes)
	return changes
}

// leftIn fails where the tests left in here, the network namespace of the calling thread, what checks/netlink reads in
// the namespace its machine started in after every run: a rule of the reconciler's protocol in either family, a link
// named gsocap0 or ranet3, or an nftables table whose name holds ranet3. A namespace a test owned, one it took for its
// own, may hold the reconciler's down set, which a reconciler leaves when it stops, by design.
func leftIn(here string, owned bool) error {
	var left []string
	for _, family := range []struct {
		number int
		name   string
	}{{unix.AF_INET, "ipv4"}, {unix.AF_INET6, "ipv6"}} {
		rib, err := syscall.NetlinkRIB(unix.RTM_GETRULE, family.number)
		if err != nil {
			return fmt.Errorf("dump the %s rules of %s: %w", family.name, here, err)
		}
		messages, err := syscall.ParseNetlinkMessage(rib)
		if err != nil {
			return fmt.Errorf("parse the %s rules of %s: %w", family.name, here, err)
		}
		for _, message := range messages {
			if message.Header.Type != unix.RTM_NEWRULE || len(message.Data) < fibRuleHeader {
				continue
			}
			var protocol []byte
			var priority uint32
			for kind, value := range netlink.Attributes(message.Data[fibRuleHeader:]) {
				switch {
				case kind == unix.FRA_PROTOCOL:
					protocol = value
				case kind == unix.FRA_PRIORITY && len(value) == 4:
					priority = binary.NativeEndian.Uint32(value)
				}
			}
			down := priority == downMain || priority == downRefused
			if len(protocol) == 1 && protocol[0] == reconcilerProtocol && !(owned && down) {
				left = append(left, fmt.Sprintf("a rule of protocol %d at %s priority %d", reconcilerProtocol, family.name, priority))
			}
		}
	}
	links, err := net.Interfaces()
	if err != nil {
		return fmt.Errorf("list the links of %s: %w", here, err)
	}
	for _, link := range links {
		if link.Name == "gsocap0" || link.Name == "ranet3" {
			left = append(left, "the link "+link.Name)
		}
	}
	tables, err := nftablesTables()
	if err != nil {
		return fmt.Errorf("list the nftables tables of %s: %w", here, err)
	}
	for _, table := range tables {
		if strings.Contains(table, "ranet3") {
			left = append(left, "the nftables table "+table)
		}
	}
	if len(left) == 0 {
		return nil
	}
	return fmt.Errorf("the tests left %s in %s, the network namespace they ran in, which goes with this process", strings.Join(left, ", "), here)
}

// nftablesTables lists the names of the nftables tables in the network namespace of the calling thread, and lists none
// where nf_tables is not a loaded module, since a dump would load it into the kernel every namespace shares
func nftablesTables() ([]string, error) {
	if _, err := os.Stat("/sys/module/nf_tables"); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	conn, err := netlink.Dial(unix.NETLINK_NETFILTER, netlink.Options{Timeout: nftablesWait})
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	subsystem := uint16(unix.NFNL_SUBSYS_NFTABLES) << 8
	// struct nfgenmsg for every family
	replies, err := conn.Execute(subsystem|unix.NFT_MSG_GETTABLE, unix.NLM_F_DUMP, []byte{unix.AF_UNSPEC, unix.NFNETLINK_V0, 0, 0})
	if err != nil {
		return nil, err
	}
	var names []string
	for _, reply := range replies {
		if reply.Kind != subsystem|unix.NFT_MSG_NEWTABLE {
			continue
		}
		for kind, value := range reply.Attributes(nfgenmsgSize) {
			if kind == unix.NFTA_TABLE_NAME {
				names = append(names, fmt.Sprintf("%d:%s", reply.Data[0], strings.TrimRight(string(value), "\x00")))
			}
		}
	}
	return names, nil
}

// dumpAdds is the most bytes the kernel's dump of an expression has past the expression as written, by its name: a
// bitwise's operation, a counter's counts and their padding, a ct's direction, a dynset's timeout and flags, the number
// a lookup's anonymous set is made under, whose flags take the place of its ID, and a nat's last address and flags
var dumpAdds = map[string]int{
	"bitwise": 8, "cmp": 0, "counter": 32, "ct": 8, "dynset": 24, "fib": 0, "immediate": 0, "lookup": 8, "masq": 0,
	"meta": 0, "nat": 16, "objref": 0, "payload": 0, "reject": 0, "rt": 0,
}

// dumpedRule is the most bytes of a dump that the rule written by body, a NEWRULE's, takes
func dumpedRule(t testing.TB, body []byte) int {
	t.Helper()
	// the message's header, and the handles of the rule and of the one ahead of it with their padding
	size := unix.NLMSG_HDRLEN + len(body) + 2*16
	for kind, expressions := range netlink.Attributes(body[nfgenmsgSize:]) {
		if kind != unix.NFTA_RULE_EXPRESSIONS {
			continue
		}
		for _, expression := range netlink.Attributes(expressions) {
			for kind, value := range netlink.Attributes(expression) {
				if kind != unix.NFTA_EXPR_NAME {
					continue
				}
				name := unix.ByteSliceToString(value)
				adds, known := dumpAdds[name]
				if !known {
					t.Fatalf("no count of what a dump adds to a %q expression", name)
				}
				size += adds
			}
		}
	}
	return size
}

// RulesFitAPage fails the test for each rule that bodies, each a NEWRULE's, write that the kernel may dump in more bytes
// than its smallest buffer holds, since a dump ends at such a rule with no error
func RulesFitAPage(t testing.TB, bodies [][]byte) {
	t.Helper()
	longest := 0
	for i, body := range bodies {
		size := dumpedRule(t, body)
		if size > dumpPage {
			t.Errorf("rule %d of %d takes up to %d bytes of a dump, more than the %d of its smallest buffer", i+1, len(bodies), size, dumpPage)
		}
		longest = max(longest, size)
	}
	if longest == 0 {
		t.Fatal("no rule to measure")
	}
	t.Logf("the longest of %d rules takes up to %d bytes of a dump", len(bodies), longest)
}

// RulesDumpAsCounted fails the test where the kernel dumps a rule in the network namespace of the calling thread in more
// bytes than dumpedRule counts for it, or a rule that none of bodies writes, or not as many as they do
func RulesDumpAsCounted(t testing.TB, bodies [][]byte) {
	t.Helper()
	named := func(body []byte) (name string) {
		for kind, value := range netlink.Attributes(body[nfgenmsgSize:]) {
			if kind == unix.NFTA_RULE_TABLE || kind == unix.NFTA_RULE_CHAIN || kind == unix.NFTA_RULE_USERDATA {
				name += string(value)
			}
		}
		return name
	}
	counted := map[string]int{}
	for _, body := range bodies {
		counted[named(body)] = dumpedRule(t, body)
	}
	conn, err := netlink.Dial(unix.NETLINK_NETFILTER, netlink.Options{Timeout: nftablesWait})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	replies, err := conn.Execute(uint16(unix.NFNL_SUBSYS_NFTABLES)<<8|unix.NFT_MSG_GETRULE, unix.NLM_F_DUMP, []byte{unix.AF_UNSPEC, unix.NFNETLINK_V0, 0, 0})
	if err != nil {
		t.Fatal(err)
	}
	if len(replies) != len(bodies) {
		t.Errorf("the kernel dumps %d rules, where %d were written", len(replies), len(bodies))
	}
	longest := 0
	for i, reply := range replies {
		size, most := unix.NLMSG_HDRLEN+len(reply.Data), counted[named(reply.Data)]
		if size > most {
			t.Errorf("rule %d of %d is dumped in %d bytes, counted as %d at most", i+1, len(replies), size, most)
		}
		longest = max(longest, size)
	}
	t.Logf("the longest of %d rules is dumped in %d bytes", len(replies), longest)
}

// unfenced refuses a network namespace under root in a process Main did not start outside the namespace its run
// started in, where the goroutines a test starts would run
func unfenced() error {
	privileged, err := effectivePrivilege()
	if err != nil {
		return fmt.Errorf("read effective capabilities: %w", err)
	}
	if privileged && !fenced {
		return errors.New("refusing a network namespace under root in a process netnstest.Main did not start in one of its own, which the package's TestMain runs")
	}
	return nil
}

// RunIsolated runs body as t in a process of its own that clone made in a new network namespace, which held no route
// before its loopback came up, so every goroutine body and the code under test start runs there, and EnterEmpty in
// body leaves the test there. Without root it skips as EnterEmpty does. Under root it starts that process, fails t
// unless the process passed t, and never runs body itself.
func RunIsolated(t *testing.T, body func(t *testing.T)) {
	t.Helper()
	if os.Getuid() != 0 {
		t.Skip("a network namespace of its own needs root on linux")
	}
	if err := unfenced(); err != nil {
		t.Fatal(err)
	}
	here, err := os.Readlink(threadNamespace)
	if err != nil {
		t.Fatal(err)
	}
	parent, err := isolatedBy(t.Name(), here)
	if err != nil {
		t.Fatal(err)
	}
	if parent != "" {
		if err := holdsNoRoute(); err != nil {
			t.Fatal(err)
		}
		if err := BringUp("lo"); err != nil {
			t.Fatal(err)
		}
		isolated = true
		t.Logf("the body runs in %s, a new network namespace, and the process that started it in %s", here, parent)
		body(t)
		return
	}
	args := []string{"-test.run=" + exactly(t.Name()), "-test.count=1", "-test.v"}
	if deadline, ok := t.Deadline(); ok {
		args = append(args, "-test.timeout="+max(time.Until(deadline)-isolatedMargin, time.Second).String())
	}
	child := exec.Command("/proc/self/exe", args...)
	child.Args[0] = os.Args[0]
	child.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET, Pdeathsig: syscall.SIGKILL}
	// the death signal follows the thread that starts the process, and the marker names that thread, which runs in
	// here while /proc may name for the process the namespace of a test's thread that stayed in its own
	runtime.LockOSThread()
	child.Env = append(os.Environ(), fmt.Sprintf("%s=%s %d %d %s", isolatedTest, here, os.Getpid(), unix.Gettid(), t.Name()))
	out, err := child.CombinedOutput()
	runtime.UnlockOSThread()
	passed := regexp.MustCompile(`(?m)^\s*--- PASS: ` + regexp.QuoteMeta(t.Name()) + ` \(`)
	var exit *exec.ExitError
	switch {
	case err != nil && !errors.As(err, &exit):
		t.Fatalf("refusing to run %s in %s, since no process of its own was made in a new network namespace: %v", t.Name(), here, err)
	case err != nil:
		t.Fatalf("the run in a network namespace of its own ended with %v:\n%s", err, out)
	case !passed.Match(out):
		t.Fatalf("the run in a network namespace of its own passed no %s:\n%s", t.Name(), out)
	}
	t.Logf("the run in a network namespace of its own passed:\n%s", out)
}

// exactly is the -test.run pattern that matches the test name and nothing else
func exactly(name string) string {
	levels := strings.Split(name, "/")
	for i, level := range levels {
		levels[i] = "^" + regexp.QuoteMeta(level) + "$"
	}
	return strings.Join(levels, "/")
}

// isolatedBy reads the marker RunIsolated puts on the process it starts, and answers the network namespace of the
// process that started this one where the marker is for the test name. It answers nothing where there is no marker or
// the marker is for another test, and refuses one for name that the parent of this process did not set.
func isolatedBy(name, here string) (string, error) {
	value, marked := os.LookupEnv(isolatedTest)
	if !marked {
		return "", nil
	}
	fields := strings.SplitN(value, " ", 4)
	if len(fields) == 4 && fields[3] != name {
		return "", nil
	}
	if len(fields) != 4 {
		return "", fmt.Errorf("refusing the marker %q, which names no namespace, process, thread and test", value)
	}
	if err := setByParent(fields[0], fields[1], fields[2], here); err != nil {
		return "", fmt.Errorf("refusing the marker %q for %s: %w", value, name, err)
	}
	return fields[0], nil
}

// setByParent fails unless parent, pid and tid, the network namespace, the process and the thread a marker names, are
// this process's parent, which runs this executable, and the namespace of the parent's thread tid, which is neither the
// one the run started in, where RunIsolated starts nothing, nor here, the namespace of this process
func setByParent(parent, pid, tid, here string) error {
	n, err := strconv.Atoi(pid)
	if err != nil || n != os.Getppid() {
		return fmt.Errorf("process %s is not the parent of this one", pid)
	}
	if err := runsThisExecutable(n); err != nil {
		return err
	}
	thread, err := strconv.Atoi(tid)
	if err != nil {
		return fmt.Errorf("%q names no thread", tid)
	}
	link, err := os.Readlink(fmt.Sprintf("/proc/%d/task/%d/ns/net", n, thread))
	switch {
	case err != nil:
		return err
	case link != parent:
		return fmt.Errorf("the parent runs in %s", link)
	case parent == runOrigin:
		return fmt.Errorf("the parent runs in %s, the network namespace the run started in, where RunIsolated starts nothing", parent)
	case parent == here:
		return fmt.Errorf("this process runs in %s, the network namespace of the process that started it", here)
	}
	return nil
}

// EnterEmpty moves the test's thread into a network namespace of its own and brings its loopback up
// and refuses to go on unless that namespace is new and held no route before its loopback came up
// the tun, the sockets and the capture a test opens on its own goroutine live there
// the thread stays locked
// and the runtime retires it with the test rather than run another goroutine in the namespace
// in a body RunIsolated runs, the namespace of the process is that one already, and the thread stays in it
func EnterEmpty(t testing.TB) {
	t.Helper()
	enterEmpty(t, true)
}

// EnterEmptyLoopbackDown is EnterEmpty with the loopback down, as unshare leaves it
func EnterEmptyLoopbackDown(t testing.TB) {
	t.Helper()
	enterEmpty(t, false)
}

func enterEmpty(t testing.TB, loopback bool) {
	t.Helper()
	if os.Getuid() != 0 {
		t.Skip("a network namespace of its own needs root on linux")
	}
	if isolated {
		if !loopback {
			t.Fatal("refusing a loopback down in the network namespace RunIsolated made, whose loopback is up")
		}
		return
	}
	enter := enterNew
	if loopback {
		enter = EnterEmptyNetwork
	}
	runtime.LockOSThread()
	if err := enter(); err != nil {
		t.Fatal(err)
	}
}

// EnterEmptyNetwork moves the calling thread, which its caller locked, into a new network namespace and brings its loopback up
// and refuses to go on unless the namespace changed and held no route before its loopback came up
func EnterEmptyNetwork() error {
	if err := enterNew(); err != nil {
		return err
	}
	return BringUp("lo")
}

// enterNew is EnterEmptyNetwork with the loopback left down
// its route check runs before any loopback is up, since an up loopback holds local routes
func enterNew() error {
	if err := unfenced(); err != nil {
		return err
	}
	var before, after unix.Stat_t
	if err := unix.Stat("/proc/thread-self/ns/net", &before); err != nil {
		return fmt.Errorf("stat this thread's network namespace: %w", err)
	}
	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		return fmt.Errorf("unshare a network namespace: %w", err)
	}
	if err := unix.Stat("/proc/thread-self/ns/net", &after); err != nil {
		return fmt.Errorf("stat this thread's network namespace: %w", err)
	}
	if after.Ino == before.Ino {
		return errors.New("refusing to continue: the network namespace did not change")
	}
	return holdsNoRoute()
}

// ClaimProcess takes the network namespace the whole process runs in for a test whose goroutines open sockets, tuns and netlink
// from whatever thread they run on, which no one thread can be moved into a namespace for
// it answers why the test skips without root, and refuses a namespace with a link up or carrying an address or holding a
// route, which unshare -rn would not have made for this process
// it then brings the loopback up
// a loaded tunnel module puts a fallback device in every new namespace, down and without an address, so a link's name proves nothing
func ClaimProcess() (skip string, err error) {
	if os.Getuid() != 0 {
		return "writing tuns, routes and rules needs root, as unshare -rn gives in a network namespace of its own", nil
	}
	if err := unfenced(); err != nil {
		return "", err
	}
	links, err := net.Interfaces()
	if err != nil {
		return "", fmt.Errorf("list the links: %w", err)
	}
	for _, link := range links {
		addresses, err := link.Addrs()
		if err != nil {
			return "", fmt.Errorf("list the addresses of %s: %w", link.Name, err)
		}
		if link.Flags&net.FlagUp != 0 || len(addresses) != 0 {
			return "", fmt.Errorf("refusing to start: %s is up or carries an address, so this network namespace was not made for this process, and unshare -rn makes one that was", link.Name)
		}
	}
	if err := holdsNoRoute(); err != nil {
		return "", err
	}
	claimed = true
	return "", BringUp("lo")
}

// OutsideAutomaticRange fails the test where the automatic range of the calling thread's network namespace holds any of ports
func OutsideAutomaticRange(t testing.TB, ports ...uint16) {
	t.Helper()
	raw, err := os.ReadFile(portRangePath)
	if err != nil {
		t.Fatal(err)
	}
	var first, last uint16
	if _, err := fmt.Sscan(string(raw), &first, &last); err != nil {
		t.Fatalf("%s reads %q: %v", portRangePath, raw, err)
	}
	for _, port := range ports {
		if port >= first && port <= last {
			t.Fatalf("the namespace hands ports %d to %d to a bind of port 0, and port %d is one of them", first, last, port)
		}
	}
}

// holdsNoRoute refuses a network namespace that holds a route
func holdsNoRoute() error {
	rib, err := syscall.NetlinkRIB(syscall.RTM_GETROUTE, syscall.AF_UNSPEC)
	if err != nil {
		return fmt.Errorf("dump the routes of the namespace: %w", err)
	}
	messages, err := syscall.ParseNetlinkMessage(rib)
	if err != nil {
		return fmt.Errorf("parse the route dump: %w", err)
	}
	for _, message := range messages {
		if message.Header.Type == syscall.RTM_NEWROUTE {
			return errors.New("refusing to continue: this network namespace already holds routes")
		}
	}
	return nil
}

// BringUp sets the up flag of the link name, as netstack does for a tun it opens
func BringUp(name string) error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open a socket to bring %s up: %w", name, err)
	}
	defer unix.Close(fd)
	ifr, err := unix.NewIfreq(name)
	if err != nil {
		return err
	}
	if err := unix.IoctlIfreq(fd, unix.SIOCGIFFLAGS, ifr); err != nil {
		return fmt.Errorf("read the flags of %s: %w", name, err)
	}
	ifr.SetUint16(ifr.Uint16() | unix.IFF_UP)
	if err := unix.IoctlIfreq(fd, unix.SIOCSIFFLAGS, ifr); err != nil {
		return fmt.Errorf("bring %s up: %w", name, err)
	}
	return nil
}

// TUNTakesUDPOffload is whether the kernel's tun takes UDP segmentation
// offload, asked of a tun of its own in the namespace t runs in, and skips t
// without root, which a tun needs. A kernel before 6.2 refuses TUN_F_USO4 and
// TUN_F_USO6 with EINVAL, and a tun then carries each UDP datagram as a packet
// of its own
func TUNTakesUDPOffload(t testing.TB) bool {
	t.Helper()
	if os.Getuid() != 0 {
		t.Skip("creating a tun needs root on linux")
	}
	const cloneDevice, name = "/dev/net/tun", "usoprobe0"
	fd, err := unix.Open(cloneDevice, unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("open %s: %v", cloneDevice, err)
	}
	defer unix.Close(fd)
	ifr, err := unix.NewIfreq(name)
	if err != nil {
		t.Fatalf("build an ifreq for %s: %v", name, err)
	}
	ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI | unix.IFF_VNET_HDR)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
		t.Fatalf("create tun %s: %v", name, err)
	}
	err = unix.IoctlSetInt(fd, unix.TUNSETOFFLOAD, unix.TUN_F_CSUM|unix.TUN_F_TSO4|unix.TUN_F_TSO6|unix.TUN_F_USO4|unix.TUN_F_USO6)
	if errors.Is(err, unix.EINVAL) {
		return false
	}
	if err != nil {
		t.Fatalf("set the offloads of tun %s: %v", name, err)
	}
	return true
}

// Thread runs functions on a thread of its own, in a network namespace of its own that held nothing, whose loopback is up
// the thread stays locked, and the runtime retires it and its hold on the namespace with the goroutine
type Thread struct {
	// Path opens the namespace from another thread
	Path string
	t    testing.TB
	work chan func()
	// ended is closed where a function ended the goroutine, and not where the thread's test is over
	ended chan struct{}
}

var errThreadEnded = errors.New("a function ended the goroutine of its thread")

func StartThread(t testing.TB) *Thread {
	t.Helper()
	n := &Thread{t: t, work: make(chan func()), ended: make(chan struct{})}
	started := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		err := EnterEmptyNetwork()
		n.Path = fmt.Sprintf("/proc/%d/task/%d/ns/net", os.Getpid(), unix.Gettid())
		started <- err
		if err != nil {
			return
		}
		for f := range n.work {
			f()
		}
	}()
	if err := <-started; err != nil {
		t.Fatalf("start a thread in a network namespace of its own: %v", err)
	}
	t.Cleanup(func() { close(n.work) })
	return n
}

// JoinThread is a Thread in the network namespace at path, such as a Thread's Path in another process
func JoinThread(t testing.TB, path string) *Thread {
	t.Helper()
	if err := unfenced(); err != nil {
		t.Fatal(err)
	}
	n := &Thread{Path: path, t: t, work: make(chan func()), ended: make(chan struct{})}
	started := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err == nil {
			err = unix.Setns(fd, unix.CLONE_NEWNET)
			_ = unix.Close(fd)
		}
		started <- err
		if err != nil {
			return
		}
		for f := range n.work {
			f()
		}
	}()
	if err := <-started; err != nil {
		t.Fatalf("join the network namespace at %s: %v", path, err)
	}
	t.Cleanup(func() { close(n.work) })
	return n
}

// Do runs f on the namespace's thread and returns what it returned
// an f that ends the goroutine, as Fatal and runtime.Goexit do, fails the test, and Do returns an error for it and for each f after it
func (n *Thread) Do(f func() error) error {
	done := make(chan error, 1)
	run := func() {
		err, returned := errThreadEnded, false
		defer func() {
			if !returned {
				n.t.Errorf("%v", err)
				close(n.ended)
			}
			done <- err
		}()
		err = f()
		returned = true
	}
	select {
	case n.work <- run:
		return <-done
	case <-n.ended:
		return errThreadEnded
	}
}

// Netlink is a route netlink socket in the network namespace of the thread that opened it
type Netlink int

func OpenNetlink() (Netlink, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return -1, fmt.Errorf("open route netlink: %w", err)
	}
	return Netlink(fd), nil
}

func (n Netlink) Close() { _ = unix.Close(int(n)) }

// Request sends one message and answers the error the kernel acknowledged it with
func (n Netlink) Request(kind, flags uint16, body []byte) error {
	return Acknowledged(int(n), Message(kind, flags|unix.NLM_F_ACK, body))
}

// Message is one netlink request of kind carrying body, with flags added
func Message(kind, flags uint16, body []byte) []byte {
	return netlink.AppendMessage(nil, kind, flags|unix.NLM_F_REQUEST, 0, 0, body)
}

// Acknowledged sends the messages in raw, one of them asking for an acknowledgment, on the netlink socket fd and answers the error the kernel acknowledged it with
func Acknowledged(fd int, raw []byte) error {
	if err := unix.Sendto(fd, raw, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}
	reply := make([]byte, os.Getpagesize())
	got, _, err := unix.Recvfrom(fd, reply, 0)
	if err != nil {
		return err
	}
	messages, err := netlink.ParseMessages(reply[:got])
	if err != nil {
		return err
	}
	if len(messages) != 1 || messages[0].Kind != unix.NLMSG_ERROR || len(messages[0].Data) < 4 {
		return errors.New("the kernel answered with something other than an acknowledgment")
	}
	if errno := -int32(binary.NativeEndian.Uint32(messages[0].Data)); errno != 0 {
		return unix.Errno(errno)
	}
	return nil
}

// AddAddress gives link index address without duplicate address detection, then brings the link up
func (n Netlink) AddAddress(index int, address netip.Prefix) error {
	return n.addAddress(index, address, nil)
}

// AddDeprecated gives link index address as AddAddress does, deprecated from
// the start and valid for good, so the kernel takes it as the source of no
// socket that does not bind to it
func (n Netlink) AddDeprecated(index int, address netip.Prefix) error {
	// struct ifa_cacheinfo, its preferred and valid lifetimes first, the valid
	// one the kernel's INFINITY_LIFE_TIME (include/net/addrconf.h), which never
	// runs out
	return n.addAddress(index, address, Attr(unix.IFA_CACHEINFO, slices.Concat(U32(0), U32(^uint32(0)), U32(0), U32(0))))
}

func (n Netlink) addAddress(index int, address netip.Prefix, attributes []byte) error {
	if err := n.Request(unix.RTM_NEWADDR, unix.NLM_F_CREATE|unix.NLM_F_EXCL, slices.Concat(addressMessage(index, address, unix.IFA_F_NODAD), attributes)); err != nil {
		return err
	}
	return n.Request(unix.RTM_NEWLINK, 0, IfInfo(index, unix.IFF_UP))
}

// DelAddress takes address off link index
func (n Netlink) DelAddress(index int, address netip.Prefix) error {
	return n.Request(unix.RTM_DELADDR, 0, addressMessage(index, address, 0))
}

// addressMessage is an ifaddrmsg for address on link index carrying flags, with address as its local and its peer
func addressMessage(index int, address netip.Prefix, flags uint8) []byte {
	family := byte(unix.AF_INET6)
	if address.Addr().Is4() {
		family = unix.AF_INET
	}
	header := []byte{family, byte(address.Bits()), flags, unix.RT_SCOPE_UNIVERSE, 0, 0, 0, 0}
	binary.NativeEndian.PutUint32(header[4:], uint32(index))
	raw := address.Addr().AsSlice()
	return slices.Concat(header, Attr(unix.IFA_LOCAL, raw), Attr(unix.IFA_ADDRESS, raw))
}

// AddAddresses gives the link name each of addresses as AddAddress does
func (n Netlink) AddAddresses(name string, addresses ...netip.Prefix) error {
	link, err := net.InterfaceByName(name)
	if err != nil {
		return err
	}
	for _, address := range addresses {
		if err := n.AddAddress(link.Index, address); err != nil {
			return fmt.Errorf("add %s to %s: %w", address, name, err)
		}
	}
	return nil
}

// AddVeth makes the veth pair of name here and peer in the namespace at path, each end of mtu where it is not zero
func (n Netlink) AddVeth(name, peer string, mtu int, path string) error {
	other, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(other)
	var size []byte
	if mtu != 0 {
		size = Attr(unix.IFLA_MTU, U32(uint32(mtu)))
	}
	end := slices.Concat(IfInfo(0, 0), Attr(unix.IFLA_IFNAME, CString(peer)), size, Attr(unix.IFLA_NET_NS_FD, U32(uint32(other))))
	kind := slices.Concat(Attr(unix.IFLA_INFO_KIND, CString("veth")), Attr(unix.IFLA_INFO_DATA, Attr(VethPeer, end)))
	return n.Request(unix.RTM_NEWLINK, unix.NLM_F_CREATE|unix.NLM_F_EXCL, slices.Concat(IfInfo(0, 0), Attr(unix.IFLA_IFNAME, CString(name)), size, Attr(unix.IFLA_LINKINFO, kind)))
}

// RouteVia routes to over link index in the main table, in the family of to,
// through gateway where it is valid and to a neighbor on the link where it is not
func (n Netlink) RouteVia(index int, to netip.Prefix, gateway netip.Addr) error {
	family := byte(unix.AF_INET6)
	if to.Addr().Is4() {
		family = unix.AF_INET
	}
	header := []byte{family, byte(to.Bits()), 0, 0, unix.RT_TABLE_MAIN, unix.RTPROT_BOOT, unix.RT_SCOPE_UNIVERSE, unix.RTN_UNICAST, 0, 0, 0, 0}
	var through []byte
	if gateway.IsValid() {
		through = Attr(unix.RTA_GATEWAY, gateway.AsSlice())
	}
	body := slices.Concat(header, Attr(unix.RTA_DST, to.Addr().AsSlice()), through, Attr(unix.RTA_OIF, U32(uint32(index))))
	return n.Request(unix.RTM_NEWROUTE, unix.NLM_F_CREATE|unix.NLM_F_EXCL, body)
}

// SetLinkMTU sets the MTU of the link at index in the namespace of the calling thread
func SetLinkMTU(index, mtu int) error {
	netlink, err := OpenNetlink()
	if err != nil {
		return err
	}
	defer netlink.Close()
	return netlink.Request(unix.RTM_NEWLINK, 0, slices.Concat(IfInfo(index, 0), Attr(unix.IFLA_MTU, U32(uint32(mtu)))))
}

// DelLink deletes the link name in the namespace of the calling thread
func DelLink(name string) error {
	link, err := net.InterfaceByName(name)
	if err != nil {
		return err
	}
	netlink, err := OpenNetlink()
	if err != nil {
		return err
	}
	defer netlink.Close()
	return netlink.Request(unix.RTM_DELLINK, 0, IfInfo(link.Index, 0))
}

// IfInfo is an ifinfomsg for link index that sets flags and changes nothing else
func IfInfo(index int, flags uint32) []byte {
	message := make([]byte, unix.SizeofIfInfomsg)
	binary.NativeEndian.PutUint32(message[4:], uint32(index))
	binary.NativeEndian.PutUint32(message[8:], flags)
	binary.NativeEndian.PutUint32(message[12:], flags)
	return message
}

// Attr is one route netlink attribute of kind carrying value, padded to its alignment
func Attr(kind uint16, value []byte) []byte { return netlink.PutAttr(nil, kind, value) }

func U32(value uint32) []byte { return binary.NativeEndian.AppendUint32(nil, value) }

func CString(value string) []byte { return append([]byte(value), 0) }
