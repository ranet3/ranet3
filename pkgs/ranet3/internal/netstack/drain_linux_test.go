// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package netstack

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/netlink"
	"ranet3.com/pkgs/ranet3/internal/netnstest"
	"ranet3.com/pkgs/ranet3/srv6"
)

// The readers of a tun of the kernel's own drain it asleep, and with the ring as long as the link says. They do so under senders that never
// stop, right behind others that do, and nothing sent ahead of a drain leaves by what the mesh does behind it.
func TestDrainOfAKernelsTun(t *testing.T) {
	netnstest.EnterEmpty(t)
	m, err := NewNamed(DefaultMTU, "drain0", false, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.Close)
	own, far := netip.MustParsePrefix("192.0.2.1/24"), netip.MustParsePrefix("198.51.100.0/24")
	routeIntoTun(t, m, own, far)
	for _, frames := range []int{500, 40, 700} {
		if frames != 500 {
			if out, err := exec.Command("ip", "link", "set", m.Name, "txqueuelen", strconv.Itoa(frames)).CombinedOutput(); err != nil {
				t.Fatalf("set the queue length: %v: %s", err, out)
			}
		}
		if got, err := m.gauge.room(); err != nil || got != frames {
			t.Errorf("a queue of the tun has room for %d frames (%v), want %d", got, err, frames)
		}
	}
	for range 20 {
		awaitDone(t, "a drain of idle queues", drainOf(m))
	}

	chosen := &recordingPeer{}
	m.Routes.Set(netip.Prefix{}, netip.MustParsePrefix("0.0.0.0/0"), chosen.peer(t, "the mesh's choice"))
	refusing := (*srv6.SteerTable)(nil).WithRefusal()
	m.SetSteering(refusing)
	// held for each send by its sender, so whoever holds it alone finds each send of the phase before back from the kernel
	var sending sync.RWMutex
	phase := 0
	var stop atomic.Bool
	var senders sync.WaitGroup
	defer senders.Wait()
	defer stop.Store(true)
	// 16 senders share a flow, and with it a queue, so most of their packets wait for another core on the way there. They send up to a drain
	// alone, as a host does into a tun its kernel leads nowhere any more. 4 have a flow each and go on
	for i := range 5 {
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		// behind the senders, which the deferred calls end
		t.Cleanup(func() { _ = unix.Close(fd) })
		count := 1
		if i == 0 {
			count = 16
		}
		for range count {
			senders.Go(func() {
				// one for each sender, since Sendto writes into it
				to := &unix.SockaddrInet4{Addr: [4]byte{198, 51, 100, byte(1 + i)}, Port: unprivilegedPort}
				for !stop.Load() {
					sending.RLock()
					if i != 0 || phase%2 == 0 {
						// a send that fails met a full queue
						_ = unix.Sendto(fd, append([]byte("phase "), byte(phase)), 0, to)
					}
					sending.RUnlock()
				}
			})
		}
	}
	next := func() {
		sending.Lock()
		defer sending.Unlock()
		phase++
	}
	for i := range 30 {
		// an even phase is sent under the refusal
		time.Sleep(2 * time.Millisecond)
		next()
		awaitDone(t, "a drain under a flood", drainOf(m))
		m.SetSteering(nil)
		if i == 0 {
			// a busy machine can send nothing in the short times without a refusal, and the drains then prove nothing
			waitUntil(t, "a datagram to leave by the mesh's choice", func() bool {
				chosen.mu.Lock()
				defer chosen.mu.Unlock()
				return len(chosen.sent) != 0
			})
		}
		time.Sleep(time.Millisecond)
		m.SetSteering(refusing)
		next()
	}
	m.SetSteering(refusing)
	stop.Store(true)
	senders.Wait()
	sent := chosen.packets(t)
	for _, packet := range sent {
		at := bytes.Index(packet, []byte("phase "))
		if at < 0 {
			t.Fatalf("the peer was sent %x", packet)
		}
		if n := packet[at+len("phase ")]; n%2 == 0 {
			t.Errorf("a datagram of phase %d left by the mesh's choice, though it was sent ahead of the drain", n)
		}
	}
	t.Logf("%d datagrams left behind 30 drains", len(sent))
}

// What waits ahead of the tun's queues holds up a drain, whether the link's root holds it or a qdisc below, and a root that is no queue holds nothing.
func TestDrainWaitsForTheLinksQdisc(t *testing.T) {
	const late = 200 * time.Millisecond
	netem := func(at ...string) []string {
		return slices.Concat([]string{"qdisc", "replace", "dev", "drain1"}, at, []string{"netem", "delay", late.String()})
	}
	for _, tc := range []struct {
		name    string
		changes func(queues int) [][]string
		late    time.Duration
	}{
		{"as the kernel makes it", func(int) [][]string { return nil }, 0},
		{"a root that delays", func(int) [][]string { return [][]string{netem("root")} }, late},
		{"a delay below the root", func(queues int) [][]string {
			changes := [][]string{{"qdisc", "replace", "dev", "drain1", "root", "handle", "1:", "mq"}}
			for i := range queues {
				changes = append(changes, netem("parent", fmt.Sprintf("1:%x", i+1)))
			}
			return changes
		}, late},
		{"no queue", func(int) [][]string {
			return [][]string{{"qdisc", "replace", "dev", "drain1", "root", "noqueue"}}
		}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			netnstest.EnterEmpty(t)
			// the router solicitation Linux sends once the link is up would wait beside the packets of this test
			if err := os.WriteFile("/proc/sys/net/ipv6/conf/default/router_solicitations", []byte("0"), 0); err != nil {
				t.Fatal(err)
			}
			m, err := NewNamed(DefaultMTU, "drain1", false, nil)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(m.Close)
			own, far := netip.MustParsePrefix("192.0.2.1/24"), netip.MustParsePrefix("198.51.100.0/24")
			routeIntoTun(t, m, own, far)
			for _, args := range tc.changes(m.QueueCount()) {
				runTC(t, args...)
			}
			const sent, tries = 5, 20
			var start time.Time
			var before uint64
			for try := 1; ; try++ {
				start, before = time.Now(), m.TransitCounters().NoRoute
				for range sent {
					if err := sendBound(own.Addr(), far.Addr().Next()); err != nil {
						t.Fatal(err)
					}
				}
				if err := m.gauge.outwaitCores(); err != nil {
					t.Fatal(err)
				}
				waiting, err := m.gauge.(*linkGauge).waiting()
				if err != nil {
					t.Fatal(err)
				}
				// on a busy machine the wait for the cores can outlast the delay, and the count then says nothing
				if tc.late != 0 && time.Since(start) >= tc.late {
					if try == tries {
						t.Fatalf("the wait for the cores outlasted the delay of %v in each of %d tries", tc.late, tries)
					}
					awaitDone(t, "a drain behind a late count", drainOf(m))
					continue
				}
				if tc.late != 0 && waiting != sent || tc.late == 0 && waiting != 0 {
					t.Errorf("%d packets wait for the tun with a delay of %v and %d sent", waiting, tc.late, sent)
				}
				break
			}
			awaitDone(t, "the drain", drainOf(m))
			if took := time.Since(start); took < tc.late {
				t.Errorf("the drain was over %v behind the first send, with packets held up for %v", took, tc.late)
			}
			if got := m.TransitCounters().NoRoute - before; got < sent {
				t.Errorf("%d of %d datagrams had their verdict as the drain ended", got, sent)
			}
		})
	}
}

// tunWaitGauge waits for the cores as where the kernel refuses membarrier.
type tunWaitGauge struct{ *linkGauge }

func (tunWaitGauge) outwaitCores() error { return outwaitCoresByTUN() }

// A packet still on its core has its verdict ahead of a drain's end too, on its way into the link's qdisc as well as out of it.
func TestDrainWaitsForThePacketOnACore(t *testing.T) {
	t.Run("as the kernel lets it", func(t *testing.T) { drainsThePacketOnACore(t, func(g *linkGauge) tunGauge { return g }) })
	t.Run("by a tun", func(t *testing.T) { drainsThePacketOnACore(t, func(g *linkGauge) tunGauge { return tunWaitGauge{g} }) })
}

func drainsThePacketOnACore(t *testing.T, by func(*linkGauge) tunGauge) {
	const delay = 50 * time.Millisecond
	// one attribute of no value after the other, all of which a search for a kind that is none of them passes
	payload := bytes.Repeat(binary.NativeEndian.AppendUint32(nil, unix.SizeofNlAttr), 330)
	// SKF_AD_OFF + SKF_AD_NLATTR of linux/filter.h
	const search = 0xfffff000 + 12
	// a socket of a kernel before 6.8 holds no longer filter by net.core.optmem_max, so many run one after the other
	const searches, filters = 250, 80
	slow := []unix.SockFilter{{Code: unix.BPF_LDX | unix.BPF_IMM, K: 1}}
	for range searches {
		// from behind the headers of IPv4 and UDP
		slow = append(slow, unix.SockFilter{Code: unix.BPF_LD | unix.BPF_IMM, K: 20 + 8}, unix.SockFilter{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: search})
	}
	slow = append(slow, unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K})
	for _, tc := range []struct {
		name string
		// slows has the link take some 20 ms for a packet
		slows func(t *testing.T, name string)
		// after is how long behind the start of the nth send its drain comes
		after func(n int) time.Duration
		sends int
	}{
		{"into the qdisc", func(t *testing.T, name string) {
			runTC(t, "qdisc", "add", "dev", name, "clsact")
			code := []string{strconv.Itoa(len(slow))}
			for _, in := range slow {
				code = append(code, fmt.Sprintf("%d %d %d %d", in.Code, in.Jt, in.Jf, in.K))
			}
			for i := range filters {
				runTC(t, "filter", "add", "dev", name, "egress", "prio", strconv.Itoa(i+1), "bpf", "bytecode", strings.Join(code, ","))
			}
		}, func(int) time.Duration { return 3 * time.Millisecond }, 3},
		{"out of the qdisc", func(t *testing.T, name string) {
			link, err := net.InterfaceByName(name)
			if err != nil {
				t.Fatal(err)
			}
			for range filters {
				fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, 0)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = unix.Close(fd) })
				if err := unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &unix.SockFprog{Len: uint16(len(slow)), Filter: &slow[0]}); err != nil {
					t.Fatal(err)
				}
				if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: binary.NativeEndian.Uint16([]byte{0, unix.ETH_P_ALL}), Ifindex: link.Index}); err != nil {
					t.Fatal(err)
				}
			}
		}, func(n int) time.Duration { return time.Duration(3+n) * time.Millisecond }, 20},
	} {
		t.Run(tc.name, func(t *testing.T) {
			netnstest.EnterEmpty(t)
			m, err := NewNamed(DefaultMTU, "drain2", false, nil)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(m.Close)
			m.gauge = by(m.gauge.(*linkGauge))
			own, far := netip.MustParsePrefix("192.0.2.1/24"), netip.MustParsePrefix("198.51.100.0/24")
			routeIntoTun(t, m, own, far)
			runTC(t, "qdisc", "replace", "dev", m.Name, "root", "netem", "delay", delay.String())
			tc.slows(t, m.Name)
			fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer unix.Close(fd)
			// timed is how many datagrams of the nth send had their verdict as its drain ended
			timed := func(n int) uint64 {
				before := m.TransitCounters().NoRoute
				sending, sent := make(chan struct{}), make(chan error, 1)
				go func() {
					close(sending)
					sent <- unix.Sendto(fd, payload, 0, &unix.SockaddrInet4{Addr: far.Addr().Next().As4(), Port: unprivilegedPort})
				}()
				<-sending
				time.Sleep(tc.after(n))
				awaitDone(t, "the drain", drainOf(m))
				got := m.TransitCounters().NoRoute - before
				if err := <-sent; err != nil {
					t.Fatal(err)
				}
				// what came too late is not counted for the next send
				waitUntil(t, "the datagram's verdict", func() bool { return m.TransitCounters().NoRoute != before })
				return got
			}
			for n := range tc.sends {
				got := timed(n)
				if got == 0 {
					// on a busy machine the sender can be held up ahead of the kernel until the drain is over, and the count then says nothing
					got = timed(n)
				}
				if got != 1 {
					t.Errorf("send %d: %d datagrams had their verdict as the drain ended, want the one sent ahead of it", n, got)
				}
			}
		})
	}
}

func runTC(t *testing.T, args ...string) {
	t.Helper()
	if out, err := exec.Command("tc", args...).CombinedOutput(); err != nil {
		t.Fatalf("tc %.60s: %v: %s", args, err, out)
	}
}

// The gauge tries a socket that did not open again at the next ask, and answers neither for a link that is not there nor once it is closed.
func TestGaugeOfALink(t *testing.T) {
	netnstest.EnterEmpty(t)
	m, err := NewNamed(DefaultMTU, "drain3", false, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.Close)
	g := &linkGauge{name: m.Name}
	if waiting, err := g.waiting(); err != nil || waiting != 0 {
		t.Errorf("without a socket at first %d packets wait (%v), want none", waiting, err)
	}
	if out, err := exec.Command("ip", "link", "add", "drain5", "type", "dummy").CombinedOutput(); err != nil {
		t.Fatalf("add a link: %v: %s", err, out)
	}
	if waiting, err := (&linkGauge{name: "drain5"}).waiting(); err != nil || waiting != 0 {
		t.Errorf("for a link that was never up %d packets wait (%v), want none", waiting, err)
	}
	if _, err := (&linkGauge{name: "drain4"}).waiting(); !errors.Is(err, unix.ENODEV) {
		t.Errorf("a link that is not there answers with %v, want %v", err, unix.ENODEV)
	}
	if room, err := (&linkGauge{name: "drain4"}).room(); room != math.MaxInt || !errors.Is(err, unix.ENODEV) {
		t.Errorf("a queue of a link that is not there has room for %d frames (%v), want no bound and %v", room, err, unix.ENODEV)
	}
	g.close()
	if _, err := g.waiting(); !errors.Is(err, errMeshClosed) {
		t.Errorf("a closed gauge answers with %v, want %v", err, errMeshClosed)
	}
}

// An answer that leaves the count out is none, and not a count of 0.
func TestQdiscPackets(t *testing.T) {
	answer := func(attributes []byte) netlink.Message {
		return netlink.Message{Kind: unix.RTM_NEWQDISC, Data: append(make([]byte, sizeofTcmsg), attributes...)}
	}
	kind := netlink.PutAttrString(nil, unix.TCA_KIND, "fq")
	stats := func(kind uint16, value []byte) []byte {
		return netlink.PutAttr(nil, unix.TCA_STATS2|unix.NLA_F_NESTED, netlink.PutAttr(nil, kind, value))
	}
	count := append(binary.NativeEndian.AppendUint32(nil, 7), make([]byte, 16)...)
	for _, tc := range []struct {
		name    string
		replies []netlink.Message
		want    uint32
		ok      bool
	}{
		{"counted", []netlink.Message{answer(append(slices.Clone(kind), stats(tcaStatsQueue, count)...))}, 7, true},
		{"acknowledged alone", nil, 0, false},
		{"without statistics", []netlink.Message{answer(kind)}, 0, false},
		{"without the queue's", []netlink.Message{answer(stats(tcaStatsQueue+1, count))}, 0, false},
		{"cut off", []netlink.Message{answer(stats(tcaStatsQueue, count[:2]))}, 0, false},
	} {
		if got, ok := qdiscPackets(tc.replies); got != tc.want || ok != tc.ok {
			t.Errorf("%s: %d packets, counted %t, want %d and %t", tc.name, got, ok, tc.want, tc.ok)
		}
	}
}

// routeIntoTun gives m's tun own and routes far into it.
func routeIntoTun(t *testing.T, m *Mesh, own, far netip.Prefix) {
	t.Helper()
	nl, err := netnstest.OpenNetlink()
	if err != nil {
		t.Fatal(err)
	}
	defer nl.Close()
	if err := nl.AddAddresses(m.Name, own); err != nil {
		t.Fatal(err)
	}
	link, err := net.InterfaceByName(m.Name)
	if err != nil {
		t.Fatal(err)
	}
	if err := nl.RouteVia(link.Index, far, netip.Addr{}); err != nil {
		t.Fatal(err)
	}
	m.Routes.Set(netip.Prefix{}, hostPrefix(own.Addr()), Local)
}
