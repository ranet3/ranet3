// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package netstack

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/netlink"
	"ranet3.com/pkgs/wireguard/tun"
)

const (
	// gaugeTimeout bounds each answer of the kernel's.
	gaugeTimeout = time.Second
	// x/sys/unix lacks these, of linux/pkt_sched.h, linux/gen_stats.h and linux/membarrier.h.
	sizeofTcmsg      = 20
	tcHandleRoot     = 0xffffffff
	tcaStatsQueue    = 3
	membarrierGlobal = 1
)

// linkGauge asks over a socket of the tun's own network namespace, whichever
// thread calls it.
type linkGauge struct {
	mu   sync.Mutex
	name string
	// conn is nil until a socket opens, which each ask tries again, and closed ends that
	conn   *netlink.Conn
	closed bool
}

func newTUNGauge(name string, _ tun.Device) tunGauge {
	g := &linkGauge{name: name}
	_ = g.dial()
	return g
}

func (g *linkGauge) dial() (err error) {
	switch {
	case g.closed:
		return errMeshClosed
	case g.conn == nil:
		g.conn, err = netlink.Dial(unix.NETLINK_ROUTE, netlink.Options{Timeout: gaugeTimeout})
	}
	return err
}

func (g *linkGauge) close() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.conn != nil {
		_ = g.conn.Close()
	}
	g.conn, g.closed = nil, true
}

// tunLink holds the parts of the tun's link that a drain reads.
type tunLink struct {
	index, queueLen uint32
	qdisc           string
}

func (g *linkGauge) link() (link tunLink, err error) {
	if err := g.dial(); err != nil {
		return link, err
	}
	replies, err := g.conn.Execute(unix.RTM_GETLINK, 0, netlink.PutAttrString(make([]byte, unix.SizeofIfInfomsg), unix.IFLA_IFNAME, g.name))
	if err != nil {
		return link, err
	}
	if len(replies) != 1 || replies[0].Kind != unix.RTM_NEWLINK || len(replies[0].Data) < unix.SizeofIfInfomsg {
		return link, errors.New("the kernel did not answer with one link")
	}
	link.index = binary.NativeEndian.Uint32(replies[0].Data[4:])
	for kind, value := range replies[0].Attributes(unix.SizeofIfInfomsg) {
		switch {
		case kind == unix.IFLA_QDISC:
			link.qdisc = unix.ByteSliceToString(value)
		case kind == unix.IFLA_TXQLEN && len(value) == 4:
			link.queueLen = binary.NativeEndian.Uint32(value)
		}
	}
	return link, nil
}

// room is the link's tx_queue_len, as long as the kernel makes the ring of each
// queue of a tun.
func (g *linkGauge) room() (int, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	link, err := g.link()
	if err != nil {
		return math.MaxInt, fmt.Errorf("read the queue length of the link %s: %w", g.name, err)
	}
	return int(link.queueLen), nil
}

// waiting is how many packets the link's root qdisc holds, those of the qdiscs
// below it included. A qdisc made of a BPF program counts as it likes, and netem
// of older kernels leaves out what its own child holds.
func (g *linkGauge) waiting() (uint32, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	link, err := g.link()
	if err != nil {
		return 0, fmt.Errorf("read the link %s: %w", g.name, err)
	}
	if link.qdisc == "noqueue" || link.qdisc == "noop" {
		// The kernel answers for neither, and neither holds a packet.
		return 0, nil
	}
	// struct tcmsg: a family and padding, the link, a handle, the parent and info
	request := make([]byte, sizeofTcmsg)
	binary.NativeEndian.PutUint32(request[4:], link.index)
	binary.NativeEndian.PutUint32(request[12:], tcHandleRoot)
	// the kernel gives the asker its answer only as an echo
	replies, err := g.conn.Execute(unix.RTM_GETQDISC, unix.NLM_F_ACK|unix.NLM_F_ECHO, request)
	if err != nil {
		return 0, fmt.Errorf("read the qdisc %s of %s: %w", link.qdisc, g.name, err)
	}
	count, ok := qdiscPackets(replies)
	if !ok {
		return 0, fmt.Errorf("the qdisc %s of %s came without its count of packets", link.qdisc, g.name)
	}
	return count, nil
}

// qdiscPackets is the count in the kernel's answer for one qdisc. An answer too
// long for one message is left out, and the request acknowledged alone.
func qdiscPackets(replies []netlink.Message) (count uint32, ok bool) {
	for _, reply := range replies {
		for kind, value := range reply.Attributes(sizeofTcmsg) {
			if kind != unix.TCA_STATS2 {
				continue
			}
			for kind, value := range netlink.Attributes(value) {
				if kind == tcaStatsQueue && len(value) >= 4 {
					return binary.NativeEndian.Uint32(value), true
				}
			}
		}
	}
	return 0, false
}

// outwaitCores returns once no core is still in a section of the kernel that it
// was in at the call and that cannot sleep, as the way of a packet from
// dev_queue_xmit into the ring of a tun is. On it the qdisc does not count a
// packet that a sender left another core to put there, nor the one it gave out
// last. The kernel answers membarrier with synchronize_rcu, but refuses the
// command under nohz_full.
func (*linkGauge) outwaitCores() error {
	if _, _, refused := unix.Syscall(unix.SYS_MEMBARRIER, membarrierGlobal, 0, 0); refused != 0 {
		return outwaitCoresByTUN()
	}
	return nil
}

// outwaitCoresByTUN makes a tun that is never up and closes it, which returns
// behind the synchronize_net of its one queue. A queue of the mesh's own tun
// would take packets off the others.
func outwaitCoresByTUN() error {
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open a tun to wait with: %w", err)
	}
	request, err := unix.NewIfreq("ranet3-wait%d")
	if err == nil {
		request.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
		err = unix.IoctlIfreq(fd, unix.TUNSETIFF, request)
	}
	if err = errors.Join(err, unix.Close(fd)); err != nil {
		return fmt.Errorf("make a tun to wait with: %w", err)
	}
	return nil
}
