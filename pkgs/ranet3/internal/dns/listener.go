// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

// Package dns answers the names of this node's organization under one zone, to
// processes on this host alone. A listener binds a loopback address over UDP
// and TCP and serves only what arrived on the loopback interface: the kernel
// reports each datagram's interface, and the TCP listener is bound to the
// loopback interface. The host's own traffic to a loopback address arrives
// there, while to an address of the tun the kernel reports the tun for it as
// for a session's packet, which is why the address is a loopback one.
package dns

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// Drops counts what the listeners refused, by reason
type Drops struct {
	// OffHost is each datagram the kernel reported arriving on another interface than loopback
	OffHost atomic.Uint64
	// Unreported is each datagram that arrived with no report of its interface
	Unreported atomic.Uint64
	// Busy is each connection closed at accept while maxConnections were open
	Busy atomic.Uint64
}

// answerer answers one query message, over UDP when datagram is set, and
// returns nil where nothing is to be sent
type answerer func(query []byte, datagram bool) []byte

// listener is one address's UDP socket and TCP listener
type listener struct {
	address  netip.AddrPort
	loopback net.Interface
	answer   answerer
	drops    *Drops
	udp      *net.UDPConn
	tcp      *net.TCPListener
	serving  sync.WaitGroup

	mu     sync.Mutex
	conns  map[*net.TCPConn]struct{}
	closed bool
}

// listen binds UDP and TCP on address and serves both until close. Either
// bind failing closes the other, so a family's sockets come and go together.
func listen(address netip.AddrPort, answer answerer, drops *Drops) (*listener, error) {
	loopback, err := loopbackInterface()
	if err != nil {
		return nil, err
	}
	l := &listener{address: address, loopback: loopback, answer: answer, drops: drops, conns: make(map[*net.TCPConn]struct{})}
	family := "4"
	if address.Addr().Is6() {
		family = "6"
	}
	datagrams := net.ListenConfig{Control: func(_, _ string, raw syscall.RawConn) error {
		return setOption(raw, func(fd uintptr) error { return reportArrival(fd, address.Addr().Is4()) })
	}}
	packet, err := datagrams.ListenPacket(context.Background(), "udp"+family, address.String())
	if err != nil {
		return nil, fmt.Errorf("dns: listen on udp %s: %w", address, err)
	}
	l.udp = packet.(*net.UDPConn)
	streams := net.ListenConfig{Control: func(_, _ string, raw syscall.RawConn) error {
		return setOption(raw, func(fd uintptr) error { return bindToInterface(fd, address.Addr().Is4(), loopback) })
	}}
	stream, err := streams.Listen(context.Background(), "tcp"+family, address.String())
	if err != nil {
		_ = l.udp.Close()
		return nil, fmt.Errorf("dns: listen on tcp %s: %w", address, err)
	}
	l.tcp = stream.(*net.TCPListener)
	l.serving.Go(l.serveDatagrams)
	l.serving.Go(l.serveStreams)
	return l, nil
}

func setOption(raw syscall.RawConn, set func(fd uintptr) error) error {
	var setErr error
	if err := raw.Control(func(fd uintptr) { setErr = set(fd) }); err != nil {
		return err
	}
	return setErr
}

// loopbackInterface is the interface the host's own traffic to an address of
// its own arrives on
func loopbackInterface() (net.Interface, error) {
	links, err := net.Interfaces()
	if err != nil {
		return net.Interface{}, fmt.Errorf("dns: list the interfaces: %w", err)
	}
	for _, link := range links {
		if link.Flags&net.FlagLoopback != 0 {
			return link, nil
		}
	}
	return net.Interface{}, errors.New("dns: the host has no loopback interface")
}

func (l *listener) serveDatagrams() {
	query, control := make([]byte, maxDatagram), make([]byte, controlSize)
	for {
		size, controlLength, _, from, err := l.udp.ReadMsgUDPAddrPort(query, control)
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			continue
		}
		index, reported := arrival(control[:controlLength])
		switch {
		case !reported:
			l.drops.Unreported.Add(1)
			continue
		case index != l.loopback.Index:
			l.drops.OffHost.Add(1)
			continue
		}
		if reply := l.answer(query[:size], true); reply != nil {
			_, _ = l.udp.WriteToUDPAddrPort(reply, from)
		}
	}
}

func (l *listener) serveStreams() {
	for {
		conn, err := l.tcp.AcceptTCP()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			time.Sleep(acceptRetry)
			continue
		}
		if !l.track(conn) {
			l.drops.Busy.Add(1)
			_ = conn.Close()
			continue
		}
		l.serving.Go(func() {
			defer l.untrack(conn)
			l.serveConn(conn)
		})
	}
}

// track records conn as served, false once the listener is closed or holds maxConnections
func (l *listener) track(conn *net.TCPConn) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed || len(l.conns) >= maxConnections {
		return false
	}
	l.conns[conn] = struct{}{}
	return true
}

func (l *listener) untrack(conn *net.TCPConn) {
	l.mu.Lock()
	delete(l.conns, conn)
	l.mu.Unlock()
	_ = conn.Close()
}

// serveConn answers each query of a connection in the order read. Each
// message carries its two-octet length (RFC 7766 section 8), and a reply goes
// to the TCP layer with its length in one write.
func (l *listener) serveConn(conn *net.TCPConn) {
	var length [2]byte
	for {
		if err := conn.SetReadDeadline(time.Now().Add(idleTimeout)); err != nil {
			return
		}
		if _, err := io.ReadFull(conn, length[:]); err != nil {
			return
		}
		query := make([]byte, binary.BigEndian.Uint16(length[:]))
		if _, err := io.ReadFull(conn, query); err != nil {
			return
		}
		reply := l.answer(query, false)
		if reply == nil {
			return
		}
		if err := conn.SetWriteDeadline(time.Now().Add(idleTimeout)); err != nil {
			return
		}
		frame := binary.BigEndian.AppendUint16(make([]byte, 0, 2+len(reply)), uint16(len(reply)))
		if _, err := conn.Write(append(frame, reply...)); err != nil {
			return
		}
	}
}

// close stops both sockets and every connection, and returns once nothing serves
func (l *listener) close() {
	l.mu.Lock()
	l.closed = true
	for conn := range l.conns {
		_ = conn.Close()
	}
	l.mu.Unlock()
	_ = l.udp.Close()
	_ = l.tcp.Close()
	l.serving.Wait()
}
