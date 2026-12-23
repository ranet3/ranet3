// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package transport

import (
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"syscall"
	"time"
)

// MemoryNetwork carries UDP in this process between the hubs and sockets made on it
// a datagram goes to what holds the port it is sent to, whatever address it names, whole, copied at its send, and in order between one sender and one receiver
// a queue keeps what arrives until it is read, and a mux reads the path MTU of linux's loopback while no send is refused for its size
// a hub reads into its pool's buffers as the kernel binds do, and overwrites each buffer put back there, so a packet read past its batch's release reads changed bytes once its buffer is put back or read into again
// a hub or socket waits on channels and timers the call that opens it makes, so one a synctest bubble uses is opened in that bubble
// a hub opened outside it receives outside it, and panics on the first datagram for a mux the bubble made
type MemoryNetwork struct {
	mu    sync.Mutex
	ports map[uint16]*memoryPort
	next  uint16
}

// NewMemoryNetwork returns a network on which no port is held
func NewMemoryNetwork() *MemoryNetwork {
	return &MemoryNetwork{ports: make(map[uint16]*memoryPort), next: memoryPortFirst}
}

type memoryPort struct {
	port uint16
	// local is a socket's address, and invalid for a hub
	local netip.Addr
	// held is the addresses of a hub's host beside those of its loopback, under the network's mu
	held []netip.Addr
	// arrives is the interface what comes to a hub comes in on, zero for none, under the network's mu
	arrives int
	// queues are a hub's receive queues of IPv4 and IPv6, and a socket's one queue twice
	queues [2]*memoryQueue
	// closed is closed once the port is let go
	closed chan struct{}
}

// memoryQueue is read and written under its network's mu
type memoryQueue struct {
	datagrams []memoryDatagram
	// ready holds a token once a datagram arrives, for a reader that found the queue empty
	ready chan struct{}
}

type memoryDatagram struct {
	data   []byte
	source netip.AddrPort
	// The sender's destination becomes the local address on receipt.
	to netip.Addr
	// on is the interface it comes in on
	on int
}

func memoryFamily(addr netip.Addr) int {
	if addr.Is4() {
		return 0
	}
	return 1
}

// hold holds the next port, for a socket at local or for a hub where local is invalid
// a test opens a few ports on a network of its own, so the count never comes near the end of the port space
func (n *MemoryNetwork) hold(local netip.Addr) *memoryPort {
	n.mu.Lock()
	defer n.mu.Unlock()
	p := n.holdAt(local, n.next)
	n.next++
	return p
}

// holdAt is hold for port, which nothing holds
// the network's mu is held
func (n *MemoryNetwork) holdAt(local netip.Addr, port uint16) *memoryPort {
	p := &memoryPort{port: port, local: local, closed: make(chan struct{})}
	p.queues[0] = &memoryQueue{ready: make(chan struct{}, 1)}
	p.queues[1] = p.queues[0]
	if !local.IsValid() {
		p.queues[1] = &memoryQueue{ready: make(chan struct{}, 1)}
	}
	n.ports[p.port] = p
	return p
}

// release reports whether it held p until now
func (n *MemoryNetwork) release(p *memoryPort) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.ports[p.port] != p {
		return false
	}
	delete(n.ports, p.port)
	close(p.closed)
	return true
}

// Hold gives the host of hub addresses in place of those it held, beside its loopback's, which it never loses
// a send of a mux that keeps to any other address answers ErrSourceRefused
func (n *MemoryNetwork) Hold(hub *Hub, addresses ...netip.Addr) {
	n.mu.Lock()
	defer n.mu.Unlock()
	hub.bind.(*memoryBind).port.held = slices.Clone(addresses)
}

// Arrive has what is sent to hub from now on come in on the interface at index, and until the first call no interface is named
func (n *MemoryNetwork) Arrive(hub *Hub, index int) {
	n.mu.Lock()
	defer n.mu.Unlock()
	hub.bind.(*memoryBind).port.arrives = index
}

// send refuses a send from a port let go with net.ErrClosed, then one to port zero with EINVAL, and drops data where nothing holds to's port
// source is the address a pair keeps the send to, and invalid for any other
func (n *MemoryNetwork) send(p *memoryPort, source netip.Addr, data []byte, to netip.AddrPort) error {
	to = netip.AddrPortFrom(to.Addr().Unmap(), to.Port())
	kept := source.IsValid()
	if !kept {
		source = p.local
	}
	if !source.IsValid() {
		// the source linux chooses for a loopback destination
		source = netip.IPv6Loopback()
		if to.Addr().Is4() {
			source = netip.AddrFrom4([4]byte{127, 0, 0, 1})
		}
	}
	datagram := memoryDatagram{data: append([]byte(nil), data...), source: netip.AddrPortFrom(source, p.port), to: to.Addr()}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.ports[p.port] != p {
		return net.ErrClosed
	}
	if to.Port() == 0 {
		return syscall.EINVAL
	}
	if kept && !source.IsLoopback() && !slices.Contains(p.held, source) {
		return ErrSourceRefused
	}
	receiver := n.ports[to.Port()]
	if receiver == nil {
		return nil
	}
	datagram.on = receiver.arrives
	q := receiver.queues[memoryFamily(to.Addr())]
	q.datagrams = append(q.datagrams, datagram)
	select {
	case q.ready <- struct{}{}:
	default:
	}
	return nil
}

// take reports whether p is still held
func (n *MemoryNetwork) take(p *memoryPort, q *memoryQueue, limit int) ([]memoryDatagram, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.ports[p.port] != p {
		return nil, false
	}
	count := min(limit, len(q.datagrams))
	taken := q.datagrams[:count:count]
	q.datagrams = q.datagrams[count:]
	return taken, true
}

// Only received endpoints record the sender's destination as local.
// withoutSource returns a copy without it.
type memoryEndpoint struct {
	addr  netip.AddrPort
	local netip.Addr
	// reached is the interface the datagram that brought the endpoint came in on
	reached int
	// kept has every send leave from local
	kept bool
}

func (*memoryEndpoint) transportEndpoint()         {}
func (e *memoryEndpoint) String() string           { return net.UDPAddrFromAddrPort(e.addr).String() }
func (e *memoryEndpoint) AddrPort() netip.AddrPort { return e.addr }
func (e *memoryEndpoint) Local() netip.Addr        { return e.local }
func (e *memoryEndpoint) zone() string             { return e.addr.Addr().Zone() }
func (e *memoryEndpoint) withoutSource() Endpoint  { return &memoryEndpoint{addr: e.addr} }

func (e *memoryEndpoint) keeps() (Pair, bool) {
	return Pair{Local: e.local, Interface: e.reached}, e.kept
}

func (e *memoryEndpoint) sameDestination(other Endpoint) bool {
	o, ok := other.(*memoryEndpoint)
	return ok && e.addr == o.addr
}

func newMemoryEndpoint(addr netip.AddrPort) *memoryEndpoint {
	return &memoryEndpoint{addr: netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())}
}

// memoryBind answers the path MTU and DF a mux on linux's loopback reads, and sends a datagram of any size whole
type memoryBind struct {
	network *MemoryNetwork
	port    *memoryPort
}

func (b *memoryBind) ParseEndpoint(s string) (Endpoint, error) {
	addr, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	return newMemoryEndpoint(addr), nil
}

func (b *memoryBind) keep(p Pair) Endpoint {
	return &memoryEndpoint{addr: p.Remote, local: p.Local, kept: true}
}

func (b *memoryBind) Send(packets [][]byte, endpoint Endpoint) error {
	e := endpoint.(*memoryEndpoint)
	var source netip.Addr
	if e.kept {
		source = e.local
	}
	for _, packet := range packets {
		if err := b.network.send(b.port, source, packet, e.addr); err != nil {
			return err
		}
	}
	return nil
}

func (b *memoryBind) Close() error {
	b.network.release(b.port)
	return nil
}

func (b *memoryBind) readPathMTU(ep Endpoint) (int, error) {
	if ep.AddrPort().Addr().Is4() {
		// linux caps an IPv4 path at the largest total length an IPv4 header holds
		return min(memoryLoopbackMTU, 65535), nil
	}
	return memoryLoopbackMTU, nil
}

func (b *memoryBind) fragment(Endpoint, bool) error { return nil }
func (b *memoryBind) dontFragment(Endpoint) bool    { return true }

// poisoner is a bind whose hub overwrites each receive buffer put back in its pool, so a test reads a view used past its release as bytes that changed
type poisoner interface{ poison(data []byte) }

func (b *memoryBind) poison(data []byte) {
	for i := range data {
		data[i] = memoryPoison
	}
}

// receiver takes every datagram q holds up to the vector's length, as the kernel bind reads a batch from its socket of one family
// it lays them into blocks of the hub's pool as layout does, and refuses one past a block as truncated, as the kernel bind's buffer would cut it
func (b *memoryBind) receiver(q *memoryQueue) receiveFunc {
	var layout blockLayout
	return func(pool *blockPool, bufs [][]byte, sizes []int, endpoints []Endpoint, records []receiveRecord, refused *refusals) (int, error) {
		for {
			taken, held := b.network.take(b.port, q, len(bufs))
			if !held {
				return 0, net.ErrClosed
			}
			layout.start(pool)
			n := 0
			for _, d := range taken {
				raw, block, ok := layout.lay(pool, d.data, d.source)
				if !ok {
					refused.add(refusedTruncated, 1)
					continue
				}
				endpoint := newMemoryEndpoint(d.source)
				endpoint.local, endpoint.reached = d.to, d.on
				bufs[n], sizes[n], endpoints[n], records[n] = raw, len(raw), endpoint, receiveRecord{source: d.source, block: block}
				n++
			}
			if len(taken) > 0 {
				return n, nil
			}
			select {
			case <-q.ready:
			case <-b.port.closed:
			}
		}
	}
}

// blockLayout is a reader's blocks of a pool, which lay holds datagrams in as GRO coalesces them
// consecutive datagrams of one source share a block while they fit, and the next starts the next block
type blockLayout struct {
	blocks []*rxBlock
	// used is how many blocks the call so far laid datagrams in, offset where the last one's next datagram goes and source whose datagrams it holds
	used, offset int
	source       netip.AddrPort
}

func (l *blockLayout) start(pool *blockPool) {
	for i := range l.blocks {
		pool.refill(&l.blocks[i])
	}
	l.used, l.offset = 0, 0
}

func (l *blockLayout) lay(pool *blockPool, data []byte, source netip.AddrPort) ([]byte, *rxBlock, bool) {
	if len(data) > readBufferSize {
		return nil, nil, false
	}
	if l.used == 0 || source != l.source || l.offset+len(data) > readBufferSize {
		if l.used == len(l.blocks) {
			l.blocks = append(l.blocks, pool.get())
		}
		l.used, l.offset, l.source = l.used+1, 0, source
	}
	block := l.blocks[l.used-1]
	raw := block.data[l.offset : l.offset+len(data)]
	copy(raw, data)
	l.offset += len(data)
	return raw, block, true
}

// NewHub opens a hub on the network at a port it draws, receiving in both families
func (n *MemoryNetwork) NewHub() (*Hub, error) {
	p := n.hold(netip.Addr{})
	b := &memoryBind{network: n, port: p}
	return startHub(b, []receiveFunc{b.receiver(p.queues[0]), b.receiver(p.queues[1])}, p.port, Runtime{}), nil
}

// Dial returns a mux to remoteIP and remotePort on a hub of its own on the network, which it closes when closed
func (n *MemoryNetwork) Dial(remoteIP net.IP, remotePort int) (*Mux, error) {
	h, err := n.NewHub()
	if err != nil {
		return nil, err
	}
	return dialOn(h, remoteIP, remotePort)
}

// MemoryConn is a UDP socket on a memory network, bound to one address and a port the network draws
type MemoryConn struct {
	network *MemoryNetwork
	port    *memoryPort
	// deadline is when a read stops waiting, zero for never, and moved is closed when it changes, both under network's mu
	deadline time.Time
	moved    chan struct{}
}

// ListenUDP opens a socket on the network at ip, the address it sends from
func (n *MemoryNetwork) ListenUDP(ip net.IP) (*MemoryConn, error) {
	addr, _ := netip.AddrFromSlice(ip)
	return &MemoryConn{network: n, port: n.hold(addr.Unmap()), moved: make(chan struct{})}, nil
}

// ListenUDPAt is ListenUDP at the port of address, below those the network draws
func (n *MemoryNetwork) ListenUDPAt(address netip.AddrPort) (*MemoryConn, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.ports[address.Port()] != nil || address.Port() >= memoryPortFirst {
		return nil, &net.OpError{Op: "listen", Net: "udp", Addr: net.UDPAddrFromAddrPort(address), Err: syscall.EADDRINUSE}
	}
	return &MemoryConn{network: n, port: n.holdAt(address.Addr().Unmap(), address.Port()), moved: make(chan struct{})}, nil
}

func (c *MemoryConn) LocalAddr() net.Addr {
	return net.UDPAddrFromAddrPort(netip.AddrPortFrom(c.port.local, c.port.port))
}

// ReadFromUDP waits for the oldest datagram, copies what of it fits b and drops the rest
// as on net's sockets, a closed socket answers that first, and a deadline past answers that before any datagram
func (c *MemoryConn) ReadFromUDP(b []byte) (int, *net.UDPAddr, error) {
	q := c.port.queues[memoryFamily(c.port.local)]
	for {
		c.network.mu.Lock()
		deadline, moved := c.deadline, c.moved
		c.network.mu.Unlock()
		wait := time.Until(deadline)
		select {
		case <-c.port.closed:
			return 0, nil, c.fail("read", net.ErrClosed)
		default:
		}
		if !deadline.IsZero() && wait <= 0 {
			return 0, nil, c.fail("read", os.ErrDeadlineExceeded)
		}
		taken, held := c.network.take(c.port, q, 1)
		if !held {
			return 0, nil, c.fail("read", net.ErrClosed)
		}
		if len(taken) > 0 {
			return copy(b, taken[0].data), net.UDPAddrFromAddrPort(taken[0].source), nil
		}
		if deadline.IsZero() {
			select {
			case <-q.ready:
			case <-c.port.closed:
			case <-moved:
			}
			continue
		}
		timer := time.NewTimer(wait)
		select {
		case <-q.ready:
		case <-c.port.closed:
		case <-moved:
		case <-timer.C:
		}
		timer.Stop()
	}
}

// WriteToUDP sends a copy of b to addr
func (c *MemoryConn) WriteToUDP(b []byte, addr *net.UDPAddr) (int, error) {
	if err := c.network.send(c.port, netip.Addr{}, b, addr.AddrPort()); err != nil {
		return 0, c.fail("write", err)
	}
	return len(b), nil
}

// SetReadDeadline wakes a read waiting now, which then waits until t
func (c *MemoryConn) SetReadDeadline(t time.Time) error {
	c.network.mu.Lock()
	defer c.network.mu.Unlock()
	close(c.moved)
	c.deadline, c.moved = t, make(chan struct{})
	return nil
}

// SetDeadline is SetReadDeadline, and a write past it goes where net's sockets refuse it
func (c *MemoryConn) SetDeadline(t time.Time) error { return c.SetReadDeadline(t) }

// Close lets the socket's port go and wakes a read waiting on it
func (c *MemoryConn) Close() error {
	if !c.network.release(c.port) {
		return c.fail("close", net.ErrClosed)
	}
	return nil
}

func (c *MemoryConn) fail(op string, err error) error {
	return &net.OpError{Op: op, Net: "udp", Source: c.LocalAddr(), Err: err}
}
