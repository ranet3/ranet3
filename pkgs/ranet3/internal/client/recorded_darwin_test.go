// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build darwin && !ios

package client

import (
	"encoding/binary"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/kernel"
)

// recordedKernel is a machine with a routing table this package's tests write
// and read back: the route socket records what was sent and applies it, the
// dump renders the result the way NET_RT_DUMP would, and the interface list
// and the host's own defaults are whatever the test says they are.
//
// It stands in for kernel.Host, which is the whole of what internal/kernel
// does to a machine, so a daemon built on one touches nothing outside this
// process. The one exception is deliberate: uplink is a real interface index,
// because the transport names it on its own UDP sockets' datagrams and the
// running kernel is the only thing that can answer that.
type recordedKernel struct {
	mu sync.Mutex
	// uplink is where the host's own traffic leaves by and mesh is the tun
	// this node carries the overlay on, which no lookup may answer with.
	// loopback is lo0, which a route via 127.0.0.1 or ::1 leaves by.
	uplink, mesh, loopback int
	devices                map[int]string
	// v4 and v6 are the host's own default of each family, a zero Index
	// meaning the host has none.
	v4, v6 kernel.RouteAnswer
	// held is the table, keyed the way the darwin kernel keys one.
	held     map[recordedRoute]bool
	assigned map[int][]netip.Prefix
	// sent is every message that reached this kernel, in order, which the
	// assertions read.
	sent []recordedWrite
	// openSockets and openWatchers count how much of this machine a daemon is
	// still holding. A descriptor left open is state the machine is in rather
	// than a call this test watched for, and a node that leaks one leaks it
	// once per start.
	openSockets, openWatchers int
	// watchers is every watcher this machine handed out, in order, open or
	// closed, which fire wakes the open ones of every interface among.
	watchers []*recordedWatcher
	// eventReaders is every reader of address events this machine handed out
	// and nobody closed, which each assignment posts its events to.
	eventReaders []*recordedEvents
	// linksErr, where set, answers every read of the interfaces in place of
	// the devices and the addresses assigned to them.
	linksErr error
	// dumpErr, where set, answers every dump of the table in place of the
	// routes held.
	dumpErr error
}

// recordedRoute is one entry, keyed by everything the kernel keys a route on:
// the destination, the interface it leaves by and whether it is scoped to
// that interface. gateway is an address for a route with a next hop and
// invalid for one that leaves through the interface itself. host marks a host
// route, RTF_HOST at the full length with no netmask, which the kernel keys
// apart from a network route with a mask of all ones.
type recordedRoute struct {
	destination netip.Prefix
	index       int
	scoped      bool
	gateway     netip.Addr
	reject      bool
	host        bool
}

// recordedWrite is one routing message, in the terms the assertions are
// written in rather than in the encoding it arrived as.
type recordedWrite struct {
	add bool
	recordedRoute
}

// loopbackDeviceIndex is the recorded host's lo0, an index no socket names,
// since the real lo0's stands for its uplink. It names lo0 to InterfaceIndex
// and InterfaceName alone, so Links lists the devices it did before.
const loopbackDeviceIndex = 426

func newRecordedKernel(uplink, mesh int) *recordedKernel {
	return &recordedKernel{
		uplink: uplink, mesh: mesh, loopback: loopbackDeviceIndex,
		devices:  map[int]string{uplink: "uplink0", mesh: "mesh0"},
		held:     make(map[recordedRoute]bool),
		assigned: make(map[int][]netip.Prefix),
	}
}

// hold puts a route in the table without anybody having written it, which is
// how the host's own routing gets there.
func (k *recordedKernel) hold(r recordedRoute) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.held[r] = true
}

// writes is every message that reached this kernel so far.
func (k *recordedKernel) writes() []recordedWrite {
	k.mu.Lock()
	defer k.mu.Unlock()
	return slices.Clone(k.sent)
}

// installed reports whether the table holds a route to destination out of the
// mesh device, and whether it is scoped. Two routes to one destination can be
// held at once, one scoped and one not, so both answers are returned.
func (k *recordedKernel) installed(destination netip.Prefix) (plain, scoped bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	for held := range k.held {
		if held.index != k.mesh || held.destination != destination {
			continue
		}
		if held.scoped {
			scoped = true
		} else {
			plain = true
		}
	}
	return plain, scoped
}

func (k *recordedKernel) addresses(index int) []netip.Prefix {
	k.mu.Lock()
	defer k.mu.Unlock()
	return slices.Clone(k.assigned[index])
}

// RouteSocket hands out a writer that applies what it is sent, so a second
// pass sees the table the first one left.
func (k *recordedKernel) RouteSocket() (kernel.RouteWriter, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.openSockets++
	return &recordedWriter{k: k}, nil
}

// stillOpen is how much of this machine the daemon is still holding.
func (k *recordedKernel) stillOpen() (sockets, watchers int) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.openSockets, k.openWatchers
}

func (k *recordedKernel) Addresses(index int) ([]netip.Prefix, error) {
	return k.addresses(index), nil
}

// Links is every device up, a broadcast link, with the addresses assigned to
// it, in the order of their indexes.
func (k *recordedKernel) Links() ([]kernel.HostInterface, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.linksErr != nil {
		return nil, k.linksErr
	}
	var out []kernel.HostInterface
	for _, index := range slices.Sorted(maps.Keys(k.devices)) {
		device := kernel.HostInterface{Index: index, Name: k.devices[index], Up: true}
		for _, prefix := range k.assigned[index] {
			device.Addresses = append(device.Addresses, kernel.HostAddress{Prefix: prefix})
		}
		out = append(out, device)
	}
	return out, nil
}

func (k *recordedKernel) InterfaceIndex(name string) (int, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if name == kernel.Loopback {
		return k.loopback, nil
	}
	for index, device := range k.devices {
		if device == name {
			return index, nil
		}
	}
	return 0, fmt.Errorf("kernel: look up interface %s: no such interface", name)
}

func (k *recordedKernel) InterfaceName(index int) (string, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if index == k.loopback {
		return kernel.Loopback, nil
	}
	if device, ok := k.devices[index]; ok {
		return device, nil
	}
	return "", fmt.Errorf("kernel: name interface %d: no such interface", index)
}

// Lookup answers an exact mask with the host's own default of the family, and
// a longest match, which names no mask, with the longest unscoped route held
// holding destination, the host's default where none does
func (k *recordedKernel) Lookup(destination, mask netip.Addr) (kernel.RouteAnswer, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if !mask.IsValid() {
		var best recordedRoute
		for held := range k.held {
			if !held.scoped && held.destination.Contains(destination) && (!best.destination.IsValid() || held.destination.Bits() > best.destination.Bits()) {
				best = held
			}
		}
		if best.destination.IsValid() {
			return kernel.RouteAnswer{Index: best.index, Gateway: best.gateway, Prefix: best.destination, Reject: best.reject}, nil
		}
	}
	answer := k.v4
	if destination.Is6() {
		answer = k.v6
	}
	if answer.Index == 0 {
		return kernel.RouteAnswer{}, kernel.ErrNoDefaultRoute
	}
	return answer, nil
}

func (k *recordedKernel) Watch(index, _ int) (kernel.Watcher, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.openWatchers++
	watcher := &recordedWatcher{k: k, index: index, signal: make(chan struct{}, 1)}
	k.watchers = append(k.watchers, watcher)
	return watcher, nil
}

// watchCalls counts the watchers this machine handed out, of one interface
// or of every one, open or closed.
func (k *recordedKernel) watchCalls() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return len(k.watchers)
}

// everyInterface counts the watchers of every interface this machine handed
// out, open or closed, and the calls to their Close.
func (k *recordedKernel) everyInterface() (opened, closes int) {
	k.mu.Lock()
	defer k.mu.Unlock()
	for _, watcher := range k.watchers {
		if watcher.index == 0 {
			opened++
			closes += watcher.closes
		}
	}
	return opened, closes
}

// fire wakes every open watcher of every interface, as a link or a route of
// the host moving does.
func (k *recordedKernel) fire() {
	k.mu.Lock()
	defer k.mu.Unlock()
	for _, watcher := range k.watchers {
		if watcher.index != 0 || watcher.closes > 0 {
			continue
		}
		select {
		case watcher.signal <- struct{}{}:
		default:
		}
	}
}

func (k *recordedKernel) Assign(add bool, device string, prefix netip.Prefix) error {
	index, err := k.InterfaceIndex(device)
	if err != nil {
		return err
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	held := k.assigned[index]
	if !add {
		if slices.Contains(held, prefix) {
			k.post(addressDeleted, device, prefix.Addr())
		}
		k.assigned[index] = slices.DeleteFunc(held, func(p netip.Prefix) bool { return p == prefix })
		return nil
	}
	// SIOCAIFADDR posts KEV_INET_NEW_ADDR for an entry it makes and
	// KEV_INET_CHANGED_ADDR for one it finds at the address, and
	// SIOCAIFADDR_IN6 posts nothing for either.
	if prefix.Addr().Is4() {
		code := uint32(inetNewAddr)
		if slices.ContainsFunc(held, func(p netip.Prefix) bool { return p.Addr() == prefix.Addr() }) {
			code = inetChangedAddr
		}
		k.post(code, device, prefix.Addr())
	}
	if !slices.Contains(held, prefix) {
		k.assigned[index] = append(held, prefix)
	}
	return nil
}

// the codes of the address events an assignment posts (net/net_kev.h): the
// inet subclass's KEV_INET_NEW_ADDR and KEV_INET_CHANGED_ADDR, and
// KEV_INET_ADDR_DELETED and KEV_INET6_ADDR_DELETED, which share a code
const (
	inetNewAddr     = 1
	inetChangedAddr = 2
	addressDeleted  = 3
)

// AddressEvents hands out a reader of the events this machine's assignments of
// address's family post from now on, as the running kernel's event socket of
// the inet or inet6 subclass would.
func (k *recordedKernel) AddressEvents(address netip.Addr) (kernel.AddressEvents, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	events := &recordedEvents{kernel: k, ipv6: address.Is6()}
	k.eventReaders = append(k.eventReaders, events)
	return events, nil
}

// post queues an event of code naming address on device for every open
// reader of its family, as kev_post_msg does before the ioctl returns. k.mu is
// held.
func (k *recordedKernel) post(code uint32, device string, address netip.Addr) {
	raw := addressEvent(code, device, address)
	for _, events := range k.eventReaders {
		if events.ipv6 == address.Is6() {
			events.queued = append(events.queued, raw)
		}
	}
}

// addressEvent is one struct kern_event_msg of Apple's network class, of the
// inet subclass for an IPv4 address and of the inet6 subclass for an IPv6
// one, its data naming device and address as struct kev_in_data and struct
// kev_in6_data do.
func addressEvent(code uint32, device string, address netip.Addr) []byte {
	name := strings.TrimRight(device, "0123456789")
	unit, _ := strconv.Atoi(device[len(name):])
	// KEV_INET_SUBCLASS, its ia_addr right after the struct net_event_data,
	// and the size of the rest of struct kev_in_data
	subclass, at, rest := uint32(1), 48, 28
	if address.Is6() {
		// KEV_INET6_SUBCLASS, sin6_addr of its ia_addr, and the rest of
		// struct kev_in6_data
		subclass, at, rest = 6, 56, 144
	}
	raw := make([]byte, 24+24+rest)
	binary.NativeEndian.PutUint32(raw[0:], uint32(len(raw)))
	// KEV_VENDOR_APPLE and KEV_NETWORK_CLASS
	binary.NativeEndian.PutUint32(raw[4:], 1)
	binary.NativeEndian.PutUint32(raw[8:], 1)
	binary.NativeEndian.PutUint32(raw[12:], subclass)
	binary.NativeEndian.PutUint32(raw[20:], code)
	// struct net_event_data: if_family, if_unit and if_name
	binary.NativeEndian.PutUint32(raw[28:], uint32(unit))
	copy(raw[32:48], name)
	copy(raw[at:], address.AsSlice())
	return raw
}

// recordedEvents is one reader of address events AddressEvents handed out,
// holding every event posted to it since its last read.
type recordedEvents struct {
	kernel *recordedKernel
	ipv6   bool
	queued [][]byte
}

func (e *recordedEvents) Read() ([][]byte, error) {
	e.kernel.mu.Lock()
	defer e.kernel.mu.Unlock()
	out := e.queued
	e.queued = nil
	return out, nil
}

// Missed is zero, since no reader of this machine runs out of room.
func (e *recordedEvents) Missed() (uint64, error) { return 0, nil }

func (e *recordedEvents) Close() error {
	e.kernel.mu.Lock()
	defer e.kernel.mu.Unlock()
	e.kernel.eventReaders = slices.DeleteFunc(e.kernel.eventReaders, func(open *recordedEvents) bool { return open == e })
	return nil
}

// Dump renders the table the way NET_RT_DUMP reports one: every entry as an
// RTM_GET, with the flags and the sockaddrs the kernel would carry. It goes
// back through the encoder on purpose, because what the backend decides about
// ownership it decides from those bytes.
func (k *recordedKernel) Dump() ([]byte, error) {
	k.mu.Lock()
	if k.dumpErr != nil {
		k.mu.Unlock()
		return nil, k.dumpErr
	}
	held := make([]recordedRoute, 0, len(k.held))
	for entry := range k.held {
		held = append(held, entry)
	}
	k.mu.Unlock()
	slices.SortFunc(held, compareRecorded)
	var rib []byte
	for _, entry := range held {
		message, err := entry.message(unix.RTM_GET)
		if err != nil {
			return nil, err
		}
		message.Version = unix.RTM_VERSION
		raw, err := message.Marshal()
		if err != nil {
			return nil, err
		}
		rib = append(rib, raw...)
	}
	return rib, nil
}

func compareRecorded(a, b recordedRoute) int {
	if c := a.destination.Addr().Compare(b.destination.Addr()); c != 0 {
		return c
	}
	if c := a.destination.Bits() - b.destination.Bits(); c != 0 {
		return c
	}
	return a.index - b.index
}

// message encodes one entry the way the kernel would report or accept it.
func (r recordedRoute) message(kind int) (*route.RouteMessage, error) {
	flags := unix.RTF_UP | unix.RTF_STATIC
	if r.scoped {
		flags |= unix.RTF_IFSCOPE
	}
	if r.reject {
		flags |= unix.RTF_REJECT
	}
	addrs := make([]route.Addr, unix.RTAX_MAX)
	addrs[unix.RTAX_DST] = addrOf(r.destination.Addr())
	if r.host {
		flags |= unix.RTF_HOST
		if r.destination.Addr().Is6() && !r.gateway.IsValid() {
			// nd6_rtrequest marks an IPv6 host route with no next hop
			flags |= unix.RTF_LLINFO
		}
	} else {
		mask, ok := maskOf(r.destination)
		if !ok {
			return nil, fmt.Errorf("%s has no netmask", r.destination)
		}
		addrs[unix.RTAX_NETMASK] = addrOf(mask)
	}
	if r.gateway.IsValid() {
		// A next hop, which is how the host's own default and the one scoped
		// to the underlay interface are written.
		flags |= unix.RTF_GATEWAY
		addrs[unix.RTAX_GATEWAY] = addrOf(r.gateway)
	} else {
		// Out of the interface itself, the shape the reconciler installs.
		addrs[unix.RTAX_GATEWAY] = &route.LinkAddr{Index: r.index}
	}
	return &route.RouteMessage{Type: kind, Flags: flags, Index: r.index, Addrs: addrs}, nil
}

func addrOf(address netip.Addr) route.Addr {
	if address.Is4() {
		return &route.Inet4Addr{IP: address.As4()}
	}
	return &route.Inet6Addr{IP: address.As16()}
}

func maskOf(prefix netip.Prefix) (netip.Addr, bool) {
	bits, total := prefix.Bits(), prefix.Addr().BitLen()
	if bits < 0 || bits > total {
		return netip.Addr{}, false
	}
	raw := make([]byte, total/8)
	for i := range bits {
		raw[i/8] |= 0x80 >> (i % 8)
	}
	return netip.AddrFromSlice(raw)
}

// recordedWriter applies an RTM_ADD or an RTM_DELETE to the table and keeps
// what it was sent. It answers EEXIST for a key already held and ESRCH for one
// that is not, the way the kernel does, so the backend's own handling of both
// runs here rather than being stepped over.
type recordedWriter struct {
	k      *recordedKernel
	closed bool
}

func (w *recordedWriter) Close() error {
	w.k.mu.Lock()
	defer w.k.mu.Unlock()
	if !w.closed {
		w.closed = true
		w.k.openSockets--
	}
	return nil
}

func (w *recordedWriter) WriteRoute(raw []byte) error {
	messages, err := route.ParseRIB(route.RIBTypeRoute, raw)
	if err != nil {
		return fmt.Errorf("a message this kernel cannot parse: %w", err)
	}
	for _, message := range messages {
		rm, ok := message.(*route.RouteMessage)
		if !ok {
			return fmt.Errorf("a %T reached the route socket", message)
		}
		if err := w.apply(rm); err != nil {
			return err
		}
	}
	return nil
}

func (w *recordedWriter) apply(rm *route.RouteMessage) error {
	entry, ok := decodeRecorded(rm)
	if !ok {
		return fmt.Errorf("a routing message with no destination")
	}
	w.k.mu.Lock()
	defer w.k.mu.Unlock()
	if entry.index == 0 && entry.gateway.IsLoopback() {
		// the kernel takes the interface of a route naming none from its gateway
		entry.index = w.k.loopback
	}
	add := rm.Type == unix.RTM_ADD
	w.k.sent = append(w.k.sent, recordedWrite{add: add, recordedRoute: entry})
	// a delete finds its route by destination and scope alone, as the kernel finds it
	// TestDarwinPlatformOnRealKernel watches a real utun lose a reject route to a delete carrying no RTF_REJECT
	if !add && !w.k.held[entry] {
		entry.reject = !entry.reject
	}
	switch {
	case add && w.k.held[entry]:
		return unix.EEXIST
	case add:
		w.k.held[entry] = true
	case !w.k.held[entry]:
		return unix.ESRCH
	default:
		delete(w.k.held, entry)
	}
	return nil
}

// decodeRecorded reads one message back into the key the table is held under.
func decodeRecorded(rm *route.RouteMessage) (recordedRoute, bool) {
	if len(rm.Addrs) <= unix.RTAX_NETMASK {
		return recordedRoute{}, false
	}
	destination, ok := addrFrom(rm.Addrs[unix.RTAX_DST])
	if !ok {
		return recordedRoute{}, false
	}
	host := rm.Flags&unix.RTF_HOST != 0
	bits := destination.BitLen()
	// rtrequest drops a host route's netmask and keys it at the full length
	if !host {
		mask, ok := addrFrom(rm.Addrs[unix.RTAX_NETMASK])
		if !ok || mask.BitLen() != destination.BitLen() {
			return recordedRoute{}, false
		}
		bits = 0
		for _, octet := range mask.AsSlice() {
			for bit := range 8 {
				if octet&(0x80>>bit) == 0 {
					break
				}
				bits++
			}
		}
	}
	prefix, err := destination.Prefix(bits)
	if err != nil {
		return recordedRoute{}, false
	}
	entry := recordedRoute{
		destination: prefix,
		index:       rm.Index,
		scoped:      rm.Flags&unix.RTF_IFSCOPE != 0,
		reject:      rm.Flags&unix.RTF_REJECT != 0,
		host:        host,
	}
	if gateway, ok := addrFrom(rm.Addrs[unix.RTAX_GATEWAY]); ok {
		entry.gateway = gateway
	}
	return entry, true
}

func addrFrom(addr route.Addr) (netip.Addr, bool) {
	switch value := addr.(type) {
	case *route.Inet4Addr:
		return netip.AddrFrom4(value.IP), true
	case *route.Inet6Addr:
		return netip.AddrFrom16(value.IP), true
	}
	return netip.Addr{}, false
}

// recordedWatcher fires only when a test calls fire, and only for a watcher
// of every interface. What drives the reconcile loop in these tests is the
// route source a test announces into, plus the interval the configuration
// names, so a pass follows something the test did rather than something the
// machine underneath happened to do.
type recordedWatcher struct {
	k      *recordedKernel
	index  int
	signal chan struct{}
	// closes counts the calls to Close, the first of which closes it.
	closes int
}

func (w *recordedWatcher) Changed() <-chan struct{} { return w.signal }

func (w *recordedWatcher) Close() error {
	w.k.mu.Lock()
	defer w.k.mu.Unlock()
	if w.closes == 0 {
		w.k.openWatchers--
	}
	w.closes++
	return nil
}

// loopbackIndex is a real interface index, for the one call these tests leave
// with the running kernel: the transport names the interface the selection
// answers on its own UDP sockets, and an index no device has is refused.
func loopbackIndex(t *testing.T) int {
	t.Helper()
	device, err := net.InterfaceByName(kernel.Loopback)
	if err != nil {
		t.Skipf("this host has no %s to bind a socket to: %v", kernel.Loopback, err)
	}
	return device.Index
}
