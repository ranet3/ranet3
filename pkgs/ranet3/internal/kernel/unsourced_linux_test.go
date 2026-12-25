// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/netlink"
	"ranet3.com/pkgs/ranet3/internal/netnstest"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/schema"
)

const (
	// sendWait bounds the wait for a packet to come out of a link, and sendSilence the watch for one out of the other
	sendWait    = time.Second
	sendSilence = 200 * time.Millisecond
	// sendPort is the port every datagram and connect here goes to
	sendPort = 9

	unsourcedMesh, unsourcedUplink, unsourcedLAN = "ranetv6", "ranetup0", "ranetlan0"

	outTun, outUplink, outBoth, outNeither = "the tun", "the uplink", "both links", "neither link"
)

var (
	unsourcedTun4, unsourcedTun6 = prefix("192.0.2.1/32"), prefix("3fff:100:0:10::1/128")
	unsourcedS                   = prefix("3fff:100::/48")
	unsourcedUp4, unsourcedUp6   = prefix("198.51.100.10/24"), prefix("2001:db8:a::10/64")
	unsourcedLAN4, unsourcedLAN6 = prefix("203.0.113.1/24"), prefix("2001:db8:300::1/64")
	unsourcedExit                = &netstack.Peer{ID: "example/exit"}
	// insideS is a host on the LAN with an address inside unsourcedS, and beyond one past the uplink
	insideS = addr("3fff:100:0:20::20")
	beyond  = addr("2001:db8:e::9")
)

// Linux writes the route from ::/128 with its preferred source and reads it back, replaces it creating none, and deletes
// it naming none. No other route reads back with one.
func TestLinuxWritesPreferredSourceAndReplacesInPlace(t *testing.T) {
	plat, conn := writePlatform(t)
	route := unsourcedDefault(addr("3fff::1"))
	for _, write := range []func(Route) error{plat.AddRoute, plat.replaceRoute, plat.DelRoute} {
		if err := write(route); err != nil {
			t.Fatal(err)
		}
	}
	preferred := func(body []byte) netip.Addr {
		for attr, value := range (netlink.Message{Data: body}).Attributes(unix.SizeofRtMsg) {
			if attr == unix.RTA_PREFSRC {
				address, _ := addressFromBytes(value)
				return address
			}
		}
		return netip.Addr{}
	}
	added, replaced, deleted := conn.sent[0], conn.sent[1], conn.sent[2]
	if got := preferred(added.body); got != route.Prefsrc || added.body[2] != 128 {
		t.Errorf("the add prefers %s from a source of %d bits", got, added.body[2])
	}
	if decoded, ok := plat.decodeRoute(netlink.Message{Kind: unix.RTM_NEWROUTE, Data: added.body}); !ok || decoded != route {
		t.Errorf("the add reads back as %v (%v), want %v", decoded, ok, route)
	}
	if replaced.kind != unix.RTM_NEWROUTE || replaced.flags&unix.NLM_F_REPLACE == 0 || replaced.flags&(unix.NLM_F_CREATE|unix.NLM_F_EXCL) != 0 || preferred(replaced.body) != route.Prefsrc {
		t.Errorf("the replace wrote message %d with flags %#x, preferring %s", replaced.kind, replaced.flags, preferred(replaced.body))
	}
	if got := preferred(deleted.body); got.IsValid() {
		t.Errorf("the delete names the preferred source %s", got)
	}
	other := learnedRoute(sourceS, ipv6Zero)
	body := netlink.PutAttr(plat.routeMessage(other, false), unix.RTA_PREFSRC, netlink.AddressBytes(route.Prefsrc))
	if decoded, ok := plat.decodeRoute(netlink.Message{Kind: unix.RTM_NEWROUTE, Data: body}); !ok || decoded != other {
		t.Errorf("a learned route another writer gave a preferred source reads back as %v (%v), want %v", decoded, ok, other)
	}
}

// unsourcedPlatform is linux's platform with each of its route writes recorded
type unsourcedPlatform struct {
	*netlinkPlatform
	writes []string
	at     []netip.Prefix
}

func (p *unsourcedPlatform) record(verb string, route Route) {
	p.writes, p.at = append(p.writes, verb+" "+route.String()), append(p.at, route.Destination)
}

func (p *unsourcedPlatform) AddRoute(route Route) error {
	p.record("add", route)
	return p.netlinkPlatform.AddRoute(route)
}

func (p *unsourcedPlatform) DelRoute(route Route) error {
	p.record("delete", route)
	return p.netlinkPlatform.DelRoute(route)
}

func (p *unsourcedPlatform) replaceRoute(route Route) error {
	p.record("replace", route)
	return p.netlinkPlatform.replaceRoute(route)
}

// unsourcedShape is the host newUnsourcedHost builds: the mode's fallback, the addresses cap.table assigns the tun and
// the mesh's entries. dad leaves duplicate address detection on the tun, noNative6 leaves the uplink with no IPv6
// address and main with no IPv6 default, and sourced is cap.table's key.
type unsourcedShape struct {
	fallback  Fallback
	addresses []netip.Prefix
	entries   []mirrorEntry
	dad       bool
	noNative6 bool
	sourced   *Sourced
}

// unsourcedHost is a namespace holding the tun ranet3 runs on, an uplink and a LAN forward names, each a tun the test
// reads and writes, and the reconciler on the first in mode 2
type unsourcedHost struct {
	mesh, uplink, lan int
	conn              *nlConn
	index             map[string]uint32
	plat              *unsourcedPlatform
	reconciler        *Reconciler
	routes            *netstack.RouteTable
	sent              int
	others            []netip.Addr
	// ran says a row ran the reconciler's loop, which withdraws and closes the platform as it ends, so the cleanup does neither
	ran bool
}

func newUnsourcedHost(t *testing.T, shape unsourcedShape) *unsourcedHost {
	t.Helper()
	if os.Getuid() != 0 {
		t.Skip("the real netlink path needs root on linux")
	}
	netnstest.EnterEmpty(t)
	setting := func(name, value string) {
		t.Helper()
		if err := os.WriteFile("/proc/sys/net/ipv6/conf/"+name, []byte(value), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	setting("all/accept_dad", "0")
	setting("default/accept_dad", "0")
	setting("all/forwarding", "1")
	h := &unsourcedHost{index: map[string]uint32{}}
	for _, link := range []struct {
		name string
		fd   *int
	}{{unsourcedMesh, &h.mesh}, {unsourcedUplink, &h.uplink}, {unsourcedLAN, &h.lan}} {
		*link.fd = takenTUN(t, link.name)
		if err := unix.SetNonblock(*link.fd, true); err != nil {
			t.Fatal(err)
		}
	}
	conn, err := dialNetlink()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	h.conn = conn
	for _, name := range []string{unsourcedMesh, unsourcedUplink, unsourcedLAN} {
		link, err := conn.link(0, name)
		if err != nil {
			t.Fatal(err)
		}
		h.index[name] = link.index
	}
	if shape.dad {
		// a tun takes no part in duplicate address detection while it does not resolve its neighbors
		body := make([]byte, unix.SizeofIfInfomsg)
		binary.NativeEndian.PutUint32(body[4:], h.index[unsourcedMesh])
		binary.NativeEndian.PutUint32(body[12:], unix.IFF_NOARP)
		if _, err := conn.execute(unix.RTM_NEWLINK, unix.NLM_F_ACK, body); err != nil {
			t.Fatal(err)
		}
		setting(unsourcedMesh+"/accept_dad", "1")
		setting(unsourcedMesh+"/dad_transmits", "2")
	}
	uplink6, lan6 := []netip.Prefix{unsourcedUp6}, []netip.Prefix{unsourcedLAN6}
	default6 := DefaultRoute{Interface: unsourcedUplink}
	if shape.noNative6 {
		uplink6, default6 = nil, DefaultRoute{}
	}
	for _, name := range []string{unsourcedMesh, unsourcedUplink, unsourcedLAN} {
		setLinkFlags(t, conn, h.index[name], unix.IFF_UP)
	}
	for link, addresses := range map[string][]netip.Prefix{unsourcedUplink: append([]netip.Prefix{unsourcedUp4}, uplink6...), unsourcedLAN: append([]netip.Prefix{unsourcedLAN4}, lan6...)} {
		for _, address := range addresses {
			writeBatchAddress(t, conn, h.index[link], address)
			if address.Addr().Is6() {
				h.others = append(h.others, address.Addr())
			}
		}
	}
	writeBatchRoute(t, conn, unix.RT_TABLE_MAIN, ipv4Zero, batchHop{index: h.index[unsourcedUplink]})
	if !shape.noNative6 {
		writeBatchRoute(t, conn, unix.RT_TABLE_MAIN, ipv6Zero, batchHop{index: h.index[unsourcedUplink]})
	}
	network := NetworkState{
		IPv4: NetworkFamily{Default: DefaultRoute{Interface: unsourcedUplink}, Links: []Link{{Name: Loopback}, {Name: unsourcedLAN, Prefixes: []netip.Prefix{unsourcedLAN4}}, {Name: unsourcedUplink, Prefixes: []netip.Prefix{unsourcedUp4}}}},
		IPv6: NetworkFamily{Default: default6, Links: []Link{{Name: Loopback}, {Name: unsourcedLAN, Prefixes: lan6}, {Name: unsourcedUplink, Prefixes: uplink6}}},
	}
	tbl, rt := platformFor(unsourcedMesh)
	tbl.Addresses, tbl.Sourced = prefixes(shape.addresses...), shape.sourced
	tbl = tbl.WithMode(&ExitMode{Forward: []string{unsourcedLAN}, Fallback: shape.fallback}).Normalized()
	rt.Overlay = []schema.Prefix{schema.MustPrefix("192.0.2.0/24"), schema.PrefixFrom(unsourcedS)}
	rt.Sessions = func() int { return 1 }
	rt.Network = func() NetworkState { return network }
	opened, err := newPlatform(tbl, rt)
	if err != nil {
		t.Fatalf("open the netlink platform: %v", err)
	}
	h.plat = &unsourcedPlatform{netlinkPlatform: opened.(*netlinkPlatform)}
	h.routes = netstack.NewRouteTable()
	for _, address := range shape.addresses {
		h.routes.Set(netip.Prefix{}, address, netstack.Assigned)
	}
	h.routes.Set(netip.Prefix{}, ipv4Zero, unsourcedExit)
	for _, entry := range shape.entries {
		value := entry.value
		if value == nil {
			value = unsourcedExit
		}
		h.routes.Set(entry.source, entry.destination, value)
	}
	h.reconciler = newReconciler(tbl, rt, tbl.Assigned(nil), h.routes, h.plat)
	t.Cleanup(func() {
		if !h.ran {
			_ = h.reconciler.withdraw(nil)
			_ = opened.Close()
		}
	})
	return h
}

// run is the reconciler's loop, on the calling goroutine
func (h *unsourcedHost) run(ctx context.Context) error {
	h.ran = true
	return h.reconciler.Run(ctx)
}

// settle runs a pass, waits until a socket can bind each address the host should hold, which it cannot while the
// address is tentative, and runs the pass the address's notification wakes
func (h *unsourcedHost) settle(t *testing.T, step string) {
	t.Helper()
	pass(t, h.reconciler, step, false)
	for _, address := range h.reconciler.addresses {
		if address.Addr().Is6() {
			waitFor(t, func() bool { return bindable(t, address.Addr()) })
		}
	}
	for _, address := range h.others {
		waitFor(t, func() bool { return bindable(t, address) })
	}
	pass(t, h.reconciler, step+", the pass after", false)
}

// reload settles the host on cap.table with addresses
func (h *unsourcedHost) reload(t *testing.T, step string, addresses ...netip.Prefix) {
	t.Helper()
	reassign(t, h.reconciler, addresses...)
	h.settle(t, step)
}

// held is each route the kernel holds for the reconciler
func (h *unsourcedHost) held(t *testing.T) []Route {
	t.Helper()
	held, err := h.plat.Routes()
	if err != nil {
		t.Fatal(err)
	}
	return held
}

// unsourced is the route from ::/128 at ::/0 the kernel holds for the reconciler
func (h *unsourcedHost) unsourced(t *testing.T) (Route, bool) {
	t.Helper()
	held := h.held(t)
	at := slices.IndexFunc(held, isUnsourcedDefault)
	if at < 0 {
		return Route{}, false
	}
	return held[at], true
}

// bindable reports address one a datagram socket can bind
func bindable(t *testing.T, address netip.Addr) bool {
	t.Helper()
	fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	return unix.Bind(fd, &unix.SockaddrInet6{Addr: address.As16()}) == nil
}

// next is the payload of the datagram sent next, which no other carries
func (h *unsourcedHost) next() []byte {
	h.sent++
	return fmt.Appendf(nil, "probe %d;", h.sent)
}

// datagram sends one datagram to target from a socket bound to bind, or to none where bind is invalid, and answers
// where it came out, from which source, and the send's error
func (h *unsourcedHost) datagram(t *testing.T, bind, target netip.Addr) (string, netip.Addr, error) {
	t.Helper()
	fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if bind.IsValid() {
		if err := unix.Bind(fd, &unix.SockaddrInet6{Addr: bind.As16()}); err != nil {
			t.Fatalf("bind to %s: %v", bind, err)
		}
	}
	payload := h.next()
	sendErr := unix.Sendto(fd, payload, 0, &unix.SockaddrInet6{Port: sendPort, Addr: target.As16()})
	out, from := h.cameOut(t, func(packet []byte) bool { return bytes.HasSuffix(packet, payload) && packetTo(packet) == target })
	return out, from, sendErr
}

// forwarded writes one datagram from source to target into the LAN and answers where it came out
func (h *unsourcedHost) forwarded(t *testing.T, source, target netip.Addr) string {
	t.Helper()
	payload := h.next()
	writeDatagram(t, h.lan, source, target, 64, payload)
	out, _ := h.cameOut(t, func(packet []byte) bool { return bytes.HasSuffix(packet, payload) && packetTo(packet) == target })
	return out
}

// writeDatagram writes one datagram from source to target with hops left into the link at fd
func writeDatagram(t *testing.T, fd int, source, target netip.Addr, hops byte, payload []byte) {
	t.Helper()
	segment := make([]byte, 8, 8+len(payload))
	binary.BigEndian.PutUint16(segment, 40000)
	binary.BigEndian.PutUint16(segment[2:], sendPort)
	segment = append(segment, payload...)
	binary.BigEndian.PutUint16(segment[4:], uint16(len(segment)))
	packet := make([]byte, 40, 40+len(segment))
	packet[0], packet[6], packet[7] = 0x60, unix.IPPROTO_UDP, hops
	binary.BigEndian.PutUint16(packet[4:], uint16(len(segment)))
	s, d := source.As16(), target.As16()
	copy(packet[8:], s[:])
	copy(packet[24:], d[:])
	packet = append(packet, segment...)
	completeOwnChecksum(packet)
	if _, err := unix.Write(fd, packet); err != nil {
		t.Fatal(err)
	}
}

func packetFrom(packet []byte) netip.Addr { return netip.AddrFrom16([16]byte(packet[8:24])) }
func packetTo(packet []byte) netip.Addr   { return netip.AddrFrom16([16]byte(packet[24:40])) }

// cameOut names the links of the tun and the uplink a packet match takes comes out of, and the source it carries
func (h *unsourcedHost) cameOut(t *testing.T, match func([]byte) bool) (string, netip.Addr) {
	t.Helper()
	var from netip.Addr
	seen := map[int]bool{}
	buf := make([]byte, 65536)
	for end := time.Now().Add(sendWait); ; {
		left := time.Until(end)
		if left <= 0 || len(seen) == 2 {
			break
		}
		fds := []unix.PollFd{{Fd: int32(h.mesh), Events: unix.POLLIN}, {Fd: int32(h.uplink), Events: unix.POLLIN}}
		if n, err := unix.Poll(fds, int(left.Milliseconds())+1); err != nil || n == 0 {
			continue
		}
		for _, ready := range fds {
			if ready.Revents&unix.POLLIN == 0 {
				continue
			}
			n, err := unix.Read(int(ready.Fd), buf)
			if err != nil || n < 40 || buf[0]>>4 != 6 || seen[int(ready.Fd)] || !match(buf[:n]) {
				continue
			}
			seen[int(ready.Fd)], from = true, packetFrom(buf[:n])
			end = time.Now().Add(sendSilence)
		}
	}
	switch {
	case len(seen) == 2:
		return outBoth, from
	case seen[h.mesh]:
		return outTun, from
	case seen[h.uplink]:
		return outUplink, from
	}
	return outNeither, from
}

// askKernel logs ip -6 route get's answer for args, and returns it
func askKernel(t *testing.T, step string, args ...string) string {
	t.Helper()
	path, err := exec.LookPath("ip")
	if err != nil {
		t.Logf("%s: no ip to ask", step)
		return ""
	}
	out, err := exec.Command(path, append([]string{"-6", "route", "get"}, args...)...).CombinedOutput()
	t.Logf("%s: ip -6 route get %s: %s (%v)", step, strings.Join(args, " "), strings.TrimSpace(string(out)), err)
	return string(out)
}

// On a host whose uplink holds an IPv6 address and default of its own, mode 2 carries a send with no source yet into
// the tun from the tun's address in a learned ::/0 default's source: an unbound datagram, an unbound connect and the
// time exceeded the host sends of its own, under either fallback, past another source's default and past an owned
// address outside the source that RFC 6724 would pick. A LAN host inside the source is forwarded into the tun, one
// outside it as the fallback gives, and a socket bound to the uplink's address leaves by the uplink under "uplink".
func TestModeTwoCarriesSendWithNoSourcePastDualStackUplink(t *testing.T) {
	outside := prefix("3fff:400::1/128")
	fromS := mirrorEntry{source: unsourcedS, destination: ipv6Zero}
	for _, test := range []struct {
		name      string
		addresses []netip.Prefix
		entries   []mirrorEntry
		target    netip.Addr
	}{
		{"::/0 from S", []netip.Prefix{unsourcedTun4, unsourcedTun6}, []mirrorEntry{fromS}, beyond},
		{"::/0 from S and from another", []netip.Prefix{unsourcedTun4, unsourcedTun6}, []mirrorEntry{fromS, {source: prefix("3fff:500::/48"), destination: ipv6Zero, value: exitOther}}, beyond},
		{"::/0 from S past an owned address outside it", []netip.Prefix{unsourcedTun4, unsourcedTun6, outside}, []mirrorEntry{fromS}, addr("3fff:e00::10")},
	} {
		for _, fallback := range []Fallback{FallbackUplink, FallbackNone} {
			t.Run(test.name+"/"+string(fallback), func(t *testing.T) {
				h := newUnsourcedHost(t, unsourcedShape{fallback: fallback, addresses: test.addresses, entries: test.entries})
				h.settle(t, "the first pass")
				if route, ok := h.unsourced(t); !ok || route.Prefsrc != unsourcedTun6.Addr() {
					t.Errorf("the kernel holds %v (%v) from ::/128, want it preferring %s", route, ok, unsourcedTun6.Addr())
				}
				for _, entry := range test.entries {
					if want := learnedRoute(entry.source, entry.destination); !slices.Contains(h.held(t), want) {
						t.Errorf("the kernel lacks %s, holding %v", want, h.held(t))
					}
				}
				out, from, err := h.datagram(t, netip.Addr{}, test.target)
				if out != outTun || from != unsourcedTun6.Addr() || err != nil {
					t.Errorf("an unbound datagram to %s came out of %s from %s (%v), want the tun from %s", test.target, out, from, err, unsourcedTun6.Addr())
				} else if peer, verdict, _ := h.routes.Resolve(from, test.target); peer != unsourcedExit || verdict != netstack.RoutePeer {
					t.Errorf("the mesh hands the datagram to %v (%v), want the exit", peer, verdict)
				}
				sock, err := unix.Socket(unix.AF_INET6, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
				if err != nil {
					t.Fatal(err)
				}
				if err := unix.Connect(sock, &unix.SockaddrInet6{Port: sendPort, Addr: test.target.As16()}); err != nil && !errors.Is(err, unix.EINPROGRESS) {
					t.Errorf("an unbound connect to %s: %v", test.target, err)
				}
				if out, from := h.cameOut(t, func(packet []byte) bool { return packet[6] == unix.IPPROTO_TCP && packetTo(packet) == test.target }); out != outTun || from != unsourcedTun6.Addr() {
					t.Errorf("an unbound connect to %s came out of %s from %s, want the tun from %s", test.target, out, from, unsourcedTun6.Addr())
				}
				_ = unix.Close(sock)

				lanHost := addr("2001:db8:300::20")
				if out := h.forwarded(t, insideS, test.target); out != outTun {
					t.Errorf("a LAN host inside the source came out of %s, want the tun", out)
				}
				want := map[Fallback]string{FallbackUplink: outUplink, FallbackNone: outNeither}[fallback]
				if out := h.forwarded(t, lanHost, test.target); out != want {
					t.Errorf("a LAN host outside the source came out of %s, want %s", out, want)
				}
				if fallback == FallbackUplink {
					if out, _, err := h.datagram(t, unsourcedUp6.Addr(), test.target); out != outUplink {
						t.Errorf("a datagram bound to the uplink's address came out of %s (%v), want the uplink", out, err)
					}
				}
			})
		}
	}
	t.Run("the host's time exceeded", func(t *testing.T) {
		h := newUnsourcedHost(t, unsourcedShape{fallback: FallbackNone, addresses: []netip.Prefix{unsourcedTun4, unsourcedTun6}, entries: []mirrorEntry{fromS}})
		h.settle(t, "the first pass")
		writeDatagram(t, h.uplink, beyond, addr("2001:db8:300::20"), 1, h.next())
		if out, from := h.cameOut(t, func(packet []byte) bool {
			return packet[6] == unix.IPPROTO_ICMPV6 && packetTo(packet) == beyond && len(packet) > 40 && packet[40] == 3
		}); out != outTun || from != unsourcedTun6.Addr() {
			t.Errorf("the time exceeded came out of %s from %s, want the tun from %s", out, from, unsourcedTun6.Addr())
		}
	})
}

// At a counted destination other than ::/0 a learned route from ::/2 stands though the tun holds an address outside it,
// and an unbound send that takes that address enters the tun with it, none of the flow by the uplink. The switch does
// not count the route. The mesh, whose route does not hold the source, refuses the packet
// (TestLeafHandsExitOnlyReadsItsDefaultsSourceHolds). A send bound inside the source and a LAN host inside it enter the
// tun by the route.
func TestUnboundSendAtSplitDefaultStaysInsideTheTun(t *testing.T) {
	outside, target := prefix("fd00::1/128"), addr("fc00:5::5")
	entry := mirrorEntry{source: prefix("::/2"), destination: prefix("fc00::/7")}
	for _, fallback := range []Fallback{FallbackNone, FallbackUplink} {
		t.Run(string(fallback), func(t *testing.T) {
			h := newUnsourcedHost(t, unsourcedShape{fallback: fallback, addresses: []netip.Prefix{unsourcedTun4, unsourcedTun6, outside}, entries: []mirrorEntry{entry}})
			h.settle(t, "the first pass")
			if want := learnedRoute(entry.source, entry.destination); !slices.Contains(h.held(t), want) {
				t.Fatalf("the kernel lacks %s, holding %v", want, h.held(t))
			}
			if got := askKernel(t, "an unbound send", target.String()); got != "" && (!strings.Contains(got, "dev "+unsourcedMesh) || !strings.Contains(got, "src "+outside.Addr().String())) {
				t.Errorf("the kernel answers %q, want the tun from %s", got, outside.Addr())
			}
			out, from, err := h.datagram(t, netip.Addr{}, target)
			if out != outTun || from != outside.Addr() || err != nil {
				t.Errorf("an unbound datagram came out of %s from %s (%v), want the tun from %s", out, from, err, outside.Addr())
			}
			if peer, verdict, _ := h.routes.Resolve(from, target); verdict == netstack.RoutePeer {
				t.Errorf("the mesh hands a read from %s to %v", from, peer)
			}
			if out, _, err := h.datagram(t, unsourcedTun6.Addr(), target); out != outTun {
				t.Errorf("a datagram bound inside the source came out of %s (%v), want the tun", out, err)
			}
			if out := h.forwarded(t, insideS, target); out != outTun {
				t.Errorf("a LAN host inside the source came out of %s, want the tun", out)
			}
			if fallback == FallbackNone {
				wantSwitch(t, h.reconciler, "the pass after", FallbackPassing, noteSources)
			}
		})
	}
}

// Reloads that put an address outside the source on the tun and take it off write nothing at a counted destination
// other than ::/0, whose route stays listed and still answers beyond a longer destination inside it
func TestNoPassWritesAtSplitDefaultForTunAddress(t *testing.T) {
	entry, longer := mirrorEntry{source: prefix("::/2"), destination: half}, mirrorEntry{destination: prefix("2001:db8:1::/48")}
	h := newUnsourcedHost(t, unsourcedShape{fallback: FallbackUplink, addresses: []netip.Prefix{unsourcedTun4, unsourcedTun6}, entries: []mirrorEntry{entry, longer}})
	h.settle(t, "the first pass")
	route, target := learnedRoute(entry.source, entry.destination), addr("2001:db8:2::1")
	for _, step := range []struct {
		name      string
		addresses []netip.Prefix
	}{
		{"the address outside added", []netip.Prefix{unsourcedTun4, unsourcedTun6, prefix("fd00::1/128")}},
		{"the address outside taken off", []netip.Prefix{unsourcedTun4, unsourcedTun6}},
	} {
		h.plat.writes, h.plat.at = nil, nil
		h.reload(t, step.name, step.addresses...)
		if slices.Contains(h.plat.at, half) {
			t.Errorf("%s: the passes wrote at %s: %v", step.name, half, h.plat.writes)
		}
		if !slices.Contains(h.held(t), route) {
			t.Errorf("%s: the kernel lacks %s", step.name, route)
		}
		if got := askKernel(t, step.name, target.String(), "from", unsourcedTun6.Addr().String()); got != "" && !strings.Contains(got, "dev "+unsourcedMesh) {
			t.Errorf("%s: the kernel answers %q, want the tun", step.name, got)
		}
		if out := h.forwarded(t, insideS, target); out != outTun {
			t.Errorf("%s: a LAN host inside the source came out of %s, want the tun", step.name, out)
		}
	}
}

// A learned ::/0 from ::/2 is left out while the tun holds an address outside ::/2, so a send bound inside the source
// and a LAN host inside it go where the fallback sends them: by the uplink, or nowhere under "none". The route is back
// once the address is gone, and both enter the tun again.
func TestLeftOutDefaultSendsItsSourcesWhereTheFallbackDoes(t *testing.T) {
	source := prefix("::/2")
	for _, fallback := range []Fallback{FallbackUplink, FallbackNone} {
		t.Run(string(fallback), func(t *testing.T) {
			said := logged(t)
			h := newUnsourcedHost(t, unsourcedShape{fallback: fallback, addresses: []netip.Prefix{unsourcedTun4, unsourcedTun6}, entries: []mirrorEntry{{source: source, destination: ipv6Zero}}})
			h.settle(t, "the first pass")
			off := map[Fallback]string{FallbackUplink: outUplink, FallbackNone: outNeither}[fallback]
			for _, step := range []struct {
				name      string
				addresses []netip.Prefix
				want      string
			}{
				{"every address inside", []netip.Prefix{unsourcedTun4, unsourcedTun6}, outTun},
				{"one outside", []netip.Prefix{unsourcedTun4, unsourcedTun6, prefix("fd00::1/128")}, off},
				{"every address inside again", []netip.Prefix{unsourcedTun4, unsourcedTun6}, outTun},
			} {
				h.reload(t, step.name, step.addresses...)
				if got := slices.Contains(h.held(t), learnedRoute(source, ipv6Zero)); got != (step.want == outTun) {
					t.Errorf("%s: the kernel holds the default from %s %v", step.name, source, got)
				}
				if out, _, err := h.datagram(t, unsourcedTun6.Addr(), beyond); out != step.want {
					t.Errorf("%s: a datagram bound inside the source came out of %s (%v), want %s", step.name, out, err, step.want)
				}
				if out := h.forwarded(t, insideS, beyond); out != step.want {
					t.Errorf("%s: a LAN host inside the source came out of %s, want %s", step.name, out, step.want)
				}
				if out, from, _ := h.datagram(t, netip.Addr{}, beyond); out != step.want || step.want == outTun && from != unsourcedTun6.Addr() {
					t.Errorf("%s: an unbound datagram came out of %s from %s", step.name, out, from)
				}
			}
			if !strings.Contains(said.String(), leftOutLine) {
				t.Errorf("no pass warned of the default left out:\n%s", said)
			}
		})
	}
}

// The kernel either drops the route whose preferred address leaves the tun or lists it without one, and the passes after
// put the address back on and the route back with it. A reload assigning a lower address moves the route in place. No
// pass fails for an address it has just assigned.
func TestUnsourcedDefaultKeepsItsPreferredSourceOnLinux(t *testing.T) {
	lower := prefix("3fff:100:0:10::/128")
	h := newUnsourcedHost(t, unsourcedShape{fallback: FallbackUplink, addresses: []netip.Prefix{unsourcedTun4, unsourcedTun6}, entries: []mirrorEntry{{source: unsourcedS, destination: ipv6Zero}}})
	prefers := func(step string, want netip.Addr) {
		t.Helper()
		if route, ok := h.unsourced(t); !ok || route.Prefsrc != want {
			t.Errorf("%s: the kernel holds %v (%v) from ::/128, want it preferring %s", step, route, ok, want)
		}
	}
	h.settle(t, "the first pass")
	prefers("the first pass", unsourcedTun6.Addr())
	if _, err := h.conn.execute(unix.RTM_DELADDR, unix.NLM_F_ACK, h.plat.addrMessage(unsourcedTun6)); err != nil {
		t.Fatal(err)
	}
	switch route, ok := h.unsourced(t); {
	case ok && route.Prefsrc == unsourcedTun6.Addr():
		t.Errorf("with the address gone the route still prefers it: %v", route)
	case ok:
		t.Logf("with the address gone the kernel lists %v", route)
	default:
		t.Log("with the address gone the kernel lists no route from ::/128")
	}
	h.settle(t, "the address put back")
	prefers("the address put back", unsourcedTun6.Addr())
	h.plat.writes = nil
	h.reload(t, "a lower address assigned", unsourcedTun4, unsourcedTun6, lower)
	prefers("a lower address assigned", lower.Addr())
	if want := []string{"replace " + unsourcedDefault(lower.Addr()).String()}; !slices.Equal(h.plat.writes, want) {
		t.Errorf("the reload wrote %v, want %v", h.plat.writes, want)
	}
	if err := h.plat.DelRoute(unsourcedDefault(lower.Addr())); err != nil {
		t.Fatal(err)
	}
	if err := h.plat.replaceRoute(unsourcedDefault(unsourcedTun6.Addr())); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a replace with the route gone returns %v, want %v", err, fs.ErrNotExist)
	}
	if route, ok := h.unsourced(t); ok {
		t.Errorf("the replace with the route gone created %v", route)
	}
}

// A router past the tun whose next link is narrower answers a TCP connection from a socket bound to no address with Packet
// Too Big, and the connection then sends segments that fit and delivers all of its data
func TestUnboundTCPFitsNarrowerPathOnLinux(t *testing.T) {
	const (
		narrow, size = 1280, 6000
		segmentSize  = 1340
		syn, ack     = 0x02, 0x10
	)
	h := newUnsourcedHost(t, unsourcedShape{fallback: FallbackUplink, addresses: []netip.Prefix{unsourcedTun4, unsourcedTun6}, entries: []mirrorEntry{{source: unsourcedS, destination: ipv6Zero}}})
	h.settle(t, "the first pass")
	fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_STREAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if err := unix.Connect(fd, &unix.SockaddrInet6{Port: sendPort, Addr: beyond.As16()}); !errors.Is(err, unix.EINPROGRESS) {
		t.Fatalf("connect: %v", err)
	}
	// answer writes body back into the tun as packet's far side, checksummed at field
	answer := func(packet []byte, protocol byte, body []byte, field int) {
		t.Helper()
		reply := make([]byte, 40, 40+len(body))
		reply[0], reply[6], reply[7] = 0x60, protocol, 64
		binary.BigEndian.PutUint16(reply[4:], uint16(len(body)))
		copy(reply[8:], packet[24:40])
		copy(reply[24:], packet[8:24])
		reply = append(reply, body...)
		binary.BigEndian.PutUint16(reply[40+field:], ^ownSum(reply))
		if _, err := unix.Write(h.mesh, reply); err != nil {
			t.Fatal(err)
		}
	}
	var next uint32
	refused, received, written := 0, 0, false
	buf := make([]byte, 65536)
	for end := time.Now().Add(waitBudget); received < size && time.Now().Before(end); {
		fds := []unix.PollFd{{Fd: int32(h.mesh), Events: unix.POLLIN}}
		if n, err := unix.Poll(fds, int(sendSilence.Milliseconds())); err != nil || n == 0 {
			continue
		}
		n, err := unix.Read(h.mesh, buf)
		if err != nil || n < 60 || buf[0]>>4 != 6 || buf[6] != unix.IPPROTO_TCP || packetTo(buf[:n]) != beyond {
			continue
		}
		packet := buf[:n]
		if from := packetFrom(packet); from != unsourcedTun6.Addr() {
			t.Fatalf("the connection sends from %s, want %s", from, unsourcedTun6.Addr())
		}
		if n > narrow {
			refused++
			tooBig := make([]byte, 8, narrow-40)
			tooBig[0] = 2
			binary.BigEndian.PutUint32(tooBig[4:], narrow)
			answer(packet, unix.IPPROTO_ICMPV6, append(tooBig, packet[:narrow-48]...), 2)
			continue
		}
		segment := packet[40:]
		sequence, data := binary.BigEndian.Uint32(segment[4:]), segment[int(segment[12]>>4)*4:]
		reply := make([]byte, 20, 24)
		copy(reply, segment[2:4])
		copy(reply[2:], segment[:2])
		binary.BigEndian.PutUint32(reply[4:], 1)
		reply[12], reply[13] = 5<<4, ack
		binary.BigEndian.PutUint16(reply[14:], 65535)
		if segment[13]&syn != 0 {
			next = sequence + 1
			binary.BigEndian.PutUint32(reply[4:], 0)
			reply[12], reply[13] = 6<<4, syn|ack
			reply = append(reply, 2, 4, segmentSize>>8, segmentSize&0xff)
		} else if sequence == next {
			next += uint32(len(data))
			received += len(data)
		}
		binary.BigEndian.PutUint32(reply[8:], next)
		answer(packet, unix.IPPROTO_TCP, reply, 16)
		if !written {
			written = true
			if n, err := unix.Write(fd, make([]byte, size)); n != size || err != nil {
				t.Fatalf("the connection took %d of %d bytes: %v", n, size, err)
			}
		}
	}
	if refused == 0 || received != size {
		t.Errorf("with %d packets answered Packet Too Big %d of %d bytes arrived", refused, received, size)
	}
}

// keyedKernel is sourcingKernel under a sourced key whose own policy always stands. After the pass that restores a refused
// reload the next one waits at its first step until held closes.
type keyedKernel struct {
	*sourcingKernel
	restored bool
	held     chan struct{}
}

func (*keyedKernel) SourcedRoutes(schema.TableID) ([]Route, int, error) { return nil, 0, nil }
func (*keyedKernel) SourcedRules() ([]DumpedRule, error)                { return nil, nil }
func (*keyedKernel) preflightSourcedOccupancy(Table, string) error      { return nil }
func (*keyedKernel) retireSourced(*Reconciler, []Route, bool) error     { return nil }
func (*keyedKernel) mirrorSourced(*Reconciler, []Route) error           { return nil }
func (*keyedKernel) armSourced(*Reconciler, []Route) error              { return nil }
func (*keyedKernel) releaseSourcedGuards(*Reconciler) error             { return nil }
func (*keyedKernel) retireSourcedStanding(*Reconciler) (bool, error)    { return false, nil }
func (*keyedKernel) withdrawSourcedAdmission(*Reconciler) (bool, error) { return true, nil }
func (k *keyedKernel) sourcedObserved(r *Reconciler, _ []Route) (SourcedStatus, error) {
	k.restored = r.trigger == "reload restore"
	return SourcedStatus{State: "active"}, nil
}

func (k *keyedKernel) standSourced(*Reconciler, passNetwork) error {
	if k.restored {
		<-k.held
	}
	return nil
}

// A sourced reload that fails once it took the address the route from ::/128 prefers off the tun is restored, the sourced
// state untouched. The pass that assigns the address anew writes the route without it, and the next one with it.
func TestRefusedSourcedReloadRestoresBesideUnsourcedDefault(t *testing.T) {
	first, second, refused := prefix("3fff::1/128"), prefix("3fff::2/128"), prefix("3fff::9/128")
	for _, test := range []struct {
		name          string
		before, after []netip.Prefix
		restored      []Route
		state         FallbackState
		note          string
	}{
		{"its only address swapped for another", []netip.Prefix{first}, []netip.Prefix{second}, nil, FallbackHolding, noteSources},
		{"the first of two taken off", []netip.Prefix{first, second}, []netip.Prefix{second}, []Route{unsourcedDefault(second.Addr())}, FallbackPassing, noteNo4},
	} {
		t.Run(test.name, func(t *testing.T) {
			tbl := switchedTable()
			tbl.Sourced = &Sourced{To: prefixes(prefix("2001:db8:80::/48"))}
			reconciler, table, kernel := sourcingHarness(t, tbl, append([]netip.Prefix{ownedAddresses[0]}, test.before...)...)
			kernel.addressNotes = true
			kernel.failAssign[refused] = unix.EIO
			keyed := &keyedKernel{sourcingKernel: kernel, held: make(chan struct{})}
			reconciler.use(keyed)
			table.Set(sourceS, ipv6Zero, learned)
			ctx, cancel := context.WithCancel(context.Background())
			ended := make(chan error, 1)
			go func() { ended <- reconciler.Run(ctx) }()
			defer func() { cancel(); <-ended }()
			next := sync.OnceFunc(func() { close(keyed.held) })
			defer next()
			prefers := func(address netip.Addr) func() bool {
				return func() bool {
					exit := reconciler.Stats().Exit
					return slices.Equal(kernel.unsourced(), []Route{unsourcedDefault(address)}) && exit != nil && exit.Fallback != nil && exit.Fallback.State == FallbackPassing
				}
			}
			waitFor(t, prefers(first.Addr()))
			reload := reconciler.Table()
			reload.Addresses = prefixes(append([]netip.Prefix{ownedAddresses[0], refused}, test.after...)...)
			err := reconciler.setTable(reload, exitPassOverlay, nil)
			if !errors.Is(err, unix.EIO) || strings.Contains(err.Error(), "could not be restored") {
				t.Errorf("the reload returned %v, want the refused address alone", err)
			}
			if status, _ := reconciler.SourcedStatus(); status.State != "active" {
				t.Errorf("after the reload the sourced state is %q: %s", status.State, status.Error)
			}
			wantSwitch(t, reconciler, "the pass that restores", test.state, test.note)
			if got := kernel.unsourced(); !slices.Equal(got, test.restored) {
				t.Errorf("the pass that restores holds %v from ::/128, want %v", got, test.restored)
			}
			next()
			waitFor(t, prefers(first.Addr()))
			wantSwitch(t, reconciler, "the pass after", FallbackPassing, noteNo4)
			if status, _ := reconciler.SourcedStatus(); status.State != "active" || reconciler.Stats().Err != "" {
				t.Errorf("after the next pass the sourced state is %q and the pass says %q", status.State, reconciler.Stats().Err)
			}
		})
	}
}

// unsafeKernel is keyedKernel whose sourced part never lets the rest of a withdrawal follow, as behind another program's rule
type unsafeKernel struct {
	*keyedKernel
	err error
}

func (k unsafeKernel) withdrawSourcedAdmission(*Reconciler) (bool, error) { return false, k.err }

// A stop that a sourced failure ends ahead of the kill switch deletes none. The log names a switch still there, or one it
// could not list, also where the reconciler was disabled before or its table asks for no switch. After a failure of the mesh
// the answer of a disable behind that stop names it too, on one line with the sourced failure. With none there, or once a pass
// has deleted it, the log names none and the answer gives the failure alone.
func TestStopNamesTheSwitchASourcedFailureLeaves(t *testing.T) {
	const (
		stopping = "kernel: this node is stopping after a failure: "
		where    = "nftables table inet ranet3 chains fallback, output and routed"
		stands   = stopping + "its kill switch still stands, " + where + ", and the withdrawal failed: "
	)
	foreign, unlisted := errors.New("another program's rule stands ahead"), errors.New("no buffer space available")
	toUplink := func(r *Reconciler, _ *sourcingKernel) {
		r.table = r.table.WithMode(&ExitMode{Fallback: FallbackUplink})
	}
	disabled := func(r *Reconciler, _ *sourcingKernel) {
		_ = r.SetEnabled(context.Background(), false)
		_ = r.withdraw(errStopped)
	}
	for name, c := range map[string]struct {
		cause error
		// before runs between the pass that wrote the switch and the stop
		before func(*Reconciler, *sourcingKernel)
		// answer is the disable's, empty for none, and line the stop's one warning of the switch, empty for none
		answer, line string
	}{
		"a switch there": {cause: ErrMeshFailed, answer: stands + foreign.Error(), line: leftLine},
		"a listing that fails": {cause: ErrMeshFailed, before: func(_ *Reconciler, kernel *sourcingKernel) { kernel.failListing = unlisted },
			answer: stopping + "its kill switch may still stand, " + where + ", which could not be listed: " + unlisted.Error() + ", and the withdrawal failed: " + foreign.Error(), line: unlistedLine},
		"no switch there":                 {cause: ErrMeshFailed, before: func(_ *Reconciler, kernel *sourcingKernel) { kernel.fallback = nil }, answer: stopping + foreign.Error()},
		"disabled before":                 {cause: ErrMeshFailed, before: disabled, answer: stands + foreign.Error(), line: leftLine},
		"a table that asks for no switch": {cause: ErrMeshFailed, before: toUplink, answer: stands + foreign.Error(), line: leftLine},
		// the listing fails so that a look at the switch would show
		"a switch a pass deleted": {cause: ErrMeshFailed, before: func(r *Reconciler, kernel *sourcingKernel) {
			toUplink(r, kernel)
			_ = r.reconcile()
			kernel.failListing = unlisted
		}, answer: stopping + foreign.Error()},
		"a removed key's cleanup": {cause: ErrMeshFailed, before: func(r *Reconciler, _ *sourcingKernel) { r.sourcedCleanup, r.table.Sourced = r.table.Sourced, nil },
			answer: stands + "sourced withdrawal is unavailable on this platform", line: leftLine},
		"a plain stop":                       {cause: context.Canceled, line: behindLine},
		"a plain stop, a listing that fails": {cause: context.Canceled, before: func(_ *Reconciler, kernel *sourcingKernel) { kernel.failListing = unlisted }, line: unlistedBehindLine},
		"a plain stop, no switch there":      {cause: context.Canceled, before: func(_ *Reconciler, kernel *sourcingKernel) { kernel.fallback = nil }},
		"a plain stop, disabled before":      {cause: context.Canceled, before: disabled, line: behindLine},
	} {
		t.Run(name, func(t *testing.T) {
			tbl := switchedTable()
			tbl.Sourced = &Sourced{To: prefixes(prefix("2001:db8:80::/48"))}
			reconciler, _, kernel := sourcingHarness(t, tbl, ownedAddresses...)
			reconciler.use(unsafeKernel{&keyedKernel{sourcingKernel: kernel}, foreign})
			if err := reconciler.reconcile(); err != nil || kernel.fallback == nil {
				t.Fatalf("the pass returned %v and left the switch %+v, want one written", err, kernel.fallback)
			}
			if c.before != nil {
				c.before(reconciler, kernel)
			}
			deletes := kernel.fallbackDeletes
			said := logged(t)
			// under a context that has ended Run runs no pass, only its last withdrawal
			ctx, cancel := context.WithCancelCause(context.Background())
			cancel(c.cause)
			if err := reconciler.Run(ctx); err == nil {
				t.Error("the stop returned no error")
			}
			answer := ""
			if err := reconciler.SetEnabled(context.Background(), false); err != nil {
				answer = err.Error()
			}
			if answer != c.answer {
				t.Errorf("a disable behind the stop answered %q, want %q", answer, c.answer)
			}
			for _, each := range []string{leftLine, noneLine, ruledLine, unlistedLine, behindLine, unlistedBehindLine} {
				if n := strings.Count(said.String(), each); n != map[bool]int{true: 1}[each == c.line] {
					t.Errorf("the stop warned %q %d times, want the warning %q alone:\n%s", each, n, c.line, said)
				}
			}
			if kernel.fallbackDeletes != deletes {
				t.Errorf("the stop asked for %d deletes of the switch, want none", kernel.fallbackDeletes-deletes)
			}
		})
	}
}

// The withdrawal behind a disable or a down runs again until it succeeds, and the switch a sourced failure leaves, or one it
// could not list, is named once for all its runs. Behind a pass that ran in between the next one names it again.
func TestRetriedStopNamesTheSwitchASourcedFailureLeavesOnce(t *testing.T) {
	foreign := errors.New("another program's rule stands ahead")
	for name, c := range map[string]struct {
		unlisted error
		line     string
	}{
		"a switch there":       {line: behindLine},
		"a listing that fails": {unlisted: errors.New("no buffer space available"), line: unlistedBehindLine},
	} {
		t.Run(name, func(t *testing.T) {
			tbl := switchedTable()
			tbl.Sourced = &Sourced{To: prefixes(prefix("2001:db8:80::/48"))}
			reconciler, _, kernel := sourcingHarness(t, tbl, ownedAddresses...)
			reconciler.use(unsafeKernel{&keyedKernel{sourcingKernel: kernel}, foreign})
			said := logged(t)
			for stop := 1; stop <= 2; stop++ {
				kernel.failListing = nil
				if err := reconciler.reconcile(); err != nil {
					t.Fatal(err)
				}
				kernel.failListing = c.unlisted
				for range 3 {
					if err := reconciler.withdraw(errStopped); !errors.Is(err, foreign) {
						t.Fatalf("the withdrawal returned %v, want %v", err, foreign)
					}
				}
				if n := strings.Count(said.String(), c.line); n != stop {
					t.Errorf("behind stop %d, whose withdrawal ran 3 times, the switch was named %d times, want %d:\n%s", stop, n, stop, said)
				}
			}
		})
	}
}

// takenKernel is unsafeKernel beside a rule of another program's that answers every overlay lookup as an unreachable network,
// so a pass writes all it has to and then fails, as the first pass of a start it refuses does
type takenKernel struct{ unsafeKernel }

func (takenKernel) lookups(reads []RouteRead) ([]BatchAnswer, error) {
	return slices.Repeat([]BatchAnswer{refused(unix.ENETUNREACH)}, len(reads)), nil
}

// A refused start's stop that a sourced failure ends takes nothing: the rules of the refused pass stay, 5450 among them, with
// its routes, its addresses and the switch. Its one warning of the switch names the sourced failure and not the refused start,
// whose ways out would leave those rules standing.
func TestRefusedStartsStopThatASourcedFailureEndsTakesNothing(t *testing.T) {
	foreign := errors.New("another program's rule stands ahead")
	for name, c := range map[string]struct {
		unlisted error
		line     string
	}{
		"a switch there":       {line: behindLine},
		"a listing that fails": {unlisted: errors.New("no buffer space available"), line: unlistedBehindLine},
	} {
		t.Run(name, func(t *testing.T) {
			tbl := switchedTable()
			tbl.Sourced = &Sourced{To: prefixes(prefix("2001:db8:80::/48"))}
			reconciler, _, kernel := sourcingHarness(t, tbl, ownedAddresses...)
			reconciler.use(takenKernel{unsafeKernel{&keyedKernel{sourcingKernel: kernel}, foreign}})
			if err := reconciler.reconcile(); err == nil || !strings.Contains(err.Error(), "is taken by a refusal (network is unreachable)") {
				t.Fatalf("the pass returned %v, want it refused at its lookup", err)
			}
			rules, routes, addresses, sets := maps.Clone(kernel.rules), kernel.snapshot(), kernel.heldAddresses(), kernel.fallback
			if len(fallbackRules(kernel.fakeKernel)) == 0 || len(routes) == 0 || len(addresses) == 0 || sets == nil {
				t.Fatalf("the refused pass left the rules %v, the routes %v, the addresses %v and the switch %+v, want some of each", rules, routes, addresses, sets)
			}
			kernel.failListing = c.unlisted
			said := logged(t)
			if err := reconciler.withdraw(ErrStartRefused); !errors.Is(err, foreign) {
				t.Errorf("the stop returned %v, want %v", err, foreign)
			}
			if !maps.Equal(kernel.rules, rules) {
				t.Errorf("the stop left the rules %v, want %v", kernel.rules, rules)
			}
			if got := kernel.snapshot(); !slices.Equal(got, routes) {
				t.Errorf("the stop left the routes %v, want %v", got, routes)
			}
			if got := kernel.heldAddresses(); !slices.Equal(got, addresses) {
				t.Errorf("the stop left the addresses %v, want %v", got, addresses)
			}
			if kernel.fallback != sets || kernel.fallbackDeletes != 0 {
				t.Errorf("the stop left the switch %+v after %d deletes, want %+v untouched", kernel.fallback, kernel.fallbackDeletes, sets)
			}
			for _, each := range []string{leftLine, noneLine, ruledLine, unlistedLine, refusedLeftLine, refusedNoneLine, refusedRuledLine, refusedUnlistedLine, behindLine, unlistedBehindLine} {
				if n := strings.Count(said.String(), each); n != map[bool]int{true: 1}[each == c.line] {
					t.Errorf("the stop warned %q %d times, want the warning %q alone:\n%s", each, n, c.line, said)
				}
			}
			if !strings.Contains(said.String(), c.line+fakeWhere+" state=holding") {
				t.Errorf("the stop's warning did not carry the state holding:\n%s", said)
			}
		})
	}
}

// While the tun holds its address tentative the pass that assigned it asks for no route from ::/128 and passes, the one
// after is refused by the kernel and fails, and the route goes in once the address is valid
func TestUnsourcedDefaultWaitsForTentativeAddress(t *testing.T) {
	h := newUnsourcedHost(t, unsourcedShape{fallback: FallbackUplink, dad: true, addresses: []netip.Prefix{unsourcedTun4, unsourcedTun6}, entries: []mirrorEntry{{source: unsourcedS, destination: ipv6Zero}}})
	pass(t, h.reconciler, "the pass that assigns the address", false)
	if bindable(t, unsourcedTun6.Addr()) {
		t.Fatal("the address was valid after the first pass, so no pass met it tentative")
	}
	err := h.reconciler.reconcile()
	if err == nil && bindable(t, unsourcedTun6.Addr()) {
		t.Skip("the address was valid before the pass after, so no pass met it tentative")
	}
	if !errors.Is(err, unix.EINVAL) || !strings.Contains(err.Error(), "from ::/128") {
		t.Errorf("the pass returned %v, want the route from ::/128 refused", err)
	}
	if route, ok := h.unsourced(t); ok {
		t.Errorf("with the address tentative the kernel holds %v", route)
	}
	h.settleTentative(t)
	if route, ok := h.unsourced(t); !ok || route.Prefsrc != unsourcedTun6.Addr() {
		t.Errorf("the kernel holds %v (%v) from ::/128, want it preferring %s", route, ok, unsourcedTun6.Addr())
	}
}

// With a sourced key an enable is refused where its pass fails, and that pass assigns the tun's addresses anew. It asks
// for no route from ::/128 that names one, so the enable stands while the address is tentative with a default learned
// and a session live, and a later pass writes the route.
func TestSourcedEnableStandsWhileAddressIsTentative(t *testing.T) {
	h := newUnsourcedHost(t, unsourcedShape{fallback: FallbackNone, dad: true, addresses: []netip.Prefix{unsourcedTun4, unsourcedTun6},
		entries: []mirrorEntry{{source: unsourcedS, destination: ipv6Zero}}, sourced: &Sourced{To: prefixes(prefix("2001:db8:80::/48"))}})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	told := make(chan error, 1)
	go func() {
		defer cancel()
		<-h.reconciler.FirstPass()
		if err := h.reconciler.FirstPassError(); err != nil {
			told <- fmt.Errorf("the start: %w", err)
			return
		}
		if err := h.reconciler.setEnabled(false); err != nil {
			told <- fmt.Errorf("the disable: %w", err)
			return
		}
		stopped := false
		for end := time.Now().Add(waitBudget); !stopped && time.Now().Before(end); time.Sleep(waitPoll) {
			stats := h.reconciler.Stats()
			stopped = stats.Stopped && stats.Err == ""
		}
		if !stopped {
			told <- fmt.Errorf("the disable did not withdraw cleanly: %q", h.reconciler.Stats().Err)
			return
		}
		if err := h.reconciler.setEnabled(true); err != nil {
			told <- fmt.Errorf("the enable: %w", err)
			return
		}
		// at the enable's answer the address it assigned anew is tentative and the switch counts no route from ::/128
		if exit := h.reconciler.Stats().Exit; !h.tentative(t, unsourcedTun6) || exit == nil || exit.Fallback == nil || exit.Fallback.Fault != noteSources {
			told <- fmt.Errorf("at the enable's answer the address is tentative %v and the switch reads %+v", h.tentative(t, unsourcedTun6), exit)
			return
		}
		want := []Route{unsourcedDefault(unsourcedTun6.Addr())}
		var written []Route
		for end := time.Now().Add(waitBudget); time.Now().Before(end); time.Sleep(waitPoll) {
			written = h.dumpedUnsourced(t)
			if exit := h.reconciler.Stats().Exit; slices.Equal(written, want) && exit != nil && exit.Fallback != nil && exit.Fallback.State == FallbackPassing && exit.Fallback.Fault == "" {
				told <- nil
				return
			}
		}
		told <- fmt.Errorf("the kernel holds %v from ::/128, want %v, and the switch reads %+v, want passing for both families", written, want, h.reconciler.Stats().Exit)
	}()
	// on this goroutine, whose thread is in the test's namespace
	if err := h.run(ctx); err != nil {
		t.Errorf("run: %v", err)
	}
	if err := <-told; err != nil {
		t.Error(err)
	}
}

// tentative reports whether the tun holds address still tentative, as a dump through the test's own socket reads it
func (h *unsourcedHost) tentative(t *testing.T, address netip.Prefix) bool {
	t.Helper()
	body := make([]byte, unix.SizeofIfAddrmsg)
	body[0] = unix.AF_INET6
	replies, err := h.conn.execute(unix.RTM_GETADDR, unix.NLM_F_DUMP, body)
	if err != nil {
		t.Errorf("dump the addresses: %v", err)
		return false
	}
	for _, reply := range replies {
		if reply.Kind != unix.RTM_NEWADDR || len(reply.Data) < unix.SizeofIfAddrmsg || binary.NativeEndian.Uint32(reply.Data[4:]) != h.index[unsourcedMesh] {
			continue
		}
		flags, held := uint32(reply.Data[2]), netip.Addr{}
		for attr, value := range reply.Attributes(unix.SizeofIfAddrmsg) {
			switch attr {
			case unix.IFA_ADDRESS, unix.IFA_LOCAL:
				held, _ = addressFromBytes(value)
			case unix.IFA_FLAGS:
				if len(value) == 4 {
					flags = binary.NativeEndian.Uint32(value)
				}
			}
		}
		if held == address.Addr() {
			return flags&unix.IFA_F_TENTATIVE != 0
		}
	}
	return false
}

// dumpedUnsourced is each route from ::/128 at ::/0 the kernel holds for the reconciler, as a dump through the test's own
// socket reads them, which a row can ask for while the loop runs
func (h *unsourcedHost) dumpedUnsourced(t *testing.T) []Route {
	t.Helper()
	reader := &netlinkPlatform{conn: h.conn, index: h.index[unsourcedMesh], table: h.reconciler.Table()}
	held, err := reader.Routes()
	if err != nil {
		t.Errorf("dump the routes: %v", err)
	}
	return slices.DeleteFunc(held, func(route Route) bool { return !isUnsourcedDefault(route) })
}

// settleTentative waits until the tun's address is valid and runs the pass after
func (h *unsourcedHost) settleTentative(t *testing.T) {
	t.Helper()
	waitFor(t, func() bool { return bindable(t, unsourcedTun6.Addr()) })
	pass(t, h.reconciler, "the address valid", false)
}

// A split default from S gets no route from ::/128, whatever addresses the tun holds. A LAN host inside S enters the
// tun by it throughout. An unbound send leaves by the uplink under "uplink". Under "none", and where main holds no IPv6
// default, its first lookup is refused and the kernel asks again from the source it then picks: from the tun's address
// the split default takes the send, and from a link's it leaves by neither.
func TestSplitDefaultGetsNoUnsourcedRouteOnLinux(t *testing.T) {
	near, far := addr("3fff:e00::10"), addr("2001:db8:2::1")
	halves := []mirrorEntry{{source: unsourcedS, destination: prefix("::/1")}, {source: unsourcedS, destination: prefix("8000::/1")}}
	for _, test := range []struct {
		name      string
		shape     unsourcedShape
		near, far string
	}{
		{"none", unsourcedShape{fallback: FallbackNone}, outTun, outNeither},
		{"uplink", unsourcedShape{fallback: FallbackUplink}, outUplink, outUplink},
		{"uplink with no native ipv6 default", unsourcedShape{fallback: FallbackUplink, noNative6: true}, outTun, outNeither},
	} {
		t.Run(test.name, func(t *testing.T) {
			test.shape.addresses, test.shape.entries = []netip.Prefix{unsourcedTun4, unsourcedTun6}, halves
			h := newUnsourcedHost(t, test.shape)
			h.settle(t, "the first pass")
			if route, ok := h.unsourced(t); ok {
				t.Errorf("the kernel holds %v", route)
			}
			for _, entry := range halves {
				if want := learnedRoute(entry.source, entry.destination); !slices.Contains(h.held(t), want) {
					t.Errorf("the kernel lacks %s", want)
				}
			}
			if out := h.forwarded(t, insideS, far); out != outTun {
				t.Errorf("a LAN host inside the source came out of %s, want the tun", out)
			}
			for target, want := range map[netip.Addr]string{near: test.near, far: test.far} {
				out, from, err := h.datagram(t, netip.Addr{}, target)
				if out != want || out == outTun && from != unsourcedTun6.Addr() {
					t.Errorf("an unbound datagram to %s came out of %s from %s (%v), want %s", target, out, from, err, want)
				}
			}
		})
	}
}

// With no mode and no address of cap.table's, the pass reads the tun for a learned ::/0 from ::/2, which goes in while
// the one address there, another writer's, lies inside ::/2
func TestDefaultReadsTunWithNoModeOnLinux(t *testing.T) {
	h := newUnsourcedHost(t, unsourcedShape{fallback: FallbackUplink, entries: []mirrorEntry{{source: prefix("::/2"), destination: ipv6Zero}}})
	h.reconciler.table = h.reconciler.table.WithMode(nil)
	writeBatchAddress(t, h.conn, h.index[unsourcedMesh], unsourcedTun6)
	for _, outside := range []bool{false, true} {
		if outside {
			writeBatchAddress(t, h.conn, h.index[unsourcedMesh], prefix("fd00::1/128"))
		}
		pass(t, h.reconciler, "with no mode", false)
		if got := slices.Contains(h.held(t), learnedRoute(prefix("::/2"), ipv6Zero)); got == outside {
			t.Errorf("with an address outside the source %v the kernel holds the default %v", outside, got)
		}
	}
}

// With a default from another source alone, the first lookup of an unbound send is refused under "none", and the second,
// from the uplink's or the LAN's address, which that source holds, meets main at 5405 ahead of the default, so the send
// leaves by neither link
func TestSendLookedUpAgainFromLinkAddressMeetsMainOnLinux(t *testing.T) {
	h := newUnsourcedHost(t, unsourcedShape{fallback: FallbackNone, addresses: []netip.Prefix{unsourcedTun4, unsourcedTun6}, entries: []mirrorEntry{{source: prefix("2001:db8::/32"), destination: ipv6Zero}}})
	h.settle(t, "the first pass")
	wantSwitch(t, h.reconciler, "the pass after", FallbackPassing, noteSources)
	for _, target := range []netip.Addr{addr("2001:db8:2::1"), addr("2001:db8:301::1")} {
		if out, from, err := h.datagram(t, netip.Addr{}, target); out != outNeither {
			t.Errorf("an unbound datagram to %s came out of %s from %s (%v), want neither link", target, out, from, err)
		}
	}
}
