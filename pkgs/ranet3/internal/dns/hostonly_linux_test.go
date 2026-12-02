// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package dns

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/netnstest"
)

func TestMain(m *testing.M) { netnstest.Main(nativeCheck{m}) }

type nativeCheck struct{ *testing.M }

func (m nativeCheck) Run() int {
	if code, requested := runNativeCheck(); requested {
		return code
	}
	return m.M.Run()
}

// the command inherits Main's authenticated origin without recursively requesting itself
func runNativeCheck() (int, bool) {
	command, present := os.LookupEnv("RANET3_DNS_VM")
	if !present {
		return 0, false
	}
	if os.Getuid() != 0 {
		fmt.Fprintln(os.Stderr, "dns: refusing the native resolver fixture: needs root inside the test fence")
		return 1, true
	}
	if err := os.Unsetenv("RANET3_DNS_VM"); err != nil {
		fmt.Fprintf(os.Stderr, "clear native resolver command: %v\n", err)
		return 1, true
	}
	var argv []string
	if err := json.Unmarshal([]byte(command), &argv); err != nil || len(argv) == 0 || argv[0] == "" {
		fmt.Fprintln(os.Stderr, "native resolver command must be a nonempty argument list")
		return 1, true
	}
	if skip, err := netnstest.ClaimProcess(); err != nil || skip != "" {
		fmt.Fprintf(os.Stderr, "dns: refusing the native resolver fixture: %s %v\n", skip, err)
		return 1, true
	}
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		if exit, ok := err.(*exec.ExitError); ok && exit.Exited() {
			return exit.ExitCode(), true
		}
		fmt.Fprintf(os.Stderr, "native resolver command: %v\n", err)
		return 1, true
	}
	return 0, true
}

// the unfenced probe reaches the VM entry before Main authenticates its origin
func init() {
	if os.Getenv("RANET3_DNS_UNFENCED_PROBE") == "" {
		return
	}
	if err := os.Unsetenv("RANET3_DNS_UNFENCED_PROBE"); err != nil {
		fmt.Fprintf(os.Stderr, "clear unfenced native resolver probe: %v\n", err)
		os.Exit(1)
	}
	code, requested := runNativeCheck()
	if !requested {
		fmt.Fprintln(os.Stderr, "unfenced native resolver probe has no command")
		os.Exit(1)
	}
	os.Exit(code)
}

func TestNativeFixtureRefusesRootWithoutAnAuthenticatedOrigin(t *testing.T) {
	t.Setenv("RANET3_DNS_VM", `["/proc/self/exe","-test.run=^$"]`)
	t.Setenv("RANET3_DNS_UNFENCED_PROBE", "1")
	child := exec.CommandContext(t.Context(), "/proc/self/exe", "-test.run=^$")
	child.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags:  syscall.CLONE_NEWUSER | syscall.CLONE_NEWNET,
		UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
		GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}},
	}
	for _, variable := range os.Environ() {
		if !strings.HasPrefix(variable, "RANET3_NETNS_") {
			child.Env = append(child.Env, variable)
		}
	}
	out, err := child.CombinedOutput()
	var status *exec.ExitError
	if !errors.As(err, &status) || status.ExitCode() != 1 ||
		!strings.Contains(string(out), "dns: refusing the native resolver fixture:") ||
		!strings.Contains(string(out), "netnstest.Main") {
		t.Fatalf("the root native fixture without Main's origin exited with %v, want the fence's refusal:\n%s", err, out)
	}
}

func TestNativeFixtureRefusesAnUnprivilegedProcess(t *testing.T) {
	t.Setenv("RANET3_DNS_VM", "1")
	child := exec.Command("/proc/self/exe", "-test.run=^TestServeForNativePaths$", "-test.count=1")
	if os.Geteuid() == 0 {
		child.SysProcAttr = &syscall.SysProcAttr{
			Cloneflags:  syscall.CLONE_NEWUSER,
			UidMappings: []syscall.SysProcIDMap{{ContainerID: 1, HostID: os.Getuid(), Size: 1}},
			GidMappings: []syscall.SysProcIDMap{{ContainerID: 1, HostID: os.Getgid(), Size: 1}},
		}
	}
	out, err := child.CombinedOutput()
	var status *exec.ExitError
	if !errors.As(err, &status) || status.ExitCode() != 1 ||
		!strings.Contains(string(out), "dns: refusing the native resolver fixture:") {
		t.Fatalf("the unprivileged native fixture exited with %v, want an isolation refusal:\n%s", err, out)
	}
}

// The host's namespace holds a tun with the overlay addresses, as cap.table
// assigns them, and a veth to a LAN host's namespace. The listener binds port
// 53 of the loopback address of each family. A capture on the interface a
// packet arrives on is the control that shows it reached the host, since no
// listener can stand beside the loopback one: the kernel rule under test
// guards every loopback port.
var (
	tunAddress    = map[int]netip.Prefix{4: netip.MustParsePrefix("192.0.2.1/24"), 6: netip.MustParsePrefix("2001:db8::1/64")}
	memberAddress = map[int]netip.Addr{4: netip.MustParseAddr("192.0.2.2"), 6: netip.MustParseAddr("2001:db8::2")}
	nearAddress   = map[int]netip.Prefix{4: netip.MustParsePrefix("198.51.100.1/24"), 6: netip.MustParsePrefix("2001:db8:1::1/64")}
	lanAddress    = map[int]netip.Prefix{4: netip.MustParsePrefix("198.51.100.2/24"), 6: netip.MustParsePrefix("2001:db8:1::2/64")}
)

const (
	tunName = "dnstun0"
	tcpSYN  = 0x02
	tcpRST  = 0x04
	tcpACK  = 0x10
	// silence is how long a row waits for a reply it requires to be absent
	silence = 500 * time.Millisecond
)

// site is the two namespaces, the tun, the listener under test and the captures
type site struct {
	host, lan *netnstest.Thread
	tun       int
	// captures is a packet socket on each of the host's links, by name
	captures map[string]int
	drops    *Drops
	calls    atomic.Int32
	under    map[int]*listener
}

func family(address netip.Addr) int {
	if address.Is4() {
		return 4
	}
	return 6
}

func newSite(t *testing.T) *site {
	t.Helper()
	return newSiteAnswering(t, func(s *site) answerer { return echo(&s.calls) })
}

// newSiteAnswering is newSite with its listeners answering through answer
func newSiteAnswering(t *testing.T, answer func(*site) answerer) *site {
	t.Helper()
	if os.Getuid() != 0 {
		t.Skip("a tun, a veth and port 53 need root, as unshare -rn gives in a network namespace of its own")
	}
	s := &site{host: netnstest.StartThread(t), lan: netnstest.StartThread(t), captures: map[string]int{}, drops: &Drops{}, under: map[int]*listener{}}
	if err := s.host.Do(func() error {
		tun, err := openTUN(tunName)
		if err != nil {
			return err
		}
		s.tun = tun
		link, err := netnstest.OpenNetlink()
		if err != nil {
			return err
		}
		defer link.Close()
		if err := link.AddAddresses(tunName, tunAddress[4], tunAddress[6]); err != nil {
			return fmt.Errorf("address the tun: %w", err)
		}
		if err := link.AddVeth("lan0", "lan1", 0, s.lan.Path); err != nil {
			return fmt.Errorf("make the veth: %w", err)
		}
		if err := link.AddAddresses("lan0", nearAddress[4], nearAddress[6]); err != nil {
			return fmt.Errorf("address the veth: %w", err)
		}
		for _, name := range []string{"lo", "lan0", tunName} {
			if s.captures[name], err = capture(name); err != nil {
				return err
			}
		}
		for _, address := range listenAddresses {
			under, err := listen(netip.AddrPortFrom(address, 53), answer(s), s.drops)
			if err != nil {
				return err
			}
			s.under[family(address)] = under
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, under := range s.under {
			under.close()
		}
		_ = unix.Close(s.tun)
		for _, fd := range s.captures {
			_ = unix.Close(fd)
		}
	})
	if err := s.lan.Do(func() error {
		link, err := netnstest.OpenNetlink()
		if err != nil {
			return err
		}
		defer link.Close()
		return link.AddAddresses("lan1", lanAddress[4], lanAddress[6])
	}); err != nil {
		t.Fatal(err)
	}
	return s
}

// routeLocalnet sets route_localnet on the links named, in the host's namespace,
// which has the kernel deliver an IPv4 packet for a loopback address arriving there
func (s *site) routeLocalnet(t *testing.T, names ...string) {
	t.Helper()
	if err := s.host.Do(func() error {
		for _, name := range append([]string{"all"}, names...) {
			if err := os.WriteFile("/proc/sys/net/ipv4/conf/"+name+"/route_localnet", []byte("1"), 0o644); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func openTUN(name string) (int, error) {
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return -1, err
	}
	ifr, err := unix.NewIfreq(name)
	if err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("create tun %s: %w", name, err)
	}
	return fd, nil
}

// capture reads every packet the link name carries, in and out, from the IP header on
func capture(name string) (int, error) {
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, int(htons(unix.ETH_P_ALL)))
	if err != nil {
		return -1, err
	}
	link, err := net.InterfaceByName(name)
	if err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: htons(unix.ETH_P_ALL), Ifindex: link.Index}); err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

func htons(value uint16) uint16 { return value<<8 | value>>8 }

// sender is one off-host source of a packet for a loopback address, and the
// link the packet arrives on at the host
type sender struct {
	name string
	link string
	send func(packet []byte) error
	// from is the source address the sender writes for a destination of family
	from func(family int) netip.Addr
}

func (s *site) senders() []sender {
	return []sender{
		{
			name: "lan host frame to the host's link address",
			link: "lan0",
			send: func(packet []byte) error {
				near, err := s.linkAddress("lan0")
				if err != nil {
					return err
				}
				return s.lan.Do(func() error { return sendFrame("lan1", near, packet) })
			},
			from: func(family int) netip.Addr { return lanAddress[family].Addr() },
		},
		{
			name: "session written into the tun",
			link: tunName,
			send: func(packet []byte) error {
				_, err := unix.Write(s.tun, packet)
				return err
			},
			from: func(family int) netip.Addr { return memberAddress[family] },
		},
	}
}

func (s *site) linkAddress(name string) (net.HardwareAddr, error) {
	var address net.HardwareAddr
	err := s.host.Do(func() error {
		link, err := net.InterfaceByName(name)
		if err == nil {
			address = link.HardwareAddr
		}
		return err
	})
	return address, err
}

// sendFrame sends an IP packet out of link name to the link address to, in the calling thread's namespace
func sendFrame(name string, to net.HardwareAddr, packet []byte) error {
	protocol := uint16(unix.ETH_P_IP)
	if packet[0]>>4 == 6 {
		protocol = unix.ETH_P_IPV6
	}
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, int(htons(protocol)))
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	link, err := net.InterfaceByName(name)
	if err != nil {
		return err
	}
	destination := &unix.SockaddrLinklayer{Protocol: htons(protocol), Ifindex: link.Index, Halen: uint8(len(to))}
	copy(destination.Addr[:], to)
	return unix.Sendto(fd, packet, 0, destination)
}

// arrived waits on the capture of link for an incoming packet that match accepts
func (s *site) arrived(link string, match func([]byte) bool) bool {
	_, ok := readCapture(s.captures[link], replyWait, func(raw []byte, kind uint8) bool { return kind != unix.PACKET_OUTGOING && match(raw) })
	return ok
}

// left waits silence on the capture of link for an outgoing packet that match accepts
func (s *site) left(link string, match func([]byte) bool) bool {
	if link == tunName {
		// what the host sends into the tun is read from the tun itself
		_, ok := readFD(s.tun, silence, match)
		return ok
	}
	_, ok := readCapture(s.captures[link], silence, func(raw []byte, kind uint8) bool { return kind == unix.PACKET_OUTGOING && match(raw) })
	return ok
}

// TestListenerAnswersTheHostAtTheLoopbackAddress is the host's own query, over
// UDP and TCP in each family, as the native resolver paths make it
func TestListenerAnswersTheHostAtTheLoopbackAddress(t *testing.T) {
	s := newSite(t)
	for _, address := range listenAddresses {
		target := netip.AddrPortFrom(address, 53)
		if err := s.host.Do(func() error {
			conn, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(target))
			if err != nil {
				return err
			}
			defer conn.Close()
			if _, err := conn.Write(query(9)); err != nil {
				return err
			}
			_ = conn.SetReadDeadline(time.Now().Add(replyWait))
			reply := make([]byte, 512)
			if size, err := conn.Read(reply); err != nil || size != 12 {
				return fmt.Errorf("the UDP reply from %s read %d bytes: %v", target, size, err)
			}
			stream, err := net.DialTimeout("tcp", target.String(), replyWait)
			if err != nil {
				return fmt.Errorf("connect to %s: %w", target, err)
			}
			defer stream.Close()
			if _, err := stream.Write(append([]byte{0, 12}, query(10)...)); err != nil {
				return err
			}
			_ = stream.SetReadDeadline(time.Now().Add(replyWait))
			if size, err := stream.Read(reply); err != nil || size != 14 {
				return fmt.Errorf("the TCP reply from %s read %d bytes: %v", target, size, err)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	if s.calls.Load() != 4 || s.drops.OffHost.Load() != 0 || s.drops.Unreported.Load() != 0 {
		t.Fatalf("answered %d queries, refused %d datagrams off-host and %d unreported", s.calls.Load(), s.drops.OffHost.Load(), s.drops.Unreported.Load())
	}
}

// A frame crafted in the LAN host's namespace with the loopback destination
// and the host's link address, and a session datagram with the loopback
// destination written into the tun, each of which the capture shows arriving,
// are never answered
func TestListenerRefusesDatagramsArrivingOffHost(t *testing.T) {
	s := newSite(t)
	id := uint16(100)
	for _, address := range listenAddresses {
		for _, from := range s.senders() {
			t.Run(fmt.Sprintf("ipv%d/%s", family(address), from.name), func(t *testing.T) {
				id++
				source := netip.AddrPortFrom(from.from(family(address)), 40000+id)
				target := netip.AddrPortFrom(address, 53)
				if err := from.send(udpPacket(source, target, query(id))); err != nil {
					t.Fatal(err)
				}
				udpTo := func(raw []byte) bool {
					src, dst, ok := parseUDP(raw)
					return ok && src == source && dst == target
				}
				if !s.arrived(from.link, udpTo) {
					t.Fatalf("unverified: the capture on %s shows no datagram arriving", from.link)
				}
				if s.left(from.link, func(raw []byte) bool {
					src, dst, ok := parseUDP(raw)
					return ok && src == target && dst == source
				}) || s.calls.Load() != 0 {
					t.Fatalf("a reply left %s, %d queries answered", from.link, s.calls.Load())
				}
			})
		}
	}
}

// Each off-host sender's SYN to port 53, which the capture shows arriving,
// draws no SYN-ACK
func TestListenerRefusesConnectionsArrivingOffHost(t *testing.T) {
	s := newSite(t)
	port := uint16(41000)
	for _, address := range listenAddresses {
		for _, from := range s.senders() {
			t.Run(fmt.Sprintf("ipv%d/%s", family(address), from.name), func(t *testing.T) {
				port++
				source, target := netip.AddrPortFrom(from.from(family(address)), port), netip.AddrPortFrom(address, 53)
				if err := from.send(tcpPacket(source, target, 1, 0, tcpSYN)); err != nil {
					t.Fatal(err)
				}
				if !s.arrived(from.link, func(raw []byte) bool {
					src, dst, flags, _, _, ok := parseTCP(raw)
					return ok && src == source && dst == target && flags == tcpSYN
				}) {
					t.Fatalf("unverified: the capture on %s shows no SYN arriving", from.link)
				}
				if s.left(from.link, synAck(target, source)) || s.left("lo", synAck(target, source)) {
					t.Fatal("port 53 answered a SYN arriving off the host")
				}
				s.under[family(address)].mu.Lock()
				served := len(s.under[family(address)].conns)
				s.under[family(address)].mu.Unlock()
				if served != 0 || s.calls.Load() != 0 {
					t.Fatalf("port 53 serves %d connections and answered %d queries", served, s.calls.Load())
				}
			})
		}
	}
}

// On a host whose route_localnet has the kernel deliver an IPv4 packet for a
// loopback address arriving from another link, as another program may set it,
// the arrival check still refuses an off-host datagram and the listener bound
// to the loopback still refuses an off-host SYN
func TestListenerRefusesWhatRouteLocalnetLetsIn(t *testing.T) {
	s := newSite(t)
	s.routeLocalnet(t, "lan0", tunName)
	address := listenAddresses[0]
	id, port := uint16(200), uint16(42000)
	for _, from := range s.senders() {
		t.Run(from.name, func(t *testing.T) {
			id++
			port++
			refused := s.drops.OffHost.Load()
			source, target := netip.AddrPortFrom(from.from(4), 40000+id), netip.AddrPortFrom(address, 53)
			if err := from.send(udpPacket(source, target, query(id))); err != nil {
				t.Fatal(err)
			}
			deadline := time.Now().Add(replyWait)
			for s.drops.OffHost.Load() == refused && time.Now().Before(deadline) {
				time.Sleep(10 * time.Millisecond)
			}
			if s.drops.OffHost.Load() != refused+1 || s.calls.Load() != 0 {
				t.Fatalf("unverified or answered: %d datagrams refused off-host, %d queries answered", s.drops.OffHost.Load()-refused, s.calls.Load())
			}
			source = netip.AddrPortFrom(from.from(4), port)
			if err := from.send(tcpPacket(source, target, 1, 0, tcpSYN)); err != nil {
				t.Fatal(err)
			}
			if s.left(from.link, synAck(target, source)) {
				t.Fatal("port 53 answered a SYN arriving off the host")
			}
		})
	}
}

func synAck(from, to netip.AddrPort) func([]byte) bool {
	return func(raw []byte) bool {
		src, dst, flags, _, _, ok := parseTCP(raw)
		return ok && src == from && dst == to && flags&(tcpSYN|tcpACK) == tcpSYN|tcpACK
	}
}

// readCapture reads a packet socket until match accepts a packet and its kind, or wait passes
func readCapture(fd int, wait time.Duration, match func([]byte, uint8) bool) ([]byte, bool) {
	deadline := time.Now().Add(wait)
	buf := make([]byte, 65536)
	for {
		left := time.Until(deadline)
		if left <= 0 {
			return nil, false
		}
		ready, err := unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, int(left.Milliseconds())+1)
		if err != nil || ready == 0 {
			continue
		}
		size, from, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			continue
		}
		link, ok := from.(*unix.SockaddrLinklayer)
		if ok && match(buf[:size], link.Pkttype) {
			return bytes.Clone(buf[:size]), true
		}
	}
}

// readFD reads fd until match accepts a packet or wait passes
func readFD(fd int, wait time.Duration, match func([]byte) bool) ([]byte, bool) {
	deadline := time.Now().Add(wait)
	buf := make([]byte, 65536)
	for {
		left := time.Until(deadline)
		if left <= 0 {
			return nil, false
		}
		ready, err := unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, int(left.Milliseconds())+1)
		if err != nil || ready == 0 {
			continue
		}
		size, err := unix.Read(fd, buf)
		if err != nil {
			continue
		}
		if match(buf[:size]) {
			return bytes.Clone(buf[:size]), true
		}
	}
}

// parseUDP reads a UDP datagram's addresses, from the IP header on
func parseUDP(raw []byte) (src, dst netip.AddrPort, ok bool) {
	header, from, to, ok := ipAddresses(raw, unix.IPPROTO_UDP)
	if !ok || len(raw) < header+8 {
		return src, dst, false
	}
	segment := raw[header:]
	return netip.AddrPortFrom(from, binary.BigEndian.Uint16(segment)), netip.AddrPortFrom(to, binary.BigEndian.Uint16(segment[2:])), true
}

// parseTCP reads a TCP segment's addresses, flags and numbers, from the IP header on
func parseTCP(raw []byte) (src, dst netip.AddrPort, flags byte, seq, ack uint32, ok bool) {
	header, from, to, ok := ipAddresses(raw, unix.IPPROTO_TCP)
	if !ok || len(raw) < header+20 {
		return src, dst, 0, 0, 0, false
	}
	segment := raw[header:]
	src = netip.AddrPortFrom(from, binary.BigEndian.Uint16(segment))
	dst = netip.AddrPortFrom(to, binary.BigEndian.Uint16(segment[2:]))
	return src, dst, segment[13], binary.BigEndian.Uint32(segment[4:]), binary.BigEndian.Uint32(segment[8:]), true
}

// ipAddresses reads the header length and addresses of an IP packet carrying protocol
func ipAddresses(raw []byte, protocol byte) (int, netip.Addr, netip.Addr, bool) {
	switch {
	case len(raw) >= 20 && raw[0]>>4 == 4 && raw[9] == protocol:
		return int(raw[0]&0x0f) * 4, netip.AddrFrom4([4]byte(raw[12:16])), netip.AddrFrom4([4]byte(raw[16:20])), true
	case len(raw) >= 40 && raw[0]>>4 == 6 && raw[6] == protocol:
		return 40, netip.AddrFrom16([16]byte(raw[8:24])), netip.AddrFrom16([16]byte(raw[24:40])), true
	}
	return 0, netip.Addr{}, netip.Addr{}, false
}

func ipPacket(src, dst netip.Addr, protocol byte, payload []byte) []byte {
	if src.Is4() {
		header := make([]byte, 20)
		header[0], header[8], header[9] = 0x45, 64, protocol
		binary.BigEndian.PutUint16(header[2:], uint16(20+len(payload)))
		copy(header[12:16], src.AsSlice())
		copy(header[16:20], dst.AsSlice())
		binary.BigEndian.PutUint16(header[10:], ^fold(sum(0, header)))
		return append(header, payload...)
	}
	header := make([]byte, 40)
	header[0], header[6], header[7] = 0x60, protocol, 64
	binary.BigEndian.PutUint16(header[4:], uint16(len(payload)))
	copy(header[8:24], src.AsSlice())
	copy(header[24:40], dst.AsSlice())
	return append(header, payload...)
}

func udpPacket(src, dst netip.AddrPort, payload []byte) []byte {
	segment := make([]byte, 8, 8+len(payload))
	binary.BigEndian.PutUint16(segment, src.Port())
	binary.BigEndian.PutUint16(segment[2:], dst.Port())
	binary.BigEndian.PutUint16(segment[4:], uint16(8+len(payload)))
	segment = append(segment, payload...)
	check := ^fold(sum(pseudo(src.Addr(), dst.Addr(), unix.IPPROTO_UDP, len(segment)), segment))
	if check == 0 {
		check = 0xffff
	}
	binary.BigEndian.PutUint16(segment[6:], check)
	return ipPacket(src.Addr(), dst.Addr(), unix.IPPROTO_UDP, segment)
}

func tcpPacket(src, dst netip.AddrPort, seq, ack uint32, flags byte) []byte {
	segment := make([]byte, 20)
	binary.BigEndian.PutUint16(segment, src.Port())
	binary.BigEndian.PutUint16(segment[2:], dst.Port())
	binary.BigEndian.PutUint32(segment[4:], seq)
	binary.BigEndian.PutUint32(segment[8:], ack)
	segment[12], segment[13] = 5<<4, flags
	binary.BigEndian.PutUint16(segment[14:], 65535)
	binary.BigEndian.PutUint16(segment[16:], ^fold(sum(pseudo(src.Addr(), dst.Addr(), unix.IPPROTO_TCP, len(segment)), segment)))
	return ipPacket(src.Addr(), dst.Addr(), unix.IPPROTO_TCP, segment)
}

func pseudo(src, dst netip.Addr, protocol byte, length int) uint32 {
	total := sum(0, src.AsSlice())
	total = sum(total, dst.AsSlice())
	return total + uint32(protocol) + uint32(length)
}

func sum(total uint32, data []byte) uint32 {
	for i := 0; i+1 < len(data); i += 2 {
		total += uint32(binary.BigEndian.Uint16(data[i:]))
	}
	if len(data)%2 == 1 {
		total += uint32(data[len(data)-1]) << 8
	}
	return total
}

func fold(total uint32) uint16 {
	for total > 0xffff {
		total = total&0xffff + total>>16
	}
	return uint16(total)
}
