// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build darwin && !ios

package dns

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/unix"
)

// sessionFamily is one family of the session-delivery row: the listener's
// loopback address, and the two ends of the utun's link, the far one the
// source a session delivers from, in 198.18.0.0/15 and 2001:db8::/32, which
// RFC 2544 and RFC 3849 set aside
type sessionFamily struct {
	name     string
	loopback netip.Addr
	near     netip.Addr
	far      netip.Addr
	ifconfig []string
	header   uint32
}

var sessionFamilies = []sessionFamily{
	{name: "ipv4", loopback: listenAddresses[0], near: netip.MustParseAddr("198.18.0.1"), far: netip.MustParseAddr("198.18.0.2"), ifconfig: []string{"inet", "198.18.0.1", "198.18.0.2"}, header: unix.AF_INET},
	{name: "ipv6", loopback: listenAddresses[1], near: netip.MustParseAddr("2001:db8:53::1"), far: netip.MustParseAddr("2001:db8:53::2"), ifconfig: []string{"inet6", "2001:db8:53::1", "prefixlen", "64", "alias"}, header: unix.AF_INET6},
}

const (
	// sessionWait bounds the wait for a datagram, a SYN-ACK or a reply after a write into the utun
	sessionWait = 2 * time.Second
	// sessionSourcePort is the session's own port in every packet the row writes
	sessionSourcePort = 40053
	// sessionISN is the session's initial sequence number in every SYN the row writes
	sessionISN = 0x5e55_1000
)

// A query a session delivers through the utun to the listener's loopback
// address on port 53 draws no answer, over UDP and over TCP in each family.
// The test holds a utun and writes each packet into it as the inbound decision
// writes a session's packet into the mesh's, from the far end of the utun's
// link, to which the kernel routes any reply back out of the utun. Each cell
// has a delivery control, an unrestricted socket on the same address and
// another port, which receives the same datagram or completes the same
// handshake, the test writing the ACK to the control's SYN-ACK and the control
// accepting the connection. A cell whose control sees nothing is unverified,
// never passed, and the kernel's IP counters that moved over its writes are
// logged beside it.
// Each cell is logged as `cell <family> <transport>: ...` for a script to read.
func TestSessionDeliveryToTheLoopbackListenerIsRefused(t *testing.T) {
	if os.Geteuid() != 0 || os.Getenv("RANET3_DARWIN_NETTEST") != "1" {
		t.Skip("set RANET3_DARWIN_NETTEST=1 and run as root to hold a utun and bind port 53")
	}
	name, fd := openSessionUTUN(t)
	var unverified []string
	for _, family := range sessionFamilies {
		t.Run(family.name, func(t *testing.T) {
			if out, err := exec.Command("ifconfig", append(append([]string{name}, family.ifconfig...), "up")...).CombinedOutput(); err != nil {
				t.Fatalf("ifconfig %s %v: %v: %s", name, family.ifconfig, err, out)
			}
			waitSessionAddress(t, name, family)
			var datagrams, streams atomic.Int32
			drops := &Drops{}
			l, err := listen(netip.AddrPortFrom(family.loopback, Port), fixedAnswer(&datagrams, &streams), drops)
			if err != nil {
				unverified = append(unverified, family.name+" listener")
				t.Skipf("unverified: the listener could not bind %s port %d: %v", family.loopback, Port, err)
			}
			t.Cleanup(l.close)
			datagramControl, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(family.loopback, 0)))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = datagramControl.Close() })
			streamControl, err := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(netip.AddrPortFrom(family.loopback, 0)))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = streamControl.Close() })
			query := ask(t, "db."+fixedZone+".", dnsmessage.TypeA, 0, 0)

			// UDP: the control's datagram first, then the listener's
			before := ipCounters(t)
			controlPort := datagramControl.LocalAddr().(*net.UDPAddr).AddrPort().Port()
			writeSession(t, fd, family, sessionPacket(family.far, family.loopback, unix.IPPROTO_UDP, udpSegment(sessionSourcePort, controlPort, query)))
			delivered := receivedQuery(datagramControl, query)
			writeSession(t, fd, family, sessionPacket(family.far, family.loopback, unix.IPPROTO_UDP, udpSegment(sessionSourcePort, Port, query)))
			_, replied := awaitSession(fd, func(p []byte) bool { return fromLoopback(p, family, unix.IPPROTO_UDP, Port, 0) })
			moved := counterChanges(before, ipCounters(t))
			t.Logf("cell %s udp: control=%v answered=%d reply_out=%v off_host=%d unreported=%d counters=%q",
				family.name, delivered, datagrams.Load(), replied, drops.OffHost.Load(), drops.Unreported.Load(), moved)
			switch {
			case datagrams.Load() != 0 || replied:
				t.Errorf("udp: the listener answered a query a session delivered to %s port %d", family.loopback, Port)
			case !delivered:
				unverified = append(unverified, family.name+" udp")
				t.Logf("udp: unverified, the control on %s port %d received nothing", family.loopback, controlPort)
			}

			// TCP: the control's SYN first, then the listener's
			before = ipCounters(t)
			controlPort = streamControl.Addr().(*net.TCPAddr).AddrPort().Port()
			writeSession(t, fd, family, sessionPacket(family.far, family.loopback, unix.IPPROTO_TCP, synSegment(sessionSourcePort, controlPort)))
			synAck, controlSynAck := awaitSession(fd, func(p []byte) bool { return fromLoopback(p, family, unix.IPPROTO_TCP, controlPort, synAckFlags) })
			handshake := controlSynAck && completeHandshake(t, fd, family, streamControl, controlPort, synAck)
			writeSession(t, fd, family, sessionPacket(family.far, family.loopback, unix.IPPROTO_TCP, synSegment(sessionSourcePort+1, Port)))
			_, accepted := awaitSession(fd, func(p []byte) bool { return fromLoopback(p, family, unix.IPPROTO_TCP, Port, synAckFlags) })
			moved = counterChanges(before, ipCounters(t))
			t.Logf("cell %s tcp: control_synack=%v control=%v synack=%v answered=%d counters=%q", family.name, controlSynAck, handshake, accepted, streams.Load(), moved)
			switch {
			case accepted || streams.Load() != 0:
				t.Errorf("tcp: the listener answered a SYN a session delivered to %s port %d", family.loopback, Port)
			case !handshake:
				unverified = append(unverified, family.name+" tcp")
				t.Logf("tcp: unverified, the control on %s port %d completed no handshake through the utun", family.loopback, controlPort)
			}
		})
	}
	if len(unverified) != 0 && !t.Failed() {
		t.Skipf("unverified: %s, whose control saw no delivery, so the row passes in no family the control did not cover", strings.Join(unverified, ", "))
	}
}

// openSessionUTUN creates the next free utun and holds its control socket,
// through which the test writes what a session delivers and reads what the
// kernel routes out. The utun, its addresses and its routes go when the
// socket closes.
func openSessionUTUN(t *testing.T) (string, int) {
	t.Helper()
	const (
		utunControl = "com.apple.net.utun_control"
		// SYSPROTO_CONTROL and UTUN_OPT_IFNAME, neither of which golang.org/x/sys/unix carries
		sysprotoControl = 2
		utunOptIfname   = 2
	)
	connect := func() (int, error) {
		fd, err := unix.Socket(unix.AF_SYSTEM, unix.SOCK_DGRAM, sysprotoControl)
		if err != nil {
			return -1, fmt.Errorf("open a system control socket: %w", err)
		}
		info := &unix.CtlInfo{}
		copy(info.Name[:], utunControl)
		if err := unix.IoctlCtlInfo(fd, info); err != nil {
			_ = unix.Close(fd)
			return -1, fmt.Errorf("look up %s: %w", utunControl, err)
		}
		// unit 0 asks for the first free utun, so the test lands on no device another program uses
		if err := unix.Connect(fd, &unix.SockaddrCtl{ID: info.Id, Unit: 0}); err != nil {
			_ = unix.Close(fd)
			return -1, fmt.Errorf("create a utun: %w", err)
		}
		return fd, nil
	}
	// a connect answered busy leaves its socket unusable, so each retry opens a new one
	fd, err := connect()
	for deadline := time.Now().Add(5 * time.Second); errors.Is(err, unix.EBUSY) && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
		fd, err = connect()
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	name, err := unix.GetsockoptString(fd, sysprotoControl, utunOptIfname)
	if err != nil {
		t.Fatalf("read the name of the new utun: %v", err)
	}
	if err := unix.SetNonblock(fd, true); err != nil {
		t.Fatal(err)
	}
	t.Logf("created %s, which goes away with this test", name)
	return name, fd
}

// waitSessionAddress waits for the near address to stand on the utun past
// IPv6 duplicate address detection, which leaves it tentative and unusable
// as a source until it ends
func waitSessionAddress(t *testing.T, name string, family sessionFamily) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		out, err := exec.Command("ifconfig", name).CombinedOutput()
		if err == nil && strings.Contains(string(out), family.near.String()) && !strings.Contains(string(out), "tentative") {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s did not hold %s past detection: %s", name, family.near, out)
		}
	}
}

// writeSession writes one IP packet into the utun behind the four-byte address family header a utun takes
func writeSession(t *testing.T, fd int, family sessionFamily, packet []byte) {
	t.Helper()
	frame := binary.BigEndian.AppendUint32(nil, family.header)
	if _, err := unix.Write(fd, append(frame, packet...)); err != nil {
		t.Fatalf("write a %s packet into the utun: %v", family.name, err)
	}
}

// awaitSession is the first packet match takes that the kernel routes out of
// the utun within sessionWait, and whether one came
func awaitSession(fd int, match func([]byte) bool) ([]byte, bool) {
	buf := make([]byte, 65536)
	for deadline := time.Now().Add(sessionWait); time.Now().Before(deadline); {
		n, err := unix.Read(fd, buf)
		if err != nil || n <= 4 {
			time.Sleep(10 * time.Millisecond)
			continue
		}
		if match(buf[4:n]) {
			return slices.Clone(buf[4:n]), true
		}
	}
	return nil, false
}

// completeHandshake writes the session's ACK to the control's SYN-ACK and
// reports whether the control accepts the connection within sessionWait
func completeHandshake(t *testing.T, fd int, family sessionFamily, control *net.TCPListener, port uint16, synAck []byte) bool {
	t.Helper()
	segment, ok := segmentOf(synAck)
	if !ok || len(segment) < 20 {
		return false
	}
	ack := synSegment(sessionSourcePort, port)
	binary.BigEndian.PutUint32(ack[4:], sessionISN+1)
	binary.BigEndian.PutUint32(ack[8:], binary.BigEndian.Uint32(segment[4:])+1)
	ack[13] = 0x10
	writeSession(t, fd, family, sessionPacket(family.far, family.loopback, unix.IPPROTO_TCP, ack))
	_ = control.SetDeadline(time.Now().Add(sessionWait))
	conn, err := control.Accept()
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

// receivedQuery reports whether the control receives query within sessionWait
func receivedQuery(control *net.UDPConn, query []byte) bool {
	buf := make([]byte, 65536)
	_ = control.SetReadDeadline(time.Now().Add(sessionWait))
	for {
		n, err := control.Read(buf)
		if err != nil {
			return false
		}
		if string(buf[:n]) == string(query) {
			return true
		}
	}
}

// synAckFlags are the TCP flags of a SYN-ACK, SYN and ACK
const synAckFlags = 0x12

// fromLoopback reports whether packet leaves the loopback address's port for
// the session's far end over protocol, carrying every bit of flags for TCP
func fromLoopback(packet []byte, family sessionFamily, protocol byte, port uint16, flags byte) bool {
	var source, destination netip.Addr
	switch {
	case len(packet) >= 20 && packet[0]>>4 == 4 && packet[9] == protocol:
		source, destination = netip.AddrFrom4([4]byte(packet[12:16])), netip.AddrFrom4([4]byte(packet[16:20]))
	case len(packet) >= 40 && packet[0]>>4 == 6 && packet[6] == protocol:
		source, destination = netip.AddrFrom16([16]byte(packet[8:24])), netip.AddrFrom16([16]byte(packet[24:40]))
	default:
		return false
	}
	segment, ok := segmentOf(packet)
	if !ok || source != family.loopback || destination != family.far || len(segment) < 8 || binary.BigEndian.Uint16(segment) != port {
		return false
	}
	return protocol != unix.IPPROTO_TCP || len(segment) >= 14 && segment[13]&flags == flags
}

// segmentOf is the transport segment an IPv4 or IPv6 packet carries, past an
// IPv4 header's options and taking an IPv6 header with no extension headers
func segmentOf(packet []byte) ([]byte, bool) {
	switch {
	case len(packet) >= 20 && packet[0]>>4 == 4 && len(packet) >= int(packet[0]&0x0f)*4:
		return packet[int(packet[0]&0x0f)*4:], true
	case len(packet) >= 40 && packet[0]>>4 == 6:
		return packet[40:], true
	}
	return nil, false
}

// sessionPacket is an IP packet of src and dst around a transport segment
// whose checksum it fills over the pseudo header
func sessionPacket(src, dst netip.Addr, protocol byte, segment []byte) []byte {
	at := 6
	if protocol == unix.IPPROTO_TCP {
		at = 16
	}
	sum := checksum(segment, pseudoSum(src, dst, protocol, len(segment)))
	if protocol == unix.IPPROTO_UDP && sum == 0 {
		// RFC 768, a computed checksum of zero goes out as all ones
		sum = 0xffff
	}
	binary.BigEndian.PutUint16(segment[at:], sum)
	if src.Is4() {
		header := make([]byte, 20)
		header[0], header[8], header[9] = 0x45, 64, protocol
		binary.BigEndian.PutUint16(header[2:], uint16(20+len(segment)))
		copy(header[12:16], src.AsSlice())
		copy(header[16:20], dst.AsSlice())
		binary.BigEndian.PutUint16(header[10:], checksum(header, 0))
		return append(header, segment...)
	}
	header := make([]byte, 40)
	header[0], header[6], header[7] = 0x60, protocol, 64
	binary.BigEndian.PutUint16(header[4:], uint16(len(segment)))
	copy(header[8:24], src.AsSlice())
	copy(header[24:40], dst.AsSlice())
	return append(header, segment...)
}

func udpSegment(srcPort, dstPort uint16, payload []byte) []byte {
	segment := make([]byte, 8, 8+len(payload))
	binary.BigEndian.PutUint16(segment[0:], srcPort)
	binary.BigEndian.PutUint16(segment[2:], dstPort)
	binary.BigEndian.PutUint16(segment[4:], uint16(8+len(payload)))
	return append(segment, payload...)
}

func synSegment(srcPort, dstPort uint16) []byte {
	segment := make([]byte, 20)
	binary.BigEndian.PutUint16(segment[0:], srcPort)
	binary.BigEndian.PutUint16(segment[2:], dstPort)
	binary.BigEndian.PutUint32(segment[4:], sessionISN)
	segment[12], segment[13] = 5<<4, 0x02
	binary.BigEndian.PutUint16(segment[14:], 65535)
	return segment
}

func pseudoSum(src, dst netip.Addr, protocol byte, length int) uint32 {
	sum := uint32(protocol) + uint32(length)
	for _, address := range [][]byte{src.AsSlice(), dst.AsSlice()} {
		for i := 0; i+1 < len(address); i += 2 {
			sum += uint32(binary.BigEndian.Uint16(address[i:]))
		}
	}
	return sum
}

func checksum(data []byte, sum uint32) uint16 {
	for ; len(data) > 1; data = data[2:] {
		sum += uint32(binary.BigEndian.Uint16(data))
	}
	if len(data) == 1 {
		sum += uint32(data[0]) << 8
	}
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	return ^uint16(sum)
}

// ipCounters is the kernel's IP and IPv6 statistics as netstat prints them, a line each
func ipCounters(t *testing.T) []string {
	t.Helper()
	var lines []string
	for _, protocol := range []string{"ip", "ip6"} {
		out, err := exec.Command("netstat", "-s", "-p", protocol).CombinedOutput()
		if err != nil {
			t.Logf("netstat -s -p %s: %v", protocol, err)
			continue
		}
		lines = append(lines, strings.Split(strings.TrimSpace(string(out)), "\n")...)
	}
	return lines
}

// counterChanges is each line of after that differs from the line at its place in before
func counterChanges(before, after []string) []string {
	if len(before) != len(after) {
		return []string{fmt.Sprintf("the statistics went from %d lines to %d", len(before), len(after))}
	}
	var changed []string
	for i := range after {
		if after[i] != before[i] {
			changed = append(changed, strings.TrimSpace(after[i]))
		}
	}
	return changed
}
