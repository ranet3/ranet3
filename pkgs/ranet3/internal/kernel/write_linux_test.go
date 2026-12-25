// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/netlink"
)

// fakeNetlink stands in for the socket so what this backend writes can be read
// back without root. Every other check of the write path needs a real netlink
// socket and /dev/net/tun, so none of them runs in the nix sandbox.
type fakeNetlink struct {
	sent []struct {
		kind, flags uint16
		body        []byte
	}
	replies []netlink.Message
	err     error
}

func (f *fakeNetlink) execute(kind, flags uint16, body []byte) ([]netlink.Message, error) {
	f.sent = append(f.sent, struct {
		kind, flags uint16
		body        []byte
	}{kind, flags, body})
	return f.replies, f.err
}

func (f *fakeNetlink) link(uint32, string) (linkInfo, error) { return linkInfo{}, unix.ENODEV }

func (f *fakeNetlink) Close() error { return nil }

// managing is the part in the kill switch of a process that manages it, with no socket, for a platform over a recorded
// conversation whose Rules a test reads whole
func managing() *SwitchOwner { return &SwitchOwner{held: true} }

// switchless is that of a process on a kernel without nf_tables, for a reconciler over such a platform
func switchless() *SwitchOwner { return &SwitchOwner{unopened: unix.EPROTONOSUPPORT} }

func writePlatform(t *testing.T) (*netlinkPlatform, *fakeNetlink) {
	t.Helper()
	conn := &fakeNetlink{}
	plat := &netlinkPlatform{
		table: Table{ID: 200, Proto: DefaultProtocol}, rt: Runtime{Interface: "ranet0"},
		index:    7,
		conn:     conn,
		switched: managing(),
	}
	plat.openWatch = func() (addrWatch, error) { return &fakeWatch{}, nil }
	return plat, conn
}

// A retracted prefix is held as an unreachable route rather than removed, so
// traffic for it is answered with an error instead of following a covering
// route somewhere else. Installing it as an ordinary path would send that
// traffic out of the tun to a peer that no longer announces it.
func TestLinuxInstallsHoldAsUnreachableRoute(t *testing.T) {
	plat, conn := writePlatform(t)
	held := Route{Destination: netip.MustParsePrefix("2001:db8:1::/48"), Unreachable: true}
	if err := plat.AddRoute(held); err != nil {
		t.Fatalf("install the hold: %v", err)
	}
	if len(conn.sent) != 1 {
		t.Fatalf("the install wrote %d messages, want 1", len(conn.sent))
	}
	sent := conn.sent[0]
	if sent.kind != unix.RTM_NEWROUTE {
		t.Errorf("wrote message type %d, want RTM_NEWROUTE", sent.kind)
	}
	if sent.flags&unix.NLM_F_EXCL == 0 || sent.flags&unix.NLM_F_CREATE == 0 {
		t.Errorf("flags %#x: a replace takes over whatever sits at the same key, whoever wrote it", sent.flags)
	}
	if got := sent.body[7]; got != unix.RTN_UNREACHABLE {
		t.Errorf("the hold was written as route type %d, want RTN_UNREACHABLE", got)
	}
	// A route that resolves to an error has no output interface: fib_check_nh
	// is not consulted for one, and naming a device makes the kernel refuse it.
	for attr := range (netlink.Message{Kind: unix.RTM_NEWROUTE, Data: sent.body}).Attributes(unix.SizeofRtMsg) {
		if attr == unix.RTA_OIF {
			t.Error("the hold names an output interface, which the kernel refuses")
		}
	}

	// A path to the same prefix is not a hold, and is written as one.
	plat, conn = writePlatform(t)
	if err := plat.AddRoute(Route{Destination: held.Destination}); err != nil {
		t.Fatalf("install the path: %v", err)
	}
	if got := conn.sent[0].body[7]; got != unix.RTN_UNICAST {
		t.Errorf("a path was written as route type %d, want RTN_UNICAST", got)
	}
}

// a throw route goes out as RTN_THROW with no device, and reads back as itself
// from the dump of either family, an IPv6 one naming lo as its device
func TestLinuxWritesAndReadsAThrowRoute(t *testing.T) {
	for _, destination := range []string{"203.0.113.128/25", "2001:db8:c:8000::/49"} {
		plat, conn := writePlatform(t)
		thrown := Route{Destination: netip.MustParsePrefix(destination), Throw: true, Metric: holdMetric}
		if err := plat.AddRoute(thrown); err != nil {
			t.Fatalf("install the throw route: %v", err)
		}
		sent := conn.sent[0].body
		if sent[7] != unix.RTN_THROW {
			t.Errorf("%s was written as route type %d, want RTN_THROW", thrown, sent[7])
		}
		dumped := slices.Clone(sent)
		for attr := range (netlink.Message{Kind: unix.RTM_NEWROUTE, Data: sent}).Attributes(unix.SizeofRtMsg) {
			if attr == unix.RTA_OIF {
				t.Errorf("%s names an output device", thrown)
			}
		}
		if thrown.Destination.Addr().Is6() {
			dumped = netlink.PutAttrU32(dumped, unix.RTA_OIF, 1)
		}
		got, ok := plat.decodeRoute(netlink.Message{Kind: unix.RTM_NEWROUTE, Data: dumped})
		if !ok || got != thrown {
			t.Errorf("%s read back as %v (kept %v)", thrown, got, ok)
		}
	}
}

// A prefix another writer already holds is reported as skipped rather than as
// a failure. Reported as a failure it would put the whole pass into backoff
// over a key no retry can free, once per pass, for the life of the process.
// Each route's warning comes once while its key stays held, two routes held in
// one pass among them, and again once the key was free for a pass and is taken
// anew.
func TestLinuxReportsOccupiedRouteAsSkipped(t *testing.T) {
	logs := captureKernelLogs(t)
	plat, conn := writePlatform(t)
	routes := []Route{
		{Destination: netip.MustParsePrefix("2001:db8:2::/48")},
		{Destination: netip.MustParsePrefix("2001:db8:3::/48")},
	}
	for pass, c := range []struct {
		held   bool
		warned int
	}{{true, 1}, {true, 1}, {false, 1}, {true, 2}} {
		conn.err = nil
		if _, err := plat.Routes(); err != nil {
			t.Fatalf("pass %d: dump: %v", pass, err)
		}
		if c.held {
			conn.err = unix.EEXIST
		}
		for _, route := range routes {
			err := plat.AddRoute(route)
			if c.held && !errors.Is(err, errRouteSkipped) {
				t.Errorf("pass %d reported %v for %s, want the route reported as not installed", pass, err, route)
			}
			if !c.held && err != nil {
				t.Fatalf("pass %d: install of %s after the key freed: %v", pass, route, err)
			}
		}
		for _, route := range routes {
			got := 0
			for line := range strings.Lines(logs.String()) {
				if strings.Contains(line, "another writer holds") && strings.Contains(line, route.Destination.String()) {
					got++
				}
			}
			if got != c.warned {
				t.Errorf("after pass %d %s was reported %d times, want %d", pass, route, got, c.warned)
			}
		}
	}
}

// Withdrawing matches on this reconciler's own protocol, so a route another
// writer put at the same prefix stays.
func TestLinuxWithdrawalNamesOurOwnProtocol(t *testing.T) {
	plat, conn := writePlatform(t)
	if err := plat.DelRoute(Route{Destination: netip.MustParsePrefix("2001:db8:3::/48")}); err != nil {
		t.Fatalf("withdraw: %v", err)
	}
	if len(conn.sent) != 1 || conn.sent[0].kind != unix.RTM_DELROUTE {
		t.Fatalf("the withdrawal wrote %d messages", len(conn.sent))
	}
	if got := conn.sent[0].body[5]; got != DefaultProtocol {
		t.Errorf("the withdrawal named protocol %d, want this reconciler's own %d", got, DefaultProtocol)
	}
	// A route that is already gone is not an error: the reconciler and the
	// kernel disagreeing about one is ordinary and self-correcting.
	plat, conn = writePlatform(t)
	conn.err = unix.ESRCH
	if err := plat.DelRoute(Route{Destination: netip.MustParsePrefix("2001:db8:4::/48")}); err != nil {
		t.Errorf("withdrawing a route that was already gone reported %v", err)
	}
}

// foreignWriters reports another routing daemon exporting into the
// table this reconciler owns, which on the fleet means BIRD and this node
// each displacing the other's routes and waking each other's scan. It dumps
// both families and had no test of any kind: the classifier it calls was
// covered, the dump around it was not, so it could have asked for one family,
// or for the wrong table, unnoticed.
func TestLinuxForeignWritersDumpsBothFamilies(t *testing.T) {
	plat, conn := writePlatform(t)
	const ourTable, ourProtocol = 200, DefaultProtocol
	conn.replies = []netlink.Message{
		// Somebody else exporting into our table, which this reports.
		routeDump(ourTable, 187, unix.RTN_UNICAST, 7, netip.MustParsePrefix("10.99.0.0/24")),
		// Our own routes, which are not foreign.
		routeDump(ourTable, ourProtocol, unix.RTN_UNICAST, 7, netip.MustParsePrefix("10.99.1.0/24")),
	}
	got, err := plat.foreignWriters()
	if err != nil {
		t.Fatalf("dump: %v", err)
	}
	if len(got) != 1 || got[0] != "isis (187)" {
		t.Errorf("reported protocols %v, want just the one writing into our table", got)
	}
	var families []uint8
	for _, sent := range conn.sent {
		if sent.kind == unix.RTM_GETROUTE && sent.flags&unix.NLM_F_DUMP != 0 {
			families = append(families, sent.body[0])
		}
	}
	if !slices.Contains(families, uint8(unix.AF_INET)) || !slices.Contains(families, uint8(unix.AF_INET6)) {
		t.Errorf("the dump asked for families %v, want both AF_INET and AF_INET6", families)
	}
}

// both dumps of the table name it
// the one reading routes back names the protocol too
// the kernel then filters them
// unfiltered, every pass read every route on the host, a full table in main included
// the configured table is 201 rather than the default
// a dump asking for the default table then names the wrong one
func TestLinuxDumpsCarryTheTableFilter(t *testing.T) {
	plat, conn := writePlatform(t)
	plat.table.ID = 201
	if _, err := plat.Routes(); err != nil {
		t.Fatal(err)
	}
	if _, err := plat.foreignWriters(); err != nil {
		t.Fatal(err)
	}
	if len(conn.sent) != 4 {
		t.Fatalf("the two reads sent %d requests, want a dump per family each", len(conn.sent))
	}
	for i, sent := range conn.sent {
		// the census asks for every protocol in the table
		protocol := uint8(DefaultProtocol)
		if i >= 2 {
			protocol = 0
		}
		if sent.kind != unix.RTM_GETROUTE || sent.flags&unix.NLM_F_DUMP == 0 || sent.body[5] != protocol {
			t.Errorf("request %d is type %d, flags %#x and protocol %d, want a route dump of protocol %d", i, sent.kind, sent.flags, sent.body[5], protocol)
		}
		table := uint32(0)
		for kind, value := range (netlink.Message{Data: sent.body}).Attributes(unix.SizeofRtMsg) {
			if kind == unix.RTA_TABLE && len(value) == 4 {
				table = binary.NativeEndian.Uint32(value)
			}
		}
		if table != 201 {
			t.Errorf("request %d names table %d, want 201", i, table)
		}
	}
}

// endingOn is a socket on which the kernel ends every request with errno, which the leaf's collect returns as the error with
// no replies
type endingOn unix.Errno

func (e endingOn) execute(uint16, uint16, []byte) ([]netlink.Message, error) {
	return nil, unix.Errno(e)
}

func (endingOn) link(uint32, string) (linkInfo, error) { return linkInfo{}, unix.ENODEV }
func (endingOn) Close() error                          { return nil }

// a table nothing has written yet does not exist
// the kernel ends a dump filtered on it with ENOENT, which every fresh node meets
// the table's own two dumps read that as an empty table
// an ENOENT ending any other dump stays the failure it is
func TestLinuxReadsATableNothingWroteAsEmpty(t *testing.T) {
	plat, _ := writePlatform(t)
	plat.conn = endingOn(unix.ENOENT)
	if routes, err := plat.Routes(); err != nil || len(routes) != 0 {
		t.Errorf("a table that does not exist yet read as %v and %v, want it empty", routes, err)
	}
	if writers, err := plat.foreignWriters(); err != nil || len(writers) != 0 {
		t.Errorf("the census of a table that does not exist yet read as %v and %v, want nobody", writers, err)
	}
	if _, err := plat.Addrs(); !errors.Is(err, unix.ENOENT) {
		t.Errorf("an address dump ending on ENOENT read as %v, want the errno", err)
	}
	if _, err := plat.Rules(); !errors.Is(err, unix.ENOENT) {
		t.Errorf("a rule dump ending on ENOENT read as %v, want the errno", err)
	}
}

// both address dumps name the tun, so the kernel dumps that device alone
// a tun the kernel no longer holds ends the dump on ENODEV, which reads as no addresses, so the withdraw after the tun
// closed releases nothing and returns no error
func TestLinuxAddressDumpsNameTheTun(t *testing.T) {
	plat, conn := writePlatform(t)
	if _, err := plat.Addrs(); err != nil {
		t.Fatal(err)
	}
	if len(conn.sent) != 2 {
		t.Fatalf("the read sent %d requests, want an address dump per family", len(conn.sent))
	}
	for i, family := range []uint8{unix.AF_INET, unix.AF_INET6} {
		sent := conn.sent[i]
		if index := binary.NativeEndian.Uint32(sent.body[4:]); sent.kind != unix.RTM_GETADDR || sent.flags&unix.NLM_F_DUMP != unix.NLM_F_DUMP || sent.body[0] != family || index != plat.index {
			t.Errorf("request %d is type %d, flags %#x, family %d and interface %d, want an address dump of family %d on interface %d", i, sent.kind, sent.flags, sent.body[0], index, family, plat.index)
		}
	}
	plat.conn = endingOn(unix.ENODEV)
	if addresses, err := plat.Addrs(); err != nil || len(addresses) != 0 {
		t.Errorf("an address dump of a tun the kernel no longer holds read as %v and %v, want no addresses and no error", addresses, err)
	}
}

// The report reaches an operator through slog, whose text handler quotes
// anything shaped like a byte slice rather than listing it, so a []uint8 of
// protocols 2 and 12 arrived on a live fleet node as protocols="\x02\f" and
// told nobody anything. Rendering therefore belongs to this report rather than
// to its caller, and this asserts the line as printed.
func TestForeignWriterReportRendersReadably(t *testing.T) {
	plat, conn := writePlatform(t)
	conn.replies = []netlink.Message{
		routeDump(200, unix.RTPROT_BIRD, unix.RTN_UNICAST, 7, netip.MustParsePrefix("10.99.0.0/24")),
		routeDump(200, unix.RTPROT_KERNEL, unix.RTN_UNICAST, 7, netip.MustParsePrefix("10.99.1.0/24")),
	}
	writers, err := plat.foreignWriters()
	if err != nil {
		t.Fatalf("dump: %v", err)
	}
	var out bytes.Buffer
	slog.New(slog.NewTextHandler(&out, nil)).Warn("sharing", "protocols", strings.Join(writers, ", "))
	line := out.String()
	for _, want := range []string{"bird (12)", "kernel (2)"} {
		if !strings.Contains(line, want) {
			t.Errorf("the report printed %q, want it to name %s", line, want)
		}
	}
	// The defect printed the numbers as raw bytes, and every protocol worth
	// reporting lands on a control character under that spelling.
	if strings.ContainsFunc(line, func(r rune) bool { return r < 0x20 && r != '\n' }) {
		t.Errorf("the report printed %q, carrying the protocol numbers as bytes rather than as text", line)
	}
}

// An unclaimed number has no name to print, and dropping it rather than
// printing the number would hide the writer the report exists to name.
func TestForeignWriterReportNamesAnUnclaimedProtocolByNumber(t *testing.T) {
	if got, want := protocolLabel(155), "155"; got != want {
		t.Errorf("protocol 155 printed as %q, want %q", got, want)
	}
	if got, want := protocolLabel(unix.RTPROT_BABEL), "babel (42)"; got != want {
		t.Errorf("babel printed as %q, want %q", got, want)
	}
}

// On linux the space this reconciler owns is a routing table, which an
// operator reads in the startup line and what the policy rules look up.
func TestLinuxOwnsATable(t *testing.T) {
	plat, _ := writePlatform(t)
	if got := plat.where(plat.table); got != "table 200 protocol 155" {
		t.Errorf("linux reports %q, want the table it owns", got)
	}
}

// a pass whose dump fails reaches no AddRoute, so it ends no window, and the
// pass after it meets the same foreign key without a second warning
func TestLinuxKeepsTheRefusalRecordThroughAFailedDump(t *testing.T) {
	logs := captureKernelLogs(t)
	plat, conn := writePlatform(t)
	held := Route{Destination: netip.MustParsePrefix("2001:db8:2::/48")}
	refuse := func(pass int) {
		conn.err = nil
		if _, err := plat.Routes(); err != nil {
			t.Fatalf("pass %d: dump: %v", pass, err)
		}
		conn.err = unix.EEXIST
		if err := plat.AddRoute(held); !errors.Is(err, errRouteSkipped) {
			t.Fatalf("pass %d: the refused install reported %v", pass, err)
		}
	}
	refuse(0)
	conn.err = errors.New("netlink says no")
	if _, err := plat.Routes(); err == nil {
		t.Fatal("a failed dump reported success")
	}
	refuse(2)
	if got := bytes.Count(logs.Bytes(), []byte("another writer holds")); got != 1 {
		t.Errorf("the route was reported %d times across a failed dump, want once", got)
	}
}

// a read's mark goes out as RTA_MARK on its own lookup alone, so a marked read
// walks the rules the underlay's packets walk while its reply read and an
// unmarked read walk those of every other packet
func TestBatchSendsAReadsMarkOnItsLookupAlone(t *testing.T) {
	answer := make([]byte, unix.SizeofRtMsg)
	answer[0], answer[7] = unix.AF_INET, unix.RTN_UNICAST
	answer = netlink.PutAttrU32(answer, unix.RTA_OIF, 3)
	conn := &fakeNetlink{replies: []netlink.Message{{Kind: unix.RTM_NEWROUTE, Data: answer}}}
	const mark = 0x72
	reads := []RouteRead{
		{Source: netip.MustParseAddr("198.51.100.10"), Destination: netip.MustParseAddr("203.0.113.70"), Mark: mark, Reply: true},
		{Destination: netip.MustParseAddr("192.0.2.2")},
	}
	if _, err := routeGetBatch(conn, reads); err != nil {
		t.Fatalf("batch: %v", err)
	}
	var lookups [][]byte
	for _, sent := range conn.sent {
		if sent.kind == unix.RTM_GETROUTE {
			lookups = append(lookups, sent.body)
		}
	}
	if len(lookups) != 3 {
		t.Fatalf("the batch sent %d lookups, want the marked read, its reply and the unmarked read", len(lookups))
	}
	for i, want := range []uint32{mark, 0, 0} {
		var got uint32
		for attr, value := range (netlink.Message{Kind: unix.RTM_GETROUTE, Data: lookups[i]}).Attributes(unix.SizeofRtMsg) {
			if attr == unix.RTA_MARK && len(value) == 4 {
				got = binary.NativeEndian.Uint32(value)
			}
		}
		if got != want {
			t.Errorf("lookup %d carried mark %#x, want %#x", i, got, want)
		}
	}
}

// linkedNetlink holds the links of names, but made's, which a device made since
// its first lookup holds from its second on. It answers a lookup of a
// destination routes holds with that route and every other request with route,
// recording each request and each index looked up
type linkedNetlink struct {
	fakeNetlink
	names  map[uint32]string
	made   uint32
	route  []byte
	routes map[netip.Addr][]byte
	looked []uint32
}

func (f *linkedNetlink) execute(kind, flags uint16, body []byte) ([]netlink.Message, error) {
	f.fakeNetlink.execute(kind, flags, body)
	route := f.route
	if dst, _ := lookupOf(body); kind == unix.RTM_GETROUTE && f.routes[dst] != nil {
		route = f.routes[dst]
	}
	return []netlink.Message{{Kind: unix.RTM_NEWROUTE, Data: route}}, nil
}

func (f *linkedNetlink) link(index uint32, _ string) (linkInfo, error) {
	name, held := f.names[index]
	if index == f.made && !slices.Contains(f.looked, index) {
		held = false
	}
	f.looked = append(f.looked, index)
	if !held {
		return linkInfo{}, unix.ENODEV
	}
	return linkInfo{index: index, name: name}, nil
}

// lookupsSent is each RTM_GETROUTE f was sent, as its RTA_DST and its RTA_OIF, 0 where it carried none
func (f *linkedNetlink) lookupsSent() []string {
	var sent []string
	for _, request := range f.sent {
		if request.kind == unix.RTM_GETROUTE {
			dst, oif := lookupOf(request.body)
			sent = append(sent, fmt.Sprintf("%s oif %d", dst, oif))
		}
	}
	return sent
}

// lookupOf is the RTA_DST and the RTA_OIF of an RTM_GETROUTE's body, 0 where it carries none
func lookupOf(body []byte) (dst netip.Addr, oif uint32) {
	for attr, value := range (netlink.Message{Kind: unix.RTM_GETROUTE, Data: body}).Attributes(unix.SizeofRtMsg) {
		switch attr {
		case unix.RTA_DST:
			dst, _ = addressFromBytes(value)
		case unix.RTA_OIF:
			oif = binary.NativeEndian.Uint32(value)
		}
	}
	return dst, oif
}

// a read's interface goes out as RTA_OIF on its own lookup alone and is named
// by a lookup of its index, as the hops are, each index looked up once and the
// links never dumped, and a read naming an interface no device holds answers
// ENODEV with no lookup sent, in both families, but for an IPv6 pair's, which
// is asked. A hop out of a device made since the reads named it is asked again
// and named
func TestBatchSendsAReadsInterfaceOnItsLookupAlone(t *testing.T) {
	routeOut := func(index uint32) []byte {
		route := make([]byte, unix.SizeofRtMsg)
		route[0], route[7] = unix.AF_INET, unix.RTN_UNICAST
		return netlink.PutAttrU32(route, unix.RTA_OIF, index)
	}
	conn := &linkedNetlink{
		names:  map[uint32]string{2: "eth0", 9: "wg0"},
		made:   9,
		route:  routeOut(2),
		routes: map[netip.Addr][]byte{addr("203.0.113.73"): routeOut(9)},
	}
	reads := []RouteRead{
		{Source: addr("198.51.100.10"), Destination: addr("203.0.113.70"), OIF: 2, Mark: 0x72},
		{Destination: addr("203.0.113.70"), Mark: 0x72},
		{Source: addr("2001:db8:a::10"), Destination: addr("2001:db8:400::8"), OIF: 9, Pair: true, Mark: 0x72},
		{Source: addr("198.51.100.10"), Destination: addr("203.0.113.71"), OIF: 9, Mark: 0x72},
		{Source: addr("198.51.100.10"), Destination: addr("203.0.113.72"), OIF: 9, Pair: true, Mark: 0x72},
		{Source: addr("2001:db8:a::10"), Destination: addr("2001:db8:400::7"), OIF: 9, Mark: 0x72},
		{Destination: addr("203.0.113.73"), Mark: 0x72},
	}
	answers, err := routeGetBatch(conn, reads)
	if err != nil {
		t.Fatalf("batch: %v", err)
	}
	if want := []string{"203.0.113.70 oif 2", "203.0.113.70 oif 0", "2001:db8:400::8 oif 9", "203.0.113.73 oif 0"}; !slices.Equal(conn.lookupsSent(), want) {
		t.Errorf("the batch sent the lookups %q, want %q", conn.lookupsSent(), want)
	}
	dumps := 0
	for _, request := range conn.sent {
		if request.kind == unix.RTM_GETLINK {
			dumps++
		}
	}
	if dumps != 0 {
		t.Errorf("the batch dumped the links %d times, want never", dumps)
	}
	if want := []uint32{2, 9, 9}; !slices.Equal(conn.looked, want) {
		t.Errorf("the batch looked up the links of indexes %v, want %v", conn.looked, want)
	}
	if answers[0].Err != nil || answers[0].OIF != "eth0" || answers[1].Err != nil || answers[1].OIF != "" {
		t.Errorf("the reads naming a held interface and none answered %+v and %+v, want routes, the first out of eth0", answers[0], answers[1])
	}
	if errors.Is(answers[2].Err, unix.ENODEV) || answers[2].OIF != "" {
		t.Errorf("an IPv6 pair's read naming interface 9, which no link holds, answered %+v, want the kernel's answer", answers[2])
	}
	for _, gone := range answers[3:6] {
		if !errors.Is(gone.Err, unix.ENODEV) || gone.OIF != "" {
			t.Errorf("a read naming interface 9, which no link holds, answered %+v, want ENODEV", gone)
		}
	}
	if made := answers[6]; made.Err != nil || len(made.Route.NextHops) != 1 || made.Route.NextHops[0].Device != "wg0" {
		t.Errorf("a read routed out of interface 9, which a device made since holds, answered %+v and %v, want a route out of wg0", made.Route, made.Err)
	}
}
