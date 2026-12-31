// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"errors"
	"fmt"
	"net/netip"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/netlink"
)

// ReadMainRoutes reads the part of each prefix of to that main's routes answer
// for now, through a socket of its own
func ReadMainRoutes(to []netip.Prefix) ([]MainRoutes, error) {
	conn, err := dialNetlink()
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	out := make([]MainRoutes, len(to))
	dumps := map[uint8][]netlink.Message{}
	for i, within := range to {
		family := uint8(unix.AF_INET)
		if within.Addr().Is6() {
			family = unix.AF_INET6
		}
		routes, read := dumps[family]
		if !read {
			if routes, err = dumpMain(conn, family); err != nil {
				return nil, err
			}
			dumps[family] = routes
		}
		out[i] = mainRoutes(routes, family, within)
	}
	return out, nil
}

// dumpMain reads main's routes of one family
func dumpMain(conn *nlConn, family uint8) ([]netlink.Message, error) {
	body := make([]byte, unix.SizeofRtMsg)
	body[0] = family
	routes, err := conn.execute(unix.RTM_GETROUTE, unix.NLM_F_DUMP, netlink.PutAttrU32(body, unix.RTA_TABLE, unix.RT_TABLE_MAIN))
	// main holding nothing yet ends its dump on ENOENT, as dumpTable reads an unwritten table
	if err != nil && !errors.Is(err, unix.ENOENT) {
		return nil, fmt.Errorf("kernel: dump the main table: %w", err)
	}
	return routes, nil
}

// mainRoutes is within's part of a dump of main in one family. A link-local, multicast or loopback destination is no part of what a
// route for within would carry, and a route from one source alone holds no prefix whole.
func mainRoutes(replies []netlink.Message, family uint8, within netip.Prefix) MainRoutes {
	var out MainRoutes
	for _, reply := range replies {
		if reply.Kind != unix.RTM_NEWROUTE || len(reply.Data) < unix.SizeofRtMsg || reply.Data[0] != family || notificationTable(reply) != unix.RT_TABLE_MAIN {
			continue
		}
		bits, sourced := int(reply.Data[1]), reply.Data[2] != 0
		for attr, value := range reply.Attributes(unix.SizeofRtMsg) {
			if attr != unix.RTA_DST {
				continue
			}
			destination, ok := addressFromBytes(value)
			switch {
			case !ok || destination.IsLinkLocalUnicast() || destination.IsMulticast() || destination.IsLoopback():
			case bits > within.Bits():
				if within.Contains(destination) {
					out.Inside++
				}
			case bits > 0 && bits > out.Over.Bits() && !sourced && netip.PrefixFrom(destination, bits).Contains(within.Addr()):
				out.Over = netip.PrefixFrom(destination, bits)
			}
		}
	}
	return out
}
