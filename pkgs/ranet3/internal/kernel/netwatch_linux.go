// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/netlink"
)

// WatchNetwork opens the network watch over rtnetlink, one socket for its notifications and one for its reads
// mesh names this node's tun, whose addresses and routes never signal, and is empty on a node without one
// host and the shared watcher are darwin's alone, and a watcher passed here is left open
func WatchNetwork(_ Host, mesh string, _ Watcher) (*NetworkWatch, error) {
	conn, err := dialNetlink()
	if err != nil {
		return nil, err
	}
	var index uint32
	if mesh != "" {
		link, err := conn.link(0, mesh)
		if err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("kernel: look up interface %s: %w", mesh, err)
		}
		index = link.index
	}
	monitor, err := openMonitor("rtnetlink-netwatch", watchGroups, hostWakes(index))
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	host := hostReader{conn: conn, mesh: index}
	return newNetworkWatch(monitor.signal, host.read, func() error { return errors.Join(monitor.Close(), conn.Close()) }, watchSweep)
}

// watchGroups are the rtnetlink groups whose notifications can move what hostReader reads
const watchGroups = unix.RTMGRP_LINK | unix.RTMGRP_IPV4_IFADDR | unix.RTMGRP_IPV6_IFADDR | unix.RTMGRP_IPV4_ROUTE | unix.RTMGRP_IPV6_ROUTE

// hostWakes takes a notification that can change what hostReader reads
// a route outside main, which holds the reconciler's own table whenever that is another one, and anything on the mesh's device never wakes it
// nor does a route that is neither a default nor a neighborsRoute, since the read looks at no other and main may hold a full table
// a main default with a hop that does not read wakes it, since that hop may name any device
func hostWakes(mesh uint32) func(netlink.Message) bool {
	return func(message netlink.Message) bool {
		switch message.Kind {
		case unix.RTM_NEWLINK, unix.RTM_DELLINK:
			return len(message.Data) >= unix.SizeofIfInfomsg && outsideMesh(binary.NativeEndian.Uint32(message.Data[4:]), mesh)
		case unix.RTM_NEWADDR, unix.RTM_DELADDR:
			return len(message.Data) >= unix.SizeofIfAddrmsg && outsideMesh(binary.NativeEndian.Uint32(message.Data[4:]), mesh)
		case unix.RTM_NEWROUTE, unix.RTM_DELROUTE:
			if index, _ := neighborsRoute(message, mesh); index != 0 {
				return true
			}
			if len(message.Data) < unix.SizeofRtMsg || message.Data[1] != 0 {
				return false
			}
			oif, _ := routeHop(message, mesh)
			return notificationTable(message) == unix.RT_TABLE_MAIN && (oif != 0 || routeMalformed(message))
		}
		return false
	}
}

// outsideMesh reports whether index names a device other than the mesh's, where mesh 0 is a node without one
func outsideMesh(index, mesh uint32) bool { return mesh == 0 || index != mesh }

// hostReader reads the host's network through the watch's own request socket
type hostReader struct {
	conn *nlConn
	mesh uint32
}

func (h hostReader) read() (NetworkState, error) {
	links, err := h.conn.execute(unix.RTM_GETLINK, unix.NLM_F_DUMP, make([]byte, unix.SizeofIfInfomsg))
	if err != nil {
		return NetworkState{}, fmt.Errorf("kernel: dump links: %w", err)
	}
	up := upLinks(links, h.mesh)
	var state NetworkState
	for _, family := range []struct {
		af  uint8
		out *NetworkFamily
	}{{unix.AF_INET, &state.IPv4}, {unix.AF_INET6, &state.IPv6}} {
		body := make([]byte, unix.SizeofIfAddrmsg)
		body[0] = family.af
		addresses, err := h.conn.execute(unix.RTM_GETADDR, unix.NLM_F_DUMP, body)
		if err != nil {
			return NetworkState{}, fmt.Errorf("kernel: dump addresses: %w", err)
		}
		body = make([]byte, unix.SizeofRtMsg)
		body[0] = family.af
		routes, err := h.conn.execute(unix.RTM_GETROUTE, unix.NLM_F_DUMP, netlink.PutAttrU32(body, unix.RTA_TABLE, unix.RT_TABLE_MAIN))
		// main holding nothing yet ends its dump on ENOENT, as dumpTable reads an unwritten table
		if err != nil && !errors.Is(err, unix.ENOENT) {
			return NetworkState{}, fmt.Errorf("kernel: dump the main table: %w", err)
		}
		family.out.Links = upAddresses(addresses, family.af, up)
		addOnLink(family.out.Links, routes, h.mesh)
		family.out.Addresses = linkAddresses(family.out.Links)
		family.out.Default = upDefault(routes, family.af, up, h.mesh)
	}
	return state, nil
}

// upLinks names every link of a link dump that is up, the mesh's device left out
func upLinks(replies []netlink.Message, mesh uint32) map[uint32]string {
	up := make(map[uint32]string)
	for _, reply := range replies {
		if reply.Kind != unix.RTM_NEWLINK || len(reply.Data) < unix.SizeofIfInfomsg {
			continue
		}
		link := decodeLink(reply)
		if binary.NativeEndian.Uint32(reply.Data[8:])&unix.IFF_UP != 0 && outsideMesh(link.index, mesh) {
			up[link.index] = link.name
		}
	}
	return up
}

// upAddresses is each link in up with every global unicast address of one family an address dump holds on it, under the length ifa_prefixlen gives,
// apart from an IPv4 point-to-point address, held as a host with its far end's network in Peers
// an address still proving itself unique is not one a socket can send from yet
func upAddresses(replies []netlink.Message, family uint8, up map[uint32]string) []Link {
	held := make(map[uint32][]netip.Prefix, len(up))
	peers := make(map[uint32][]netip.Prefix)
	for _, reply := range replies {
		// a kernel without one family answers its dump with the other's entries
		if reply.Kind != unix.RTM_NEWADDR || len(reply.Data) < unix.SizeofIfAddrmsg || reply.Data[0] != family {
			continue
		}
		index := binary.NativeEndian.Uint32(reply.Data[4:])
		if _, ok := up[index]; !ok {
			continue
		}
		flags := uint32(reply.Data[2])
		var local, address netip.Addr
		for attr, value := range reply.Attributes(unix.SizeofIfAddrmsg) {
			switch attr {
			case unix.IFA_LOCAL:
				local, _ = addressFromBytes(value)
			case unix.IFA_ADDRESS:
				address, _ = addressFromBytes(value)
			case unix.IFA_FLAGS:
				if len(value) == 4 {
					flags = binary.NativeEndian.Uint32(value)
				}
			}
		}
		// IFA_ADDRESS is the far end on a point-to-point link, IFA_LOCAL this one
		if !local.IsValid() {
			local = address
		}
		if !local.IsGlobalUnicast() || flags&(unix.IFA_F_TENTATIVE|unix.IFA_F_DADFAILED) != 0 {
			continue
		}
		bits := int(reply.Data[1])
		if address.IsValid() && address != local {
			// IPv4 routes the far end's network under ifa_prefixlen and holds the local address alone, IPv6 the local address's network and the far end alone
			peer := netip.PrefixFrom(address, address.BitLen())
			if address.Is4() {
				peer, bits = netip.PrefixFrom(address, bits).Masked(), local.BitLen()
			}
			peers[index] = append(peers[index], peer)
		}
		held[index] = append(held[index], netip.PrefixFrom(local, bits))
	}
	out := make([]Link, 0, len(up))
	for index, name := range up {
		prefixes, far := held[index], peers[index]
		slices.SortFunc(prefixes, comparePrefixes)
		slices.SortFunc(far, comparePrefixes)
		out = append(out, Link{Name: name, Index: int(index), Prefixes: slices.Compact(prefixes), Peers: slices.Compact(far)})
	}
	slices.SortFunc(out, func(a, b Link) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// addOnLink gives links their OnLink by a dump of main, for each host address the longest neighborsRoute of its link that holds it
// an address from DHCPv6 is a host, and the network it is on comes from a router alone, RFC 5942 section 4
func addOnLink(links []Link, routes []netlink.Message, mesh uint32) {
	networks := make(map[int][]netip.Prefix)
	for _, route := range routes {
		if index, network := neighborsRoute(route, mesh); index != 0 {
			networks[int(index)] = append(networks[int(index)], network)
		}
	}
	for i := range links {
		for _, prefix := range links[i].Prefixes {
			longest := 0
			for _, network := range networks[links[i].Index] {
				if prefix.IsSingleIP() && network.Contains(prefix.Addr()) {
					longest = max(longest, network.Bits())
				}
			}
			if longest > 0 {
				links[i].OnLink = append(links[i].OnLink, netip.PrefixFrom(prefix.Addr(), longest))
			}
		}
	}
}

// neighborsRoute is the link and the network of an IPv6 route of main to a link's neighbors, and index 0 for any other route
// it is unicast, for every source, leaves by a live link outside the mesh without a gateway, and is neither a default nor a host
func neighborsRoute(route netlink.Message, mesh uint32) (uint32, netip.Prefix) {
	if len(route.Data) < unix.SizeofRtMsg || route.Data[0] != unix.AF_INET6 || route.Data[1] == 0 || route.Data[1] >= 128 || route.Data[2] != 0 ||
		route.Data[7] != unix.RTN_UNICAST || notificationTable(route) != unix.RT_TABLE_MAIN {
		return 0, netip.Prefix{}
	}
	index, gateway := routeHop(route, mesh)
	for attr, value := range route.Attributes(unix.SizeofRtMsg) {
		if network, ok := addressFromBytes(value); attr == unix.RTA_DST && ok && !gateway.IsValid() {
			return index, netip.PrefixFrom(network, int(route.Data[1]))
		}
	}
	return 0, netip.Prefix{}
}

// upDefault is the default of one family a dump of main holds leaving by a link in up, the one of lowest metric where there are several
func upDefault(replies []netlink.Message, family uint8, up map[uint32]string, mesh uint32) DefaultRoute {
	var best DefaultRoute
	var bestMetric uint32
	for _, reply := range replies {
		if reply.Kind != unix.RTM_NEWROUTE || len(reply.Data) < unix.SizeofRtMsg || reply.Data[0] != family {
			continue
		}
		dstLen, srcLen, kind := reply.Data[1], reply.Data[2], reply.Data[7]
		if dstLen != 0 || srcLen != 0 || kind != unix.RTN_UNICAST || notificationTable(reply) != unix.RT_TABLE_MAIN {
			continue
		}
		oif, gateway := routeHop(reply, mesh)
		name, ok := up[oif]
		if !ok {
			continue
		}
		var metric uint32
		for attr, value := range reply.Attributes(unix.SizeofRtMsg) {
			if attr == unix.RTA_PRIORITY && len(value) == 4 {
				metric = binary.NativeEndian.Uint32(value)
			}
		}
		if best.Interface == "" || metric < bestMetric {
			best, bestMetric = DefaultRoute{Interface: name, Gateway: gateway}, metric
		}
	}
	return best
}

// routeHop is the device and gateway of the first hop of a route outside the mesh that the kernel marks neither dead nor without carrier
// a route without such a hop answers device 0, and so does one with a malformed hop anywhere, after a live one too
func routeHop(message netlink.Message, mesh uint32) (uint32, netip.Addr) {
	var live routeNextHop
	found := false
	for hop, err := range routeNextHops(message) {
		if err != nil {
			return 0, netip.Addr{}
		}
		if !found && hop.index != 0 && outsideMesh(hop.index, mesh) && hop.flags&(unix.RTNH_F_DEAD|unix.RTNH_F_LINKDOWN) == 0 {
			live, found = hop, true
		}
	}
	return live.index, live.gateway
}

// routeMalformed reports whether a hop of a route does not read
func routeMalformed(message netlink.Message) bool {
	for _, err := range routeNextHops(message) {
		if err != nil {
			return true
		}
	}
	return false
}
