// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"

	"ranet3.com/pkgs/ranet3/esp"
	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/internal/babel"
	"ranet3.com/pkgs/ranet3/internal/handoff"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/transport"
	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

// direct makes sessions over a link between this node and one its own traffic reaches through others
// two such nodes tell each other their addresses there in an exchange, an IKE SA between their overlay addresses
type direct struct {
	client  *Client
	speaker directSpeaker
	// ipv4 and ipv6 carry the exchanges of each family in the mesh
	ipv4, ipv6 *transport.OverlayHub
	// interfaceOf is net.InterfaceByName, which a test replaces
	interfaceOf func(string) (*net.Interface, error)
}

// directSpeaker has the calls direct sessions make on the speaker
type directSpeaker interface {
	// HostRouteExcludingHandoff returns the host route to addr that needs no direct session, which is there while one is preferred as well
	HostRouteExcludingHandoff(addr netip.Addr) (babel.RouteStat, bool)
}

func newDirect(c *Client, speaker directSpeaker) *direct {
	d := &direct{client: c, speaker: speaker, interfaceOf: net.InterfaceByName}
	d.ipv4, d.ipv6 = transport.NewOverlayHub(transport.Overlay{Own: d.owns, Send: d.send}), transport.NewOverlayHub(transport.Overlay{Own: d.owns, Send: d.send})
	return d
}

func (d *direct) close() error { return errors.Join(d.ipv4.Close(), d.ipv6.Close()) }

// owns reports whether address is one an exchange can reach this node at
func (d *direct) owns(address netip.Addr) bool {
	owner, ok := ownerOf(d.client.index(), address)
	return ok && owner == d.self()
}

// deliver takes a packet of an exchange from those a session brought, and reports whether inner was one
func (d *direct) deliver(inner []byte) bool {
	if d == nil {
		return false
	}
	if inner[0]>>4 == 4 {
		return d.ipv4.Deliver(inner)
	}
	return d.ipv6.Deliver(inner)
}

// errNoRoute is why a packet of an exchange never left
var errNoRoute = errors.New("no route")

// carrier is the session the ordinary route to an address leads over, since a direct one the route may prefer can be dead
// the speaker keeps the routes of a session a moment longer than the set does
func (d *direct) carrier(to netip.Addr) (*liveSession, error) {
	route, ok := d.speaker.HostRouteExcludingHandoff(to)
	if !ok {
		return nil, fmt.Errorf("%w to %s but over a direct session", errNoRoute, to)
	}
	set := d.client.sessions
	set.mu.Lock()
	defer set.mu.Unlock()
	via := set.live[route.Via]
	if via == nil {
		return nil, fmt.Errorf("%w: the session %s that leads to %s ended", errNoRoute, route.Via, to)
	}
	return via, nil
}

// send has the carrier of to take a packet of an exchange
func (d *direct) send(to netip.Addr, raw []byte) error {
	via, err := d.carrier(to)
	if err != nil {
		return err
	}
	peer, next := via.pmtu.peer, byte(esp.NextHeaderIPv6)
	if to.Is4() {
		next = esp.NextHeaderIPv4
	}
	if mtu := peer.MTU(); len(raw) > mtu {
		return fmt.Errorf("the session %s carries %d octets, and the exchange with %s needs %d", peer.ID, mtu, to, len(raw))
	}
	place, err := peer.ReserveRawOrDrop(raw, next)
	// a packet a full queue has no room for is lost as one on the way is, and IKE sends it again
	if errors.Is(err, netstack.ErrSendQueueFull) {
		return nil
	}
	if err != nil {
		return err
	}
	return place.Send()
}

func (d *direct) self() identity.Identity { return d.client.config().Node }

// host is the network of this host as an attempt reads it
func (d *direct) host() handoff.Host {
	view, network := d.client.serving.Load(), d.client.networkState()
	host := handoff.Host{
		Held:    slices.Concat(network.IPv4.Addresses, network.IPv6.Addresses, assignedAddresses(view.cfg)),
		Overlay: slices.Clone(view.index.Overlay()),
	}
	for _, prefix := range view.cfg.Overlay {
		host.Overlay = append(host.Overlay, prefix.Prefix)
	}
	links := func(spelling string, family kernel.NetworkFamily) handoff.Family {
		if !signsPort(view.index, view.cfg.Node, spelling, view.cfg.Link.Port) {
			return handoff.Family{}
		}
		out := handoff.Family{Default: family.Default.Interface}
		for _, link := range family.Links {
			if _, ok := linkInterface(d.interfaceOf, link.Name); ok {
				out.Links = append(out.Links, handoff.Link{Name: link.Name, Prefixes: link.Prefixes})
			}
		}
		return out
	}
	host.IPv4, host.IPv6 = links("ip4", network.IPv4), links("ip6", network.IPv6)
	return host
}

// signsPort reports whether x has an endpoint of node with port in the family spelling names
func signsPort(x *trustdoc.Index, node identity.Identity, spelling string, port uint16) bool {
	return slices.ContainsFunc(x.Targets(node.Node()), func(target trustdoc.Target) bool {
		return target.Family == spelling && target.Port == uint32(port)
	})
}

// signsAddress is signsPort for the family and the port of address
func signsAddress(x *trustdoc.Index, node identity.Identity, address netip.AddrPort) bool {
	spelling := "ip6"
	if address.Addr().Is4() {
		spelling = "ip4"
	}
	return signsPort(x, node, spelling, address.Port())
}

// ownKeys is the keys of node's record that no other record holds
// whoever holds another one can sign as each of its nodes, so it proves none of them
func ownKeys(x *trustdoc.Index, node identity.Identity) []trustdoc.DeviceVerifier {
	keys, err := x.Keys(node)
	if err != nil {
		return nil
	}
	return slices.DeleteFunc(keys, func(key trustdoc.DeviceVerifier) bool {
		alone, err := x.Exclusive(node, key.Algorithm)
		return err != nil || !alone
	})
}

// keys is the keys that count between this node and node under x
func (d *direct) keys(x *trustdoc.Index, node identity.Identity) (local []trustdoc.DeviceSigner, remote []trustdoc.DeviceVerifier) {
	own := ownKeys(x, d.self())
	for _, key := range d.client.privateKeys {
		if slices.ContainsFunc(own, key.Public().Equal) {
			local = append(local, key)
		}
	}
	return local, ownKeys(x, node)
}

// proves reports whether this node and node have such keys of one algorithm cap.crypto.ike.sig lists here
func (d *direct) proves(x *trustdoc.Index, node identity.Identity) bool {
	local, remote := d.keys(x, node)
	return slices.ContainsFunc(d.client.suites().Sig(), func(algorithm trustdoc.DeviceAlgorithm) bool {
		return slices.ContainsFunc(local, func(key trustdoc.DeviceSigner) bool { return key.Algorithm == algorithm }) &&
			slices.ContainsFunc(remote, func(key trustdoc.DeviceVerifier) bool { return key.Algorithm == algorithm })
	})
}

// addressesOf is the single addresses x gives node alone, in the order of its record
func addressesOf(x *trustdoc.Index, node identity.Identity) (single []netip.Addr) {
	for _, prefix := range x.Addresses(node) {
		if owner, ok := x.Owner(prefix.Addr()); prefix.IsSingleIP() && ok && owner == node.Node() {
			single = append(single, prefix.Addr())
		}
	}
	return single
}

// ownerOf is the node x gives address to as a single one
// it names no owner for an address in a signed range, to which a direct session brings no route
func ownerOf(x *trustdoc.Index, address netip.Addr) (identity.Identity, bool) {
	owner, ok := x.Owner(address)
	return owner, ok && slices.Contains(addressesOf(x, owner), address)
}

// endpointOf is the identity node takes on the link and in the exchange before it, the first endpoint of its record, whatever its family
func endpointOf(x *trustdoc.Index, node identity.Identity) (identity.Identity, bool) {
	targets := x.Targets(node.Node())
	if len(targets) == 0 {
		return identity.Identity{}, false
	}
	return targets[0].ID, true
}
