// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"net"
	"net/netip"
	"slices"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/internal/handoff"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

// direct makes sessions over a link between this node and one its own traffic reaches through others
type direct struct {
	client *Client
	// interfaceOf is net.InterfaceByName, which a test replaces
	interfaceOf func(string) (*net.Interface, error)
}

func newDirect(c *Client) *direct {
	return &direct{client: c, interfaceOf: net.InterfaceByName}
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
