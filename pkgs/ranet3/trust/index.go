// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package trust

import (
	"crypto/ed25519"
	"fmt"
	"maps"
	"net/netip"
	"slices"

	"ranet3.com/pkgs/ranet3/identity"
)

// Index keeps only keyed nodes' endpoints with a wire identity, and every
// node's signed overlay addresses. It is immutable after construction. A
// caller must not mutate the document or returned slices.
type Index struct {
	nodes    map[identity.Identity]indexedNode
	order    []identity.Identity
	underlay []netip.Addr
	overlay  []netip.Prefix
	hosts    map[netip.Addr]identity.Identity
}

type indexedNode struct {
	key       ed25519.PublicKey
	targets   []Target
	addresses []netip.Addr
}

// Target names one peer endpoint and carries its address for dialing.
type Target struct {
	ID identity.Identity
	Endpoint
}

func NewIndex(document Document) (*Index, error) {
	if err := document.Validate(); err != nil {
		return nil, err
	}
	overlay, err := document.overlay()
	if err != nil {
		return nil, err
	}
	index := &Index{nodes: make(map[identity.Identity]indexedNode, len(document.Nodes)), order: make([]identity.Identity, 0, len(document.Nodes)), overlay: overlay, hosts: make(map[netip.Addr]identity.Identity)}
	for _, node := range document.Nodes {
		id, err := identity.Parse(node.Name)
		if err != nil {
			return nil, fmt.Errorf("trust: index node: %w", err)
		}
		entry := indexedNode{}
		for _, host := range node.Addresses {
			address := netip.MustParseAddr(host.Address)
			entry.addresses = append(entry.addresses, address)
			index.hosts[address] = id
		}
		if node.Key != nil {
			key, err := ParseAuthorityKey(*node.Key)
			if err != nil {
				return nil, fmt.Errorf("trust: index key of %s: %w", id, err)
			}
			entry.key = key.Public.(ed25519.PublicKey)
			for _, endpoint := range node.Endpoints {
				if endpoint.ID == nil {
					continue
				}
				entry.targets = append(entry.targets, Target{ID: id.At(*endpoint.ID), Endpoint: endpoint})
				if endpoint.Address != nil {
					if address, err := netip.ParseAddr(*endpoint.Address); err == nil {
						index.underlay = append(index.underlay, address)
					}
				}
			}
		}
		index.nodes[id] = entry
		index.order = append(index.order, id)
	}
	return index, nil
}

// Keyless reports a named node with no raw key, including its endpoint names.
func (x *Index) Keyless(id identity.Identity) bool {
	node, ok := x.nodes[id.Node()]
	return ok && len(node.key) == 0
}

// Key admits a node under its raw key, and an endpoint only if it has an id.
func (x *Index) Key(id identity.Identity) (ed25519.PublicKey, error) {
	node, ok := x.nodes[id.Node()]
	if !ok {
		return nil, fmt.Errorf("trust: %s is not in the document", id.Node())
	}
	if len(node.key) == 0 {
		return nil, fmt.Errorf("trust: node %s is admitted by no raw key", id.Node())
	}
	if id != id.Node() && !slices.ContainsFunc(node.targets, func(target Target) bool { return target.ID == id }) {
		return nil, fmt.Errorf("trust: node %s lists no endpoint %s", id.Node(), id)
	}
	return node.key, nil
}

// Targets returns a node's keyed, identified endpoints in document order, or
// the one endpoint named by id. A keyless node has no targets.
func (x *Index) Targets(id identity.Identity) []Target {
	node := x.nodes[id.Node()]
	if id == id.Node() {
		return node.targets
	}
	for i := range node.targets {
		if node.targets[i].ID == id {
			return node.targets[i : i+1]
		}
	}
	return nil
}

func (x *Index) Nodes() []identity.Identity { return x.order }

// Overlay is the signed overlay, nil where the document signs none
func (x *Index) Overlay() []netip.Prefix { return x.overlay }

// Addresses is the signed overlay addresses of a node, in document order
func (x *Index) Addresses(id identity.Identity) []netip.Addr { return x.nodes[id.Node()].addresses }

// Owner is the node a signed overlay address is allocated to
func (x *Index) Owner(address netip.Addr) (identity.Identity, bool) {
	owner, ok := x.hosts[address]
	return owner, ok
}

// Hosts is every host address the snapshot allocates, in address order
func (x *Index) Hosts() []netip.Addr {
	return slices.SortedFunc(maps.Keys(x.hosts), netip.Addr.Compare)
}

// Underlay returns only the literal addresses of endpoints that may be dialed.
func (x *Index) Underlay() []netip.Addr { return x.underlay }
