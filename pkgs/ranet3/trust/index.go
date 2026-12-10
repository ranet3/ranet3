// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package trust

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"

	"ranet3.com/pkgs/ranet3/identity"
)

// Index holds the validated allocations and enrolled keys of a snapshot.
// Callers must not mutate returned slices or the source document's endpoints.
type Index struct {
	nodes    map[identity.Identity]indexedNode
	order    []identity.Identity
	underlay []netip.Addr
	overlay  []netip.Prefix
	hosts    map[netip.Addr]identity.Identity
}

type indexedNode struct {
	key       DeviceVerifier
	keys      map[DeviceAlgorithm]DeviceVerifier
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
	var overlay []netip.Prefix
	for _, text := range document.Overlay {
		overlay = append(overlay, netip.MustParsePrefix(text))
	}
	index := &Index{nodes: make(map[identity.Identity]indexedNode, len(document.Nodes)), order: make([]identity.Identity, 0, len(document.Nodes)), overlay: overlay}
	for _, node := range document.Nodes {
		id, err := identity.Parse(node.Name)
		if err != nil {
			return nil, fmt.Errorf("trust: index node: %w", err)
		}
		entry := indexedNode{}
		for _, host := range node.Addresses {
			address := netip.MustParseAddr(host.Address)
			entry.addresses = append(entry.addresses, address)
			if index.hosts == nil {
				index.hosts = make(map[netip.Addr]identity.Identity)
			}
			index.hosts[address] = id
		}
		if node.Key != nil {
			key, err := ParseNodeKey(*node.Key)
			if err != nil {
				return nil, fmt.Errorf("trust: index key of %s: %w", id, err)
			}
			entry.key = key.DeviceVerifier
		}
		if len(node.Keys) != 0 {
			entry.keys = make(map[DeviceAlgorithm]DeviceVerifier, len(node.Keys))
			for _, text := range node.Keys {
				key, err := ParseNodeKey(text)
				if err != nil {
					return nil, fmt.Errorf("trust: index key of %s: %w", id, err)
				}
				entry.keys[key.Algorithm] = key.DeviceVerifier
			}
		}
		if entry.key.Key != nil || len(entry.keys) != 0 {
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
	return ok && node.key.Key == nil && len(node.keys) == 0
}

// Keys admits a node under every key it enrolls, one for each algorithm in the order of DeviceAlgorithm, and an endpoint only if it has an id
func (x *Index) Keys(id identity.Identity) ([]DeviceVerifier, error) {
	node, ok := x.nodes[id.Node()]
	if !ok {
		return nil, fmt.Errorf("trust: %s is not in the document", id.Node())
	}
	var keys []DeviceVerifier
	for _, algorithm := range []DeviceAlgorithm{Ed25519, MLDSA44, MLDSA65, MLDSA87} {
		if node.key.Key != nil && node.key.Algorithm == algorithm {
			keys = append(keys, node.key)
		} else if key := node.keys[algorithm]; key.Key != nil {
			keys = append(keys, key)
		}
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("trust: node %s enrolls no key", id.Node())
	}
	if id != id.Node() && !slices.ContainsFunc(node.targets, func(target Target) bool { return target.ID == id }) {
		return nil, fmt.Errorf("trust: node %s lists no endpoint %s", id.Node(), id)
	}
	return keys, nil
}

// Verifier returns the enrolled verifier for an algorithm and an admitted identity.
func (x *Index) Verifier(id identity.Identity, algorithm DeviceAlgorithm) (DeviceVerifier, error) {
	node, ok := x.nodes[id.Node()]
	if !ok {
		return DeviceVerifier{}, fmt.Errorf("trust: %s is not in the document", id.Node())
	}
	if id != id.Node() && !slices.ContainsFunc(node.targets, func(target Target) bool { return target.ID == id }) {
		return DeviceVerifier{}, fmt.Errorf("trust: node %s lists no endpoint %s", id.Node(), id)
	}
	if algorithm == Ed25519 && node.key.Key != nil {
		return node.key, nil
	}
	if key := node.keys[algorithm]; key.Key != nil {
		return key, nil
	}
	return DeviceVerifier{}, fmt.Errorf("trust: node %s has no %s key", id.Node(), mustDeviceName(algorithm))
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

// Overlay returns the signed prefixes, nil if none were signed.
func (x *Index) Overlay() []netip.Prefix { return x.overlay }

// Addresses returns a node's allocated addresses in document order.
func (x *Index) Addresses(id identity.Identity) []netip.Addr { return x.nodes[id.Node()].addresses }

// Owner returns the sole node allocated an address, when there is one.
func (x *Index) Owner(address netip.Addr) (identity.Identity, bool) {
	owner, ok := x.hosts[address]
	return owner, ok
}

// Attests reports an allocation to an admitted keyed identity.
func (x *Index) Attests(id identity.Identity, address netip.Addr) bool {
	owner, ok := x.Owner(address)
	if !ok || owner != id.Node() {
		return false
	}
	_, err := x.Keys(id)
	return err == nil
}

// Hosts returns a copy of the signed address ownership table.
func (x *Index) Hosts() map[netip.Addr]identity.Identity {
	if x.hosts == nil {
		return nil
	}
	return maps.Clone(x.hosts)
}

// Underlay returns only the literal addresses of endpoints that may be dialed.
func (x *Index) Underlay() []netip.Addr { return x.underlay }
