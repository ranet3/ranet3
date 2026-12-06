// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package trust

import (
	"fmt"
	"net/netip"
	"slices"

	"ranet3.com/pkgs/ranet3/identity"
)

// Index keeps only keyed nodes' endpoints with a wire identity. It is immutable
// after construction. A caller must not mutate the document or returned slices.
type Index struct {
	nodes    map[identity.Identity]indexedNode
	order    []identity.Identity
	underlay []netip.Addr
}

type indexedNode struct {
	key     DeviceVerifier
	keys    map[DeviceAlgorithm]DeviceVerifier
	targets []Target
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
	index := &Index{nodes: make(map[identity.Identity]indexedNode, len(document.Nodes)), order: make([]identity.Identity, 0, len(document.Nodes))}
	for _, node := range document.Nodes {
		id, err := identity.Parse(node.Name)
		if err != nil {
			return nil, fmt.Errorf("trust: index node: %w", err)
		}
		entry := indexedNode{}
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

// Underlay returns only the literal addresses of endpoints that may be dialed.
func (x *Index) Underlay() []netip.Addr { return x.underlay }
