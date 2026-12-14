// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package trust

import (
	"fmt"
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
	hosts    prefixTable[holding]
	sharers  map[sharer]struct{}
}

// holding names who holds an entry, the place of its node in order, or for a
// shared entry the number its nodes have in sharers.
type holding struct {
	number int32
	shared bool
}

type sharer struct{ entry, node int32 }

type indexedNode struct {
	number    int32
	key       *indexedKey
	keys      map[DeviceAlgorithm]*indexedKey
	targets   []Target
	addresses []netip.Prefix
}

// indexedKey is one key of the document, which every record that enrolls it
// points to.
type indexedKey struct {
	DeviceVerifier
	shared bool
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
	index := &Index{nodes: make(map[identity.Identity]indexedNode, len(document.Nodes)), order: make([]identity.Identity, 0, len(document.Nodes)), overlay: overlay, sharers: make(map[sharer]struct{})}
	hosts := make(map[netip.Prefix]holding)
	var sharedEntries int32
	enrolled := make(map[string]*indexedKey)
	enroll := func(text string) (*indexedKey, error) {
		key, err := ParseNodeKey(text)
		if err != nil {
			return nil, err
		}
		// a record enrolls a key once, so a key met again is another record's too
		if held, again := enrolled[string(key.DER)]; again {
			held.shared = true
			return held, nil
		}
		held := &indexedKey{DeviceVerifier: key.DeviceVerifier}
		enrolled[string(key.DER)] = held
		return held, nil
	}
	for number, node := range document.Nodes {
		id, err := identity.Parse(node.Name)
		if err != nil {
			return nil, fmt.Errorf("trust: index node: %w", err)
		}
		entry := indexedNode{number: int32(number)}
		for _, host := range node.Addresses {
			prefix, err := host.prefix()
			if err != nil {
				return nil, fmt.Errorf("trust: index node %s: %w", id, err)
			}
			entry.addresses = append(entry.addresses, prefix)
			if !host.Shared {
				hosts[prefix] = holding{number: entry.number}
				continue
			}
			held, again := hosts[prefix]
			if !again {
				held = holding{number: sharedEntries, shared: true}
				hosts[prefix] = held
				sharedEntries++
			}
			index.sharers[sharer{entry: held.number, node: entry.number}] = struct{}{}
		}
		if node.Key != nil {
			key, err := enroll(*node.Key)
			if err != nil {
				return nil, fmt.Errorf("trust: index key of %s: %w", id, err)
			}
			entry.key = key
		}
		if len(node.Keys) != 0 {
			entry.keys = make(map[DeviceAlgorithm]*indexedKey, len(node.Keys))
			for _, text := range node.Keys {
				key, err := enroll(text)
				if err != nil {
					return nil, fmt.Errorf("trust: index key of %s: %w", id, err)
				}
				entry.keys[key.Algorithm] = key
			}
		}
		if entry.key != nil || len(entry.keys) != 0 {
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
	index.hosts = newPrefixTable(hosts)
	return index, nil
}

// Keyless reports a named node with no raw key, including its endpoint names.
func (x *Index) Keyless(id identity.Identity) bool {
	node, ok := x.nodes[id.Node()]
	return ok && node.key == nil && len(node.keys) == 0
}

// Keys admits a node under every key it enrolls, one for each algorithm in the order of DeviceAlgorithm, and an endpoint only if it has an id
func (x *Index) Keys(id identity.Identity) ([]DeviceVerifier, error) {
	node, ok := x.nodes[id.Node()]
	if !ok {
		return nil, fmt.Errorf("trust: %s is not in the document", id.Node())
	}
	var keys []DeviceVerifier
	for _, algorithm := range []DeviceAlgorithm{Ed25519, MLDSA44, MLDSA65, MLDSA87} {
		if node.key != nil && node.key.Algorithm == algorithm {
			keys = append(keys, node.key.DeviceVerifier)
		} else if key := node.keys[algorithm]; key != nil {
			keys = append(keys, key.DeviceVerifier)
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
	key, err := x.enrolled(id, algorithm)
	if err != nil {
		return DeviceVerifier{}, err
	}
	return key.DeviceVerifier, nil
}

// Exclusive reports whether no other record holds the key Verifier returns. It
// fails where Verifier does, since a key that is not enrolled is not shared
// either.
func (x *Index) Exclusive(id identity.Identity, algorithm DeviceAlgorithm) (bool, error) {
	key, err := x.enrolled(id, algorithm)
	if err != nil {
		return false, err
	}
	return !key.shared, nil
}

func (x *Index) enrolled(id identity.Identity, algorithm DeviceAlgorithm) (*indexedKey, error) {
	node, ok := x.nodes[id.Node()]
	if !ok {
		return nil, fmt.Errorf("trust: %s is not in the document", id.Node())
	}
	if id != id.Node() && !slices.ContainsFunc(node.targets, func(target Target) bool { return target.ID == id }) {
		return nil, fmt.Errorf("trust: node %s lists no endpoint %s", id.Node(), id)
	}
	if algorithm == Ed25519 && node.key != nil {
		return node.key, nil
	}
	if key := node.keys[algorithm]; key != nil {
		return key, nil
	}
	return nil, fmt.Errorf("trust: node %s has no %s key", id.Node(), mustDeviceName(algorithm))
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

// Addresses returns a node's allocated addresses and ranges in document order,
// an address as the prefix of its full length.
func (x *Index) Addresses(id identity.Identity) []netip.Prefix { return x.nodes[id.Node()].addresses }

// holder returns the longest entry that contains address, which alone decides
// who holds it.
func (x *Index) holder(address netip.Addr) (holding, bool) {
	// a prefix drops the zone, and a mapped address is none of the IPv6 overlay's
	if address.Zone() != "" || address.Is4In6() {
		return holding{}, false
	}
	entry, _, ok := x.hosts.longest(netip.PrefixFrom(address, address.BitLen()))
	return x.hosts.held[entry], ok
}

// Owner returns the one node that holds an address, and none where the entry
// that decides it is marked shared, however many nodes list that entry.
func (x *Index) Owner(address netip.Addr) (identity.Identity, bool) {
	held, ok := x.holder(address)
	if !ok || held.shared {
		return identity.Identity{}, false
	}
	return x.order[held.number], true
}

// Attests reports whether the node of an admitted keyed identity holds address,
// alone or as one of those that share it.
func (x *Index) Attests(id identity.Identity, address netip.Addr) bool {
	held, ok := x.holder(address)
	node, named := x.nodes[id.Node()]
	if !ok || !named {
		return false
	}
	if held.shared {
		if _, shares := x.sharers[sharer{entry: held.number, node: node.number}]; !shares {
			return false
		}
	} else if held.number != node.number {
		return false
	}
	_, err := x.Keys(id)
	return err == nil
}

// Underlay returns only the literal addresses of endpoints that may be dialed.
func (x *Index) Underlay() []netip.Addr { return x.underlay }
