// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package trust

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"ranet3.com/pkgs/ranet3/identity"
)

// The field order is also the authored JSON member order.
type Document struct {
	Nodes   []Node   `json:"nodes"`
	Overlay []string `json:"overlay,omitempty"`
}

type Node struct {
	Addresses []HostAddress `json:"addresses,omitempty"`
	Endpoints []Endpoint    `json:"endpoints"`
	Key       *string       `json:"key,omitempty"`
	Keys      []string      `json:"keys,omitempty"`
	Name      string        `json:"name"`
}

// HostAddress is an overlay address or a masked range of them. Several nodes
// may list the same one only where each marks it shared.
type HostAddress struct {
	Address string `json:"address" cbor:"1,keyasint"`
	Shared  bool   `json:"shared,omitzero" cbor:"2,keyasint,omitempty"`
}

var errHostAddresses = fmt.Errorf("trust: document lists more than %d overlay addresses and ranges", MaxHostAddresses)
var errEndpoints = fmt.Errorf("trust: document lists more than %d endpoints", MaxEndpoints)
var errNodes = fmt.Errorf("trust: nodes must be present and have at most %d entries", MaxEntries)
var errOverlay = fmt.Errorf("trust: overlay must be omitted or have between 1 and %d prefixes", MaxEntries)

// errKeys refuses a node that lists more keys than there are algorithms for them.
func errKeys(name string) error { return fmt.Errorf("trust: node %q has too many keys", name) }

// DuplicateHostError identifies two nodes allocated the same address or range,
// an address as the prefix of its full length.
type DuplicateHostError struct {
	Entry        netip.Prefix
	Owner, Other string
	// the places of the two nodes in the document
	ownerNumber, otherNumber int
}

func (e *DuplicateHostError) Error() string {
	return fmt.Sprintf("trust: overlay %s is allocated to both %q and %q", hostText(e.Entry), e.Owner, e.Other)
}

func hostText(entry netip.Prefix) string {
	if entry.IsSingleIP() {
		return "address " + entry.Addr().String()
	}
	return "range " + entry.String()
}

func (h HostAddress) prefix() (netip.Prefix, error) {
	if !strings.Contains(h.Address, "/") {
		address, err := netip.ParseAddr(h.Address)
		if err != nil || address.String() != h.Address || address.Zone() != "" || address.Is4In6() {
			return netip.Prefix{}, fmt.Errorf("has address %q, which is not a canonical address", h.Address)
		}
		return netip.PrefixFrom(address, address.BitLen()), nil
	}
	entry, ok := canonicalPrefix(h.Address)
	if !ok {
		return netip.Prefix{}, fmt.Errorf("has range %q, which is not a canonical masked prefix", h.Address)
	}
	if entry.IsSingleIP() {
		return netip.Prefix{}, fmt.Errorf("has range %q of one address, write %q", h.Address, entry.Addr())
	}
	return entry, nil
}

func canonicalPrefix(text string) (netip.Prefix, bool) {
	prefix, err := netip.ParsePrefix(text)
	return prefix, err == nil && prefix.String() == text && prefix.Masked() == prefix && !prefix.Addr().Is4In6()
}

type Endpoint struct {
	Address *string `json:"address,omitempty" cbor:"3,keyasint,omitempty"`
	Family  string  `json:"family" cbor:"2,keyasint"`
	ID      *string `json:"id,omitempty" cbor:"1,keyasint,omitempty"`
	Port    uint32  `json:"port" cbor:"4,keyasint"`
}

func (d Document) Validate() error {
	return d.validate(prefixTable[bool].longest)
}

type overlayLookup func(prefixTable[bool], netip.Prefix) (netip.Prefix, int, bool)

func (d Document) validate(lookup overlayLookup) error {
	if d.Nodes == nil || len(d.Nodes) > MaxEntries {
		return errNodes
	}
	addresses, endpoints := 0, 0
	for _, node := range d.Nodes {
		addresses += len(node.Addresses)
		endpoints += len(node.Endpoints)
	}
	if addresses > MaxHostAddresses {
		return errHostAddresses
	}
	if endpoints > MaxEndpoints {
		return errEndpoints
	}
	overlay, err := d.overlay()
	if err != nil {
		return err
	}
	allocations := make(map[netip.Prefix]allocation, addresses)
	names := make(map[string]bool, len(d.Nodes))
	keyOwners := make(map[string]string)
	for number, node := range d.Nodes {
		if err := printable(node.Name); err != nil {
			return fmt.Errorf("trust: node name: %w", err)
		}
		id, err := identity.Parse(node.Name)
		if err != nil || id.String() != node.Name || id.Node() != id {
			return fmt.Errorf("trust: invalid canonical node name %q", node.Name)
		}
		if err := id.ValidateDN(); err != nil {
			return fmt.Errorf("trust: node name %q: %w", node.Name, err)
		}
		folded := strings.ToLower(node.Name)
		if names[folded] {
			return fmt.Errorf("trust: duplicate node name %q under ASCII case folding", node.Name)
		}
		names[folded] = true
		if err := d.validateAddresses(number, overlay, lookup, allocations); err != nil {
			return err
		}
		if len(node.Keys) > int(MLDSA87) {
			return errKeys(node.Name)
		}
		var seen [MLDSA87 + 1]bool
		organization, _ := id.NodeParts()
		count := len(node.Keys)
		if node.Key != nil {
			count++
		}
		for i := range count {
			var text string
			legacy := node.Key != nil && i == 0
			if legacy {
				text = *node.Key
			} else if node.Key != nil {
				text = node.Keys[i-1]
			} else {
				text = node.Keys[i]
			}
			key, err := ParseNodeKey(text)
			if err != nil {
				return fmt.Errorf("trust: node %q: %w", node.Name, err)
			}
			if legacy && key.Algorithm != Ed25519 {
				return fmt.Errorf("trust: node %q: key must be Ed25519", node.Name)
			}
			if seen[key.Algorithm] {
				return fmt.Errorf("trust: node %q has two keys for %s", node.Name, mustDeviceName(key.Algorithm))
			}
			seen[key.Algorithm] = true
			if owner, held := keyOwners[string(key.DER)]; held && owner != organization {
				return fmt.Errorf("trust: key of node %q is shared across organizations", node.Name)
			}
			keyOwners[string(key.DER)] = organization
		}
		if node.Endpoints == nil || len(node.Endpoints) > MaxEntries {
			return fmt.Errorf("trust: node %q needs endpoints with at most %d entries", node.Name, MaxEntries)
		}
		var endpointNames map[string]bool
		for _, endpoint := range node.Endpoints {
			if err := endpoint.validate(id); err != nil {
				return fmt.Errorf("trust: node %q: %w", node.Name, err)
			}
			if endpoint.ID != nil {
				if endpointNames == nil {
					endpointNames = make(map[string]bool)
				}
				folded := strings.ToLower(*endpoint.ID)
				if endpointNames[folded] {
					return fmt.Errorf("trust: node %q has duplicate endpoint id %q", node.Name, *endpoint.ID)
				}
				endpointNames[folded] = true
			}
		}
	}
	return nil
}

// prefixTable holds prefixes by family and length, so finding the longest one
// that contains an address or a range costs one probe for each length its
// family uses, whatever their number
type prefixTable[V any] struct {
	held map[netip.Prefix]V
	// lengths are those in use by family, the longest first
	lengths [2][]int
}

func newPrefixTable[V any](held map[netip.Prefix]V) prefixTable[V] {
	table := prefixTable[V]{held: held}
	var used [2][129]bool
	for prefix := range held {
		used[familyIndex(prefix.Addr())][prefix.Bits()] = true
	}
	for family := range used {
		for bits, present := range slices.Backward(used[family][:]) {
			if present {
				table.lengths[family] = append(table.lengths[family], bits)
			}
		}
	}
	return table
}

func familyIndex(address netip.Addr) int {
	if address.Is6() {
		return 1
	}
	return 0
}

// longest returns the longest prefix that contains all of within, and how many
// it probed to tell
func (t prefixTable[V]) longest(within netip.Prefix) (netip.Prefix, int, bool) {
	probes := 0
	for _, bits := range t.lengths[familyIndex(within.Addr())] {
		if bits > within.Bits() {
			continue
		}
		probes++
		// a length of a family never exceeds the width of its addresses
		prefix, _ := within.Addr().Prefix(bits)
		if _, ok := t.held[prefix]; ok {
			return prefix, probes, true
		}
	}
	return netip.Prefix{}, probes, false
}

func (d Document) overlay() (prefixTable[bool], error) {
	if d.Overlay == nil {
		return prefixTable[bool]{}, nil
	}
	if len(d.Overlay) == 0 || len(d.Overlay) > MaxEntries {
		return prefixTable[bool]{}, errOverlay
	}
	held := make(map[netip.Prefix]bool, len(d.Overlay))
	for _, text := range d.Overlay {
		prefix, ok := canonicalPrefix(text)
		if !ok {
			return prefixTable[bool]{}, fmt.Errorf("trust: overlay prefix %q is not a canonical prefix", text)
		}
		if held[prefix] {
			return prefixTable[bool]{}, fmt.Errorf("trust: overlay prefix %q is written twice", text)
		}
		held[prefix] = true
	}
	return newPrefixTable(held), nil
}

// allocation names by their place in the document the first and the latest
// node to list an entry
type allocation struct {
	first, latest int
	shared        bool
}

func (d Document) validateAddresses(number int, overlay prefixTable[bool], lookup overlayLookup, allocations map[netip.Prefix]allocation) error {
	node := d.Nodes[number]
	if node.Addresses == nil {
		return nil
	}
	if len(node.Addresses) == 0 {
		return fmt.Errorf("trust: node %q must omit addresses or list at least one", node.Name)
	}
	if overlay.held == nil {
		return fmt.Errorf("trust: node %q has addresses in a document that signs no overlay", node.Name)
	}
	for _, host := range node.Addresses {
		entry, err := host.prefix()
		if err != nil {
			return fmt.Errorf("trust: node %q %w", node.Name, err)
		}
		if _, _, ok := lookup(overlay, entry); !ok {
			return fmt.Errorf("trust: node %q has %s, which no signed overlay prefix contains", node.Name, hostText(entry))
		}
		listed, again := allocations[entry]
		switch {
		case !again:
			listed = allocation{first: number, shared: host.Shared}
		case listed.latest == number:
			return fmt.Errorf("trust: node %q lists %s twice", node.Name, hostText(entry))
		case !listed.shared || !host.Shared:
			return &DuplicateHostError{Entry: entry, Owner: d.Nodes[listed.first].Name, Other: node.Name, ownerNumber: listed.first, otherNumber: number}
		}
		listed.latest = number
		allocations[entry] = listed
	}
	return nil
}

func (e Endpoint) validate(node identity.Identity) error {
	if e.Family != "ip4" && e.Family != "ip6" {
		return fmt.Errorf("trust: invalid endpoint family %q", e.Family)
	}
	if e.Port == 0 || e.Port > 65535 {
		return fmt.Errorf("trust: invalid endpoint port %d", e.Port)
	}
	if e.ID != nil {
		if *e.ID == "" {
			return fmt.Errorf("trust: invalid endpoint id %q", *e.ID)
		}
		if err := node.At(*e.ID).ValidateDN(); err != nil {
			return fmt.Errorf("trust: endpoint id %q: %w", *e.ID, err)
		}
		if (*e.ID)[0] == ' ' || (*e.ID)[len(*e.ID)-1] == ' ' || strings.Contains(*e.ID, "  ") {
			return fmt.Errorf("trust: invalid spaces in endpoint id %q", *e.ID)
		}
	}
	if e.Address != nil {
		if err := printable(*e.Address); err != nil {
			return fmt.Errorf("trust: endpoint address: %w", err)
		}
		if *e.Address == "" {
			return errors.New("trust: empty endpoint address")
		}
		if addr, err := netip.ParseAddr(*e.Address); err == nil {
			if addr.Is4In6() || addr.Zone() != "" || addr.String() != *e.Address || addr.Is4() != (e.Family == "ip4") {
				return fmt.Errorf("trust: noncanonical or mismatched endpoint address %q", *e.Address)
			}
		} else if err := hostName(*e.Address); err != nil {
			return err
		}
	}
	return nil
}

func printable(text string) error {
	for i := range len(text) {
		c := text[i]
		if c < 0x20 || c > 0x7e || c == '"' || c == '\\' {
			return fmt.Errorf("trust: text %q is not printable unescaped ASCII", text)
		}
	}
	return nil
}
