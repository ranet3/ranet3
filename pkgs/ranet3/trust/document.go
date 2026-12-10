// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package trust

import (
	"errors"
	"fmt"
	"net/netip"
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

type HostAddress struct {
	Address string `json:"address" cbor:"1,keyasint"`
}

// DuplicateHostError identifies two nodes allocated the same host address.
type DuplicateHostError struct {
	Address      netip.Addr
	Owner, Other string
}

func (e *DuplicateHostError) Error() string {
	return fmt.Sprintf("trust: overlay address %s is allocated to both %q and %q", e.Address, e.Owner, e.Other)
}

type Endpoint struct {
	Address *string `json:"address,omitempty" cbor:"3,keyasint,omitempty"`
	Family  string  `json:"family" cbor:"2,keyasint"`
	ID      *string `json:"id,omitempty" cbor:"1,keyasint,omitempty"`
	Port    uint32  `json:"port" cbor:"4,keyasint"`
}

func (d Document) Validate() error {
	return d.validate(overlaySet.holds)
}

type overlayLookup func(overlaySet, netip.Addr) (bool, int)

func (d Document) validate(lookup overlayLookup) error {
	if d.Nodes == nil || len(d.Nodes) > MaxEntries {
		return fmt.Errorf("trust: nodes must be present and have at most %d entries", MaxEntries)
	}
	overlay, err := d.overlay()
	if err != nil {
		return err
	}
	var hostOwners map[netip.Addr]string
	if overlay.prefixes != nil {
		hostOwners = make(map[netip.Addr]string)
	}
	names := make(map[string]bool, len(d.Nodes))
	keyOwners := make(map[string]string)
	for _, node := range d.Nodes {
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
		if err := node.validateAddresses(overlay, lookup, hostOwners); err != nil {
			return err
		}
		if len(node.Keys) > int(MLDSA87) {
			return fmt.Errorf("trust: node %q has too many keys", node.Name)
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

// overlaySet holds the signed prefixes by family and length, so telling
// whether any of them, overlapping ones included, holds an address costs one
// probe for each length the address's family uses, whatever their number
type overlaySet struct {
	prefixes []netip.Prefix
	held     map[netip.Prefix]bool
	lengths  [2][]int
}

func familyIndex(address netip.Addr) int {
	if address.Is6() {
		return 1
	}
	return 0
}

// holds reports whether a signed prefix contains address, and how many
// prefixes it probed to tell
func (s overlaySet) holds(address netip.Addr) (bool, int) {
	lengths := s.lengths[familyIndex(address)]
	for i, bits := range lengths {
		// a length of a family never exceeds the width of its addresses
		if prefix, _ := address.Prefix(bits); s.held[prefix] {
			return true, i + 1
		}
	}
	return false, len(lengths)
}

func (d Document) overlay() (overlaySet, error) {
	if d.Overlay == nil {
		return overlaySet{}, nil
	}
	if len(d.Overlay) == 0 || len(d.Overlay) > MaxEntries {
		return overlaySet{}, fmt.Errorf("trust: overlay must be omitted or have between 1 and %d prefixes", MaxEntries)
	}
	set := overlaySet{prefixes: make([]netip.Prefix, 0, len(d.Overlay)), held: make(map[netip.Prefix]bool, len(d.Overlay))}
	var used [2][129]bool
	for _, text := range d.Overlay {
		prefix, err := netip.ParsePrefix(text)
		if err != nil || prefix.String() != text || prefix.Masked() != prefix || prefix.Addr().Is4In6() {
			return overlaySet{}, fmt.Errorf("trust: overlay prefix %q is not a canonical prefix", text)
		}
		if set.held[prefix] {
			return overlaySet{}, fmt.Errorf("trust: overlay prefix %q is written twice", text)
		}
		set.held[prefix] = true
		set.prefixes = append(set.prefixes, prefix)
		used[familyIndex(prefix.Addr())][prefix.Bits()] = true
	}
	for family := range used {
		for bits, present := range used[family] {
			if present {
				set.lengths[family] = append(set.lengths[family], bits)
			}
		}
	}
	return set, nil
}

func (n Node) validateAddresses(overlay overlaySet, lookup overlayLookup, owners map[netip.Addr]string) error {
	if n.Addresses == nil {
		return nil
	}
	if len(n.Addresses) == 0 {
		return fmt.Errorf("trust: node %q must omit addresses or list at least one", n.Name)
	}
	if overlay.prefixes == nil {
		return fmt.Errorf("trust: node %q has addresses in a document that signs no overlay", n.Name)
	}
	var families [2]bool
	for _, entry := range n.Addresses {
		address, err := netip.ParseAddr(entry.Address)
		if err != nil || address.String() != entry.Address || address.Zone() != "" || address.Is4In6() {
			return fmt.Errorf("trust: node %q has address %q, which is not a canonical address", n.Name, entry.Address)
		}
		family := familyIndex(address)
		if families[family] {
			return fmt.Errorf("trust: node %q has two addresses of one family", n.Name)
		}
		families[family] = true
		if held, _ := lookup(overlay, address); !held {
			return fmt.Errorf("trust: node %q has address %s outside the signed overlay", n.Name, address)
		}
		if owner, held := owners[address]; held {
			return &DuplicateHostError{Address: address, Owner: owner, Other: n.Name}
		}
		owners[address] = n.Name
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
