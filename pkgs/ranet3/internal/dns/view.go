// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package dns

import (
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"strings"

	"golang.org/x/net/dns/dnsmessage"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/trust"
)

// View holds the names the resolver answers, derived from one accepted
// snapshot: the zone, and the records of this node's organization that hold a
// device key and a signed address, each published under its label or withheld
// with a reason. It is immutable once built.
type View struct {
	zone     dnsmessage.Name
	serial   uint32
	members  map[string]Member
	withheld []Withheld
}

// Member is one record published under the zone
type Member struct {
	Label    string
	Identity identity.Identity
	// Addresses is the record's signed overlay addresses, at most one a family
	Addresses []netip.Addr
}

// Withheld is a record, or the records sharing one label, that publish no name
type Withheld struct {
	Identities []identity.Identity
	// Label is the label the records share, empty where one record is withheld
	Label  string
	Reason string
}

// NewView derives the view of zone, a name Config.Validate accepted, over the
// records of organization in the snapshot index, with serial as its SOA serial.
// A record of another organization is never answered, and neither is one
// admitted by no device key or holding no signed address.
func NewView(zone, organization string, index *trust.Index, serial uint32) *View {
	var records []Member
	for _, id := range index.Nodes() {
		owner, _ := id.NodeParts()
		if addresses := index.Addresses(id); owner == organization && !index.Keyless(id) && len(addresses) != 0 {
			records = append(records, Member{Identity: id, Addresses: addresses})
		}
	}
	return newView(zone, serial, records)
}

// newView publishes each record under its label, and withholds a record whose
// name publishes none and every record of a label two of them share
func newView(zone string, serial uint32, records []Member) *View {
	view := &View{zone: dnsmessage.MustNewName(zone + "."), serial: serial, members: make(map[string]Member)}
	byLabel := make(map[string][]Member)
	for _, record := range records {
		_, name := record.Identity.NodeParts()
		label, reason := publishedLabel(name)
		if reason != "" {
			view.withheld = append(view.withheld, Withheld{Identities: []identity.Identity{record.Identity}, Reason: reason})
			continue
		}
		record.Label = label
		byLabel[label] = append(byLabel[label], record)
	}
	for _, label := range slices.Sorted(maps.Keys(byLabel)) {
		records := byLabel[label]
		if len(records) == 1 {
			view.members[label] = records[0]
			continue
		}
		collision := Withheld{Label: label, Reason: reasonDuplicateLabel}
		for _, record := range records {
			collision.Identities = append(collision.Identities, record.Identity)
		}
		view.withheld = append(view.withheld, collision)
	}
	return view
}

// publishedLabel is the label a record's name component publishes under:
// one LDH label of at most 63 octets with no hyphen at either end and not in
// both the third and fourth positions, in lowercase, and not the authority's.
// Otherwise it is the reason the record publishes none.
func publishedLabel(name string) (label, reason string) {
	if name == "" || len(name) > 63 || name[0] == '-' || name[len(name)-1] == '-' {
		return "", reasonNotSingleLabel
	}
	for i := range len(name) {
		if c := name[i]; !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '-') {
			return "", reasonNotSingleLabel
		}
	}
	if len(name) >= 4 && name[2] == '-' && name[3] == '-' {
		return "", reasonReservedHyphens
	}
	label = strings.ToLower(name)
	if label == authorityLabel {
		return "", reasonReservedLabel
	}
	return label, ""
}

// Zone is the zone the view answers for, in lowercase and fully qualified
func (v *View) Zone() dnsmessage.Name { return v.zone }

// Serial is the zone's SOA serial
func (v *View) Serial() uint32 { return v.serial }

// Member is the record published under label, which compares in lowercase
func (v *View) Member(label string) (Member, bool) {
	member, ok := v.members[label]
	return member, ok
}

// Members is every published record, by label
func (v *View) Members() []Member {
	members := make([]Member, 0, len(v.members))
	for _, label := range slices.Sorted(maps.Keys(v.members)) {
		members = append(members, v.members[label])
	}
	return members
}

// Withheld is every record of the organization holding a key and an address that publishes no name
func (v *View) Withheld() []Withheld { return v.withheld }

// Same reports whether other answers every name as v does, the SOA serial aside
func (v *View) Same(other *View) bool {
	return v != nil && other != nil && v.zone == other.zone && reflect.DeepEqual(v.members, other.members) && reflect.DeepEqual(v.withheld, other.withheld)
}
