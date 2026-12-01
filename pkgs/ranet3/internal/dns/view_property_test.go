// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package dns

import (
	"maps"
	"net/netip"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
	"hegel.dev/go/hegel"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/internal/pbt"
)

// ldhLabel is one label of letters, digits and hyphens of 1 to 63 octets with
// no hyphen at either end, the preferred name syntax of RFC 1035 section 2.3.1
// with the leading digit RFC 1123 section 2.1 allows
var ldhLabel = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

// modelLabel is the label rule stated apart from publishedLabel: an LDH label
// publishes in lowercase, unless hyphens fill its third and fourth positions,
// which RFC 5890 section 2.3.1 reserves, or it is the authority's label
func modelLabel(name string) (label, reason string) {
	switch {
	case !ldhLabel.MatchString(name):
		return "", reasonNotSingleLabel
	case len(name) >= 4 && name[2:4] == "--":
		return "", reasonReservedHyphens
	case strings.ToLower(name) == authorityLabel:
		return "", reasonReservedLabel
	}
	return strings.ToLower(name), ""
}

// the shapes drawNodeName gives a name, one for each branch of the label rule
const (
	plainShape = iota
	innerHyphenShape
	leadingHyphenShape
	trailingHyphenShape
	reservedHyphensShape
	outsideLDHShape
	authorityShape
	shapeCount
)

// outsideLDH is bytes the name of an identity holds and an LDH label refuses
var outsideLDH = []byte{'_', '~', '.', ' ', '*', '/', 0xc3}

// drawNodeName draws a node's name component across the branches of the label
// rule. Its length comes from one of three spans whose ends include 1, 63 and
// 64, each drawn outright, and its letters are all lowercase, all uppercase or
// mixed.
func drawNodeName(ht *hegel.T) string {
	var length int
	switch hegel.Draw(ht, pbt.Spanning(0, 2)) {
	case 0:
		length = hegel.Draw(ht, pbt.Spanning(1, 8))
	case 1:
		length = hegel.Draw(ht, pbt.Spanning(9, 63))
	default:
		length = hegel.Draw(ht, pbt.Spanning(64, 80))
	}
	shape := hegel.Draw(ht, pbt.Spanning(0, shapeCount-1))
	if shape == reservedHyphensShape {
		length = max(length, 4)
	}
	name := hegel.Draw(ht, hegel.Binary(length, length))
	for i, b := range name {
		name[i] = "abcdefghijklmnopqrstuvwxyz0123456789"[int(b)%36]
	}
	switch shape {
	case innerHyphenShape:
		// one or two hyphens inside the name, which may fill the third and fourth positions
		if run := hegel.Draw(ht, pbt.Spanning(1, 2)); length >= run+2 {
			copy(name[hegel.Draw(ht, pbt.Spanning(1, length-run-1)):], "--"[:run])
		}
	case leadingHyphenShape:
		name[0] = '-'
	case trailingHyphenShape:
		name[length-1] = '-'
	case reservedHyphensShape:
		name[2], name[3] = '-', '-'
	case outsideLDHShape:
		name[hegel.Draw(ht, pbt.Spanning(0, length-1))] = hegel.Draw(ht, hegel.SampledFrom(outsideLDH))
	case authorityShape:
		name = []byte(authorityLabel)
	}
	return drawCase(ht, string(name))
}

// drawCase writes the ASCII letters of text all in lowercase, all in
// uppercase, or each in a drawn case
func drawCase(ht *hegel.T, text string) string {
	upper := make([]byte, len(text))
	switch hegel.Draw(ht, pbt.Spanning(0, 2)) {
	case 1:
		for i := range upper {
			upper[i] = 1
		}
	case 2:
		upper = hegel.Draw(ht, hegel.Binary(len(text), len(text)))
	}
	return withCase(text, upper)
}

// withCase writes each ASCII letter of text in uppercase where the low bit of
// its byte in upper is set and in lowercase elsewhere, and every other byte as
// it is
func withCase(text string, upper []byte) string {
	out := []byte(text)
	for i, c := range out {
		// setting bit 5 lowers an ASCII letter and moves no other byte into a to z
		if lower := c | 0x20; 'a' <= lower && lower <= 'z' {
			out[i] = lower
			if upper[i]&1 == 1 {
				out[i] = lower - 'a' + 'A'
			}
		}
	}
	return string(out)
}

// checkLabel compares publishedLabel with modelLabel on name
func checkLabel(ht *hegel.T, name string) {
	label, reason := publishedLabel(name)
	if wantLabel, wantReason := modelLabel(name); label != wantLabel || reason != wantReason {
		ht.Fatalf("%q publishes %q withheld as %q, model %q withheld as %q", name, label, reason, wantLabel, wantReason)
	}
}

// checkModelView checks view, built over records, against the model: a record
// publishes under modelLabel unless another record shares that label, and is
// withheld with its reason otherwise. Asked for A and AAAA at each of names and
// at the authority's label in a drawn case, the view answers a member's signed
// addresses of the asked family and nothing else, the addresses the resolver
// binds at the authority's label, and NXDOMAIN at every other label.
func checkModelView(ht *hegel.T, view *View, records []Member, names []string) {
	type withholding struct{ reason, label string }
	byLabel := map[string][]Member{}
	withheld := map[identity.Identity]withholding{}
	for _, record := range records {
		_, name := record.Identity.NodeParts()
		if label, reason := modelLabel(name); reason != "" {
			withheld[record.Identity] = withholding{reason: reason}
		} else {
			byLabel[label] = append(byLabel[label], Member{Label: label, Identity: record.Identity, Addresses: record.Addresses})
		}
	}
	members := []Member{}
	answers := map[string][]netip.Addr{authorityLabel: boundTest}
	for _, label := range slices.Sorted(maps.Keys(byLabel)) {
		if shared := byLabel[label]; len(shared) == 1 {
			members = append(members, shared[0])
			answers[label] = shared[0].Addresses
		} else {
			for _, member := range shared {
				withheld[member.Identity] = withholding{reasonDuplicateLabel, label}
			}
		}
	}
	if !reflect.DeepEqual(view.Members(), members) {
		ht.Fatalf("published %+v, model %+v", view.Members(), members)
	}
	gotWithheld := map[identity.Identity]withholding{}
	for _, entry := range view.Withheld() {
		for _, id := range entry.Identities {
			gotWithheld[id] = withholding{entry.Reason, entry.Label}
		}
	}
	if !maps.Equal(gotWithheld, withheld) {
		ht.Fatalf("withheld %+v, model %+v", gotWithheld, withheld)
	}
	r := testResponder(view)
	for _, name := range append(slices.Clone(names), authorityLabel) {
		// a question names a label of at most 63 octets that holds no dot
		if len(name) > 63 || strings.Contains(name, ".") {
			continue
		}
		want, found := answers[withCase(name, make([]byte, len(name)))]
		rcode := dnsmessage.RCodeNameError
		if found {
			rcode = dnsmessage.RCodeSuccess
		}
		asked := drawCase(ht, name+"."+testZone) + "."
		for _, kind := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
			var family, answered []netip.Addr
			for _, address := range want {
				if address.Is4() == (kind == dnsmessage.TypeA) {
					family = append(family, address)
				}
			}
			message := parse(ht, r.respond(ask(ht, asked, kind, 0, 0), true))
			for _, answer := range message.Answers {
				if answer.Header.Type != kind || answer.Header.Name.String() != asked {
					ht.Fatalf("%v at %s answered %+v", kind, asked, answer.Header)
				}
				switch body := answer.Body.(type) {
				case *dnsmessage.AResource:
					answered = append(answered, netip.AddrFrom4(body.A))
				case *dnsmessage.AAAAResource:
					answered = append(answered, netip.AddrFrom16(body.AAAA))
				}
			}
			if message.Header.RCode != rcode || !slices.Equal(answered, family) {
				ht.Fatalf("%v at %s answered %v with %v, model %v with %v", kind, asked, message.Header.RCode, answered, rcode, family)
			}
		}
	}
}

// TestViewLabelProperty draws a document of nodes of this organization and of
// another, keyed or keyless, each holding a signed address of each family or
// not, under names drawn across the label rule. publishedLabel agrees with
// modelLabel on every name and on arbitrary bytes, and the view agrees with
// the model of checkModelView over the records of this organization that hold
// a key and an address. The document refuses two names one case folding makes
// equal, so a collision reaches newView alone, which is driven over those
// records and a case twin of some of them.
func TestViewLabelProperty(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		checkLabel(ht, string(hegel.Draw(ht, hegel.Binary(0, 70))))
		var nodes []record
		var names []string
		var eligible []Member
		folded := map[string]bool{}
		for n := range hegel.Draw(ht, pbt.Spanning(1, 6)) {
			organization := []string{"example", "partner"}[hegel.Draw(ht, pbt.Spanning(0, 1))]
			name := drawNodeName(ht)
			checkLabel(ht, name)
			id, err := identity.From(organization, name, "")
			if err != nil {
				ht.Fatal(err)
			}
			if folded[strings.ToLower(id.String())] {
				continue
			}
			folded[strings.ToLower(id.String())] = true
			node := record{name: id.String(), keyed: hegel.Draw(ht, pbt.Spanning(0, 1)) == 1}
			var addresses []netip.Addr
			families := hegel.Draw(ht, pbt.Spanning(0, 3))
			if families&1 != 0 {
				addresses = append(addresses, netip.AddrFrom4([4]byte{192, 0, 2, byte(10 + n)}))
			}
			if families&2 != 0 {
				addresses = append(addresses, netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 15: byte(10 + n)}))
			}
			for _, address := range addresses {
				node.addresses = append(node.addresses, address.String())
			}
			nodes = append(nodes, node)
			names = append(names, name)
			if organization == "example" && node.keyed && len(addresses) != 0 {
				eligible = append(eligible, Member{Identity: id, Addresses: addresses})
			}
		}
		checkModelView(ht, NewView(testZone, "example", testIndex(ht, nodes...), 1), eligible, names)
		records := slices.Clone(eligible)
		for i, member := range pbt.Subset(ht, eligible, 0, 2) {
			organization, name := member.Identity.NodeParts()
			twin, err := identity.From(organization, drawCase(ht, name), "")
			if err != nil {
				ht.Fatal(err)
			}
			records = append(records, Member{Identity: twin, Addresses: []netip.Addr{netip.AddrFrom4([4]byte{192, 0, 2, byte(100 + i)})}})
		}
		checkModelView(ht, newView(testZone, 1, records), records, names)
	})
}
