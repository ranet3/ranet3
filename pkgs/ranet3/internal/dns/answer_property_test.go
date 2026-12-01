// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package dns

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
	"hegel.dev/go/hegel"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/internal/pbt"
)

// parseWhole parses every section of response with a Parser and packs the
// message back, which gives the same bytes only where the parser read each
// of them and the responder compressed names as Message.Pack does
func parseWhole(ht *hegel.T, response []byte) dnsmessage.Message {
	var parser dnsmessage.Parser
	header, err := parser.Start(response)
	if err != nil {
		ht.Fatalf("header of %x: %v", response, err)
	}
	message := dnsmessage.Message{Header: header}
	var errs [4]error
	message.Questions, errs[0] = parser.AllQuestions()
	message.Answers, errs[1] = parser.AllAnswers()
	message.Authorities, errs[2] = parser.AllAuthorities()
	message.Additionals, errs[3] = parser.AllAdditionals()
	if err := errors.Join(errs[:]...); err != nil {
		ht.Fatalf("sections of %x: %v", response, err)
	}
	if packed, err := message.Pack(); err != nil || !bytes.Equal(packed, response) {
		ht.Fatalf("%x packs back to %x, %v", response, packed, err)
	}
	return message
}

// recordText writes one record of class IN as the model expects it
func recordText(owner string, kind dnsmessage.Type, ttl uint32, data string) string {
	return fmt.Sprintf("%s %v %d %s", owner, kind, ttl, data)
}

func soaText(ns, mbox string, serial, refresh, retry, expire, minimum uint32) string {
	return fmt.Sprintf("%s %s %d %d %d %d %d", ns, mbox, serial, refresh, retry, expire, minimum)
}

// addressTexts is the A record of each IPv4 address and the AAAA record of
// each IPv6 one that a query of kind asks for
func addressTexts(owner string, addresses []netip.Addr, kind dnsmessage.Type) []string {
	var texts []string
	for _, address := range addresses {
		switch {
		case address.Is4() && (kind == dnsmessage.TypeA || kind == dnsmessage.TypeALL):
			texts = append(texts, recordText(owner, dnsmessage.TypeA, positiveTTL, address.String()))
		case address.Is6() && (kind == dnsmessage.TypeAAAA || kind == dnsmessage.TypeALL):
			texts = append(texts, recordText(owner, dnsmessage.TypeAAAA, positiveTTL, address.String()))
		}
	}
	return texts
}

// resourceTexts writes resources as recordText does, sorted, with the class
// of a record of any class other than IN appended
func resourceTexts(resources []dnsmessage.Resource) []string {
	var texts []string
	for _, resource := range resources {
		var data string
		switch body := resource.Body.(type) {
		case *dnsmessage.AResource:
			data = netip.AddrFrom4(body.A).String()
		case *dnsmessage.AAAAResource:
			data = netip.AddrFrom16(body.AAAA).String()
		case *dnsmessage.NSResource:
			data = body.NS.String()
		case *dnsmessage.SOAResource:
			data = soaText(body.NS.String(), body.MBox.String(), body.Serial, body.Refresh, body.Retry, body.Expire, body.MinTTL)
		default:
			data = body.GoString()
		}
		text := recordText(resource.Header.Name.String(), resource.Header.Type, resource.Header.TTL, data)
		if resource.Header.Class != dnsmessage.ClassINET {
			text += " " + resource.Header.Class.String()
		}
		texts = append(texts, text)
	}
	slices.Sort(texts)
	return texts
}

// TestRespondProperty draws a view of a few members, or none before a
// snapshot, the addresses the resolver binds, and queries at the apex, at a
// label that is a member or not, below a label, outside the zone, or at the
// authority's label, of a type the responder answers, refuses or holds no data
// of, with or without an OPT, over a datagram or a stream. Every response
// parses whole and packs back to the same bytes, and its header, question,
// rcode and sections agree with a model. Every NXDOMAIN and every
// authoritative NOERROR response without an answer carries the zone's SOA
// alone in its authority section, unless it is a datagram truncated to its
// question.
func TestRespondProperty(t *testing.T) {
	pool := []string{"db", "web", "app"}
	kinds := []dnsmessage.Type{dnsmessage.TypeALL, dnsmessage.TypeA, dnsmessage.TypeAAAA, dnsmessage.TypeNS, dnsmessage.TypeSOA, dnsmessage.TypeTXT, dnsmessage.TypeMX, dnsmessage.TypeAXFR, typeIXFR}
	// the payload sizes an OPT offers, around the two limits a datagram response keeps within
	sizes := []int{1, 511, maxPlainDatagram, 513, 1231, maxEDNSDatagram, 1233, 4096, math.MaxUint16}
	outside := []string{".", "org.", "example.org.", "xmesh.example.org.", "db.mesh.example.com."}
	// far more than the one address a family a resolver binds, so that the
	// apex's NS answer outgrows every datagram
	var bindable []netip.Addr
	for i := range 32 {
		bindable = append(bindable, netip.AddrFrom4([4]byte{198, 51, 100, byte(i + 1)}), netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0x53, 15: byte(i + 1)}))
	}
	zone, authority := testZone+".", authorityLabel+"."+testZone+"."
	pbt.Check(t, func(ht *hegel.T) {
		serial := hegel.Draw(ht, pbt.Spanning(uint32(0), math.MaxUint32))
		members := map[string][]netip.Addr{}
		var view *View
		if hegel.Draw(ht, pbt.Spanning(0, 15)) != 0 {
			var records []Member
			for i, label := range pbt.Subset(ht, pool, 0, len(pool)) {
				families := hegel.Draw(ht, pbt.Spanning(1, 3))
				if families&1 != 0 {
					members[label] = append(members[label], netip.AddrFrom4([4]byte{192, 0, 2, byte(10 + i)}))
				}
				if families&2 != 0 {
					members[label] = append(members[label], netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 15: byte(10 + i)}))
				}
				records = append(records, Member{Identity: identity.MustParse("example/" + label), Addresses: members[label]})
			}
			view = newView(testZone, serial, records)
		}
		bound := bindable[:hegel.Draw(ht, pbt.Spanning(0, 2))]
		if hegel.Draw(ht, pbt.Spanning(0, 1)) == 1 {
			bound = bindable[:hegel.Draw(ht, pbt.Spanning(3, len(bindable)))]
		}
		r := responder{view: func() *View { return view }, bound: func() []netip.Addr { return bound }}
		for range hegel.Draw(ht, pbt.Spanning(1, 6)) {
			// label is the part of name below the zone, where inside is set
			name, label, inside := zone, "", true
			switch hegel.Draw(ht, pbt.Spanning(0, 4)) {
			case 1:
				label = hegel.Draw(ht, hegel.SampledFrom(pool))
			case 2:
				label = "x." + hegel.Draw(ht, hegel.SampledFrom(append([]string{authorityLabel}, pool...)))
			case 3:
				name, inside = hegel.Draw(ht, hegel.SampledFrom(outside)), false
			case 4:
				label = authorityLabel
			}
			if label != "" {
				name = label + "." + zone
			}
			name = drawCase(ht, name)
			var kind dnsmessage.Type
			if i := hegel.Draw(ht, pbt.Spanning(0, len(kinds))); i < len(kinds) {
				kind = kinds[i]
			} else {
				kind = dnsmessage.Type(hegel.Draw(ht, hegel.Integers(0, math.MaxUint16)))
			}
			// size is the payload the query's OPT offers, zero where it carries none
			size, version := 0, uint8(0)
			if hegel.Draw(ht, pbt.Spanning(0, 1)) == 1 {
				size = hegel.Draw(ht, hegel.SampledFrom(sizes))
				if hegel.Draw(ht, pbt.Spanning(0, 3)) == 0 {
					version = uint8(hegel.Draw(ht, pbt.Spanning(1, 255)))
				}
			}
			datagram := hegel.Draw(ht, pbt.Spanning(0, 1)) == 1
			query := ask(ht, name, kind, size, version)

			rcode, authoritative := dnsmessage.RCodeSuccess, false
			var answers, authorities, additionals []string
			soa := soaText(authority, mailbox+"."+zone, serial, soaRefresh, soaRetry, soaExpire, negativeTTL)
			switch addresses, member := members[label]; {
			case size != 0 && version != 0:
				rcode = rcodeBadVersion
			case kind == dnsmessage.TypeAXFR || kind == typeIXFR:
				rcode = dnsmessage.RCodeRefused
			case view == nil:
				rcode = dnsmessage.RCodeServerFailure
			case !inside:
				rcode = dnsmessage.RCodeRefused
			case label == "":
				authoritative = true
				if kind == dnsmessage.TypeSOA || kind == dnsmessage.TypeALL {
					answers = append(answers, recordText(name, dnsmessage.TypeSOA, positiveTTL, soa))
				}
				if kind == dnsmessage.TypeNS || kind == dnsmessage.TypeALL {
					answers = append(answers, recordText(name, dnsmessage.TypeNS, positiveTTL, authority))
					additionals = addressTexts(authority, bound, dnsmessage.TypeALL)
				}
			case label == authorityLabel:
				authoritative, answers = true, addressTexts(name, bound, kind)
			case member:
				authoritative, answers = true, addressTexts(name, addresses, kind)
			default:
				authoritative, rcode = true, dnsmessage.RCodeNameError
			}
			if authoritative && len(answers) == 0 {
				// RFC 2308 section 5, the lesser of the SOA's TTL and its MINIMUM
				authorities = []string{recordText(zone, dnsmessage.TypeSOA, min(positiveTTL, negativeTTL), soa)}
			}
			slices.Sort(answers)
			slices.Sort(additionals)

			stream := r.respond(query, false)
			full, packed := parseWhole(ht, stream), stream
			got := full
			limit := maxStream
			if datagram {
				packed = r.respond(query, true)
				got = parseWhole(ht, packed)
				// RFC 6891 section 6.2.5, a payload size below 512 counts as 512
				limit = maxPlainDatagram
				if size != 0 {
					limit = max(maxPlainDatagram, min(size, maxEDNSDatagram))
				}
			}
			truncated := len(stream) > limit
			if got.Header.Truncated != truncated || len(packed) > limit || !truncated && !bytes.Equal(packed, stream) {
				ht.Fatalf("a response of %d octets under a limit of %d went out in %d octets with TC %v", len(stream), limit, len(packed), got.Header.Truncated)
			}
			question := dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: kind, Class: dnsmessage.ClassINET}
			for _, message := range []dnsmessage.Message{full, got} {
				h := message.Header
				if !h.Response || h.ID != 0x1234 || !h.RecursionDesired || h.RecursionAvailable || h.OpCode != 0 || h.Authoritative != authoritative {
					ht.Fatalf("%v at %s answered header %+v, model authoritative %v", kind, name, h, authoritative)
				}
				if len(message.Questions) != 1 || message.Questions[0] != question {
					ht.Fatalf("%v at %s answered question %+v", kind, name, message.Questions)
				}
				gotRcode, withOPT := extended(message)
				if gotRcode != rcode || withOPT != (size != 0) {
					ht.Fatalf("%v at %s answered %v with OPT %v, model %v with OPT %v", kind, name, gotRcode, withOPT, rcode, size != 0)
				}
				var extra []dnsmessage.Resource
				opts := 0
				for _, additional := range message.Additionals {
					if additional.Header.Type != dnsmessage.TypeOPT {
						extra = append(extra, additional)
						continue
					}
					opts++
					if additional.Header.Class != maxEDNSDatagram || uint8(additional.Header.TTL>>16) != 0 {
						ht.Fatalf("OPT %+v", additional.Header)
					}
				}
				if opts > 1 {
					ht.Fatalf("%d OPT records", opts)
				}
				if h.Truncated {
					if len(message.Answers)+len(message.Authorities)+len(extra) != 0 {
						ht.Fatalf("a truncated response carries %+v", message)
					}
					continue
				}
				if gotRcode == dnsmessage.RCodeNameError || h.Authoritative && gotRcode == dnsmessage.RCodeSuccess && len(message.Answers) == 0 {
					if len(message.Authorities) != 1 {
						ht.Fatalf("%v at %s without an answer carries authority %+v", kind, name, message.Authorities)
					}
					body, ok := message.Authorities[0].Body.(*dnsmessage.SOAResource)
					if !ok || message.Authorities[0].Header.Name.String() != zone || body.Serial != serial {
						ht.Fatalf("%v at %s without an answer carries %+v, want the SOA of %s at serial %d", kind, name, message.Authorities[0], zone, serial)
					}
				}
				if a, b, c := resourceTexts(message.Answers), resourceTexts(message.Authorities), resourceTexts(extra); !slices.Equal(a, answers) || !slices.Equal(b, authorities) || !slices.Equal(c, additionals) {
					ht.Fatalf("%v at %s answered %q, authority %q, additional %q, model %q, %q, %q", kind, name, a, b, c, answers, authorities, additionals)
				}
			}
		}
	})
}
