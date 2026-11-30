// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package dns

import (
	"net/netip"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

// responder answers queries for the zone of the view its loader gives, as
// the zone's authority. Each answer loads the view once and the bound
// addresses once and builds every section from those two loads.
type responder struct {
	// view is the published view, nil before a snapshot is held
	view func() *View
	// bound is the address the resolver listens on in each family it binds
	bound func() []netip.Addr
}

// request holds the parts of a query its response carries back
type request struct {
	header   dnsmessage.Header
	question dnsmessage.Question
	// edns is the request's OPT record, nil without one
	edns *dnsmessage.ResourceHeader
}

// respond answers one query message, nil where it is not a query whose header
// can be read
func (r responder) respond(message []byte, datagram bool) []byte {
	var parser dnsmessage.Parser
	header, err := parser.Start(message)
	if err != nil || header.Response {
		return nil
	}
	req := request{header: header}
	questions, err := parser.AllQuestions()
	if err != nil {
		return r.refuse(req, dnsmessage.RCodeFormatError, false, datagram)
	}
	if len(questions) == 1 {
		req.question = questions[0]
	}
	if err := parser.SkipAllAnswers(); err != nil {
		return r.refuse(req, dnsmessage.RCodeFormatError, true, datagram)
	}
	if err := parser.SkipAllAuthorities(); err != nil {
		return r.refuse(req, dnsmessage.RCodeFormatError, true, datagram)
	}
	opts := 0
	for {
		additional, err := parser.AdditionalHeader()
		if err == dnsmessage.ErrSectionDone {
			break
		}
		if err != nil {
			return r.refuse(req, dnsmessage.RCodeFormatError, true, datagram)
		}
		if additional.Type != dnsmessage.TypeOPT {
			if err := parser.SkipAdditional(); err != nil {
				return r.refuse(req, dnsmessage.RCodeFormatError, true, datagram)
			}
			continue
		}
		opts++
		if req.edns == nil {
			req.edns = &additional
		}
		// RFC 6891 section 7, an OPT whose options do not parse is a format
		// error, and the response carries OPT
		if _, err := parser.OPTResource(); err != nil {
			return r.refuse(req, dnsmessage.RCodeFormatError, true, datagram)
		}
	}
	switch {
	case opts > 1:
		// RFC 6891 section 6.1.1, more than one OPT is a format error
		return r.refuse(req, dnsmessage.RCodeFormatError, true, datagram)
	case req.edns != nil && uint8(req.edns.TTL>>16) != 0:
		// RFC 6891 section 6.1.3, a version this responder does not implement
		return r.refuse(req, rcodeBadVersion, true, datagram)
	case header.OpCode != 0:
		return r.refuse(req, dnsmessage.RCodeNotImplemented, true, datagram)
	case len(questions) != 1:
		return r.refuse(req, dnsmessage.RCodeFormatError, true, datagram)
	case req.question.Class != dnsmessage.ClassINET:
		return r.refuse(req, dnsmessage.RCodeRefused, true, datagram)
	case req.question.Type == dnsmessage.TypeAXFR || req.question.Type == typeIXFR:
		// no secondary of the zone exists, and RFC 5936 section 4.2 lets a server refuse a transfer
		return r.refuse(req, dnsmessage.RCodeRefused, true, datagram)
	}
	view := r.view()
	if view == nil {
		return r.refuse(req, dnsmessage.RCodeServerFailure, true, datagram)
	}
	label, inZone := below(req.question.Name, view.zone)
	if !inZone {
		return r.refuse(req, dnsmessage.RCodeRefused, true, datagram)
	}
	return r.authoritative(req, view, label, datagram)
}

// below splits name into the part under zone, compared without ASCII case as
// RFC 4343 section 3 has it, and reports whether name is zone or a name under it
func below(name, zone dnsmessage.Name) (string, bool) {
	text, suffix := asciiLower(name.String()), zone.String()
	if text == suffix {
		return "", true
	}
	if strings.HasSuffix(text, "."+suffix) {
		return strings.TrimSuffix(text, "."+suffix), true
	}
	return "", false
}

// asciiLower folds A to Z alone, where strings.ToLower would fold a non-ASCII
// letter such as the Kelvin sign into an ASCII one
func asciiLower(text string) string {
	folded := []byte(text)
	for i, c := range folded {
		if 'A' <= c && c <= 'Z' {
			folded[i] = c + 'a' - 'A'
		}
	}
	return string(folded)
}

// rrsets is the records an answer carries, by section
type rrsets struct {
	rcode      dnsmessage.RCode
	answers    []dnsmessage.Resource
	authority  []dnsmessage.Resource
	additional []dnsmessage.Resource
}

// authoritative answers a name at or under the zone: the apex's SOA and NS,
// the authority's own name with the address of each family it binds, each
// member's signed addresses, and NXDOMAIN for every other name. Every answer
// without data carries the zone's SOA in its authority section, as RFC 2308
// section 3 requires.
func (r responder) authoritative(req request, view *View, label string, datagram bool) []byte {
	bound := r.bound()
	owner := req.question.Name
	kind := req.question.Type
	authorityName := dnsmessage.MustNewName(authorityLabel + "." + view.zone.String())
	var sets rrsets
	switch member, isMember := view.Member(label); {
	case label == "":
		if kind == dnsmessage.TypeSOA || kind == dnsmessage.TypeALL {
			sets.answers = append(sets.answers, soaRecord(owner, view, positiveTTL))
		}
		if kind == dnsmessage.TypeNS || kind == dnsmessage.TypeALL {
			sets.answers = append(sets.answers, dnsmessage.Resource{
				Header: dnsmessage.ResourceHeader{Name: owner, Type: dnsmessage.TypeNS, Class: dnsmessage.ClassINET, TTL: positiveTTL},
				Body:   &dnsmessage.NSResource{NS: authorityName},
			})
			// NS records cause additional section processing for the server's addresses, RFC 1035 section 3.3.11
			sets.additional = addressRecords(authorityName, bound, dnsmessage.TypeALL)
		}
	case label == authorityLabel:
		sets.answers = addressRecords(owner, bound, kind)
	case isMember:
		sets.answers = addressRecords(owner, member.Addresses, kind)
	default:
		sets.rcode = dnsmessage.RCodeNameError
	}
	if len(sets.answers) == 0 {
		// RFC 2308 section 5, the SOA's TTL in a negative answer is the lesser of its own and its MINIMUM
		sets.authority = []dnsmessage.Resource{soaRecord(view.zone, view, min(negativeTTL, positiveTTL))}
	}
	return r.build(req, sets, true, datagram)
}

// addressRecords is an A record for each IPv4 address and an AAAA record for
// each IPv6 one that a query of kind asks for, owned by name
func addressRecords(name dnsmessage.Name, addresses []netip.Addr, kind dnsmessage.Type) []dnsmessage.Resource {
	var records []dnsmessage.Resource
	for _, address := range addresses {
		header := dnsmessage.ResourceHeader{Name: name, Class: dnsmessage.ClassINET, TTL: positiveTTL}
		switch {
		case address.Is4() && (kind == dnsmessage.TypeA || kind == dnsmessage.TypeALL):
			header.Type = dnsmessage.TypeA
			records = append(records, dnsmessage.Resource{Header: header, Body: &dnsmessage.AResource{A: address.As4()}})
		case address.Is6() && (kind == dnsmessage.TypeAAAA || kind == dnsmessage.TypeALL):
			header.Type = dnsmessage.TypeAAAA
			records = append(records, dnsmessage.Resource{Header: header, Body: &dnsmessage.AAAAResource{AAAA: address.As16()}})
		}
	}
	return records
}

// soaRecord is the zone's SOA, owned by name, whose MNAME is the authority's
// name and whose MINIMUM is the negative TTL
func soaRecord(name dnsmessage.Name, view *View, ttl uint32) dnsmessage.Resource {
	return dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{Name: name, Type: dnsmessage.TypeSOA, Class: dnsmessage.ClassINET, TTL: ttl},
		Body: &dnsmessage.SOAResource{
			NS:      dnsmessage.MustNewName(authorityLabel + "." + view.zone.String()),
			MBox:    dnsmessage.MustNewName(mailbox + "." + view.zone.String()),
			Serial:  view.serial,
			Refresh: soaRefresh,
			Retry:   soaRetry,
			Expire:  soaExpire,
			MinTTL:  negativeTTL,
		},
	}
}

// refuse answers with rcode alone, echoing the question where withQuestion is set
func (r responder) refuse(req request, rcode dnsmessage.RCode, withQuestion, datagram bool) []byte {
	if !withQuestion {
		req.question = dnsmessage.Question{}
	}
	return r.build(req, rrsets{rcode: rcode}, false, datagram)
}

// build packs the response. Over UDP one larger than the request allows goes
// out truncated, its question and OPT alone with TC set (RFC 1035 section
// 4.2.1, RFC 2181 section 9).
func (r responder) build(req request, sets rrsets, authoritative, datagram bool) []byte {
	limit := maxStream
	if datagram {
		limit = maxPlainDatagram
		if req.edns != nil {
			limit = max(maxPlainDatagram, min(int(req.edns.Class), maxEDNSDatagram))
		}
	}
	message := pack(req, sets, authoritative, false)
	if len(message) > limit {
		message = pack(req, rrsets{rcode: sets.rcode}, authoritative, true)
	}
	return message
}

func pack(req request, sets rrsets, authoritative, truncated bool) []byte {
	builder := dnsmessage.NewBuilder(nil, dnsmessage.Header{
		ID:               req.header.ID,
		Response:         true,
		OpCode:           req.header.OpCode,
		Authoritative:    authoritative,
		Truncated:        truncated,
		RecursionDesired: req.header.RecursionDesired,
		RCode:            sets.rcode & 0x0f,
	})
	builder.EnableCompression()
	_ = builder.StartQuestions()
	if req.question.Name.Length != 0 {
		_ = builder.Question(req.question)
	}
	_ = builder.StartAnswers()
	for _, record := range sets.answers {
		addResource(&builder, record)
	}
	_ = builder.StartAuthorities()
	for _, record := range sets.authority {
		addResource(&builder, record)
	}
	_ = builder.StartAdditionals()
	for _, record := range sets.additional {
		addResource(&builder, record)
	}
	if req.edns != nil {
		// RFC 6891 section 7, a response carries OPT exactly when its request
		// did, and the DO bit goes back as it came (RFC 3225 section 3)
		var opt dnsmessage.ResourceHeader
		_ = opt.SetEDNS0(maxEDNSDatagram, sets.rcode, req.edns.DNSSECAllowed())
		_ = builder.OPTResource(opt, dnsmessage.OPTResource{})
	}
	message, err := builder.Finish()
	if err != nil {
		return nil
	}
	return message
}

func addResource(builder *dnsmessage.Builder, record dnsmessage.Resource) {
	switch body := record.Body.(type) {
	case *dnsmessage.AResource:
		_ = builder.AResource(record.Header, *body)
	case *dnsmessage.AAAAResource:
		_ = builder.AAAAResource(record.Header, *body)
	case *dnsmessage.NSResource:
		_ = builder.NSResource(record.Header, *body)
	case *dnsmessage.SOAResource:
		_ = builder.SOAResource(record.Header, *body)
	}
}
