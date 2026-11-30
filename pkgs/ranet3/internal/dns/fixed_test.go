// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build (linux && !android) || (darwin && !ios)

package dns

import (
	"net/netip"
	"strings"
	"sync/atomic"

	"golang.org/x/net/dns/dnsmessage"
)

// The native rows query a fixed zone: one member answering A and AAAA, and a
// name whose answer over UDP is truncated, which sends a client onto TCP
const fixedZone = "mesh.example.test."

var fixedMember = map[dnsmessage.Type]netip.Addr{
	dnsmessage.TypeA:    netip.MustParseAddr("192.0.2.7"),
	dnsmessage.TypeAAAA: netip.MustParseAddr("2001:db8::7"),
}

// fixedAnswer answers the fixed zone, counting each query by transport
func fixedAnswer(datagrams, streams *atomic.Int32) answerer {
	return func(query []byte, datagram bool) []byte {
		if datagram {
			datagrams.Add(1)
		} else {
			streams.Add(1)
		}
		var parser dnsmessage.Parser
		header, err := parser.Start(query)
		if err != nil {
			return nil
		}
		question, err := parser.Question()
		if err != nil {
			return nil
		}
		_ = parser.SkipAllQuestions()
		_ = parser.SkipAllAnswers()
		_ = parser.SkipAllAuthorities()
		edns := false
		for {
			additional, err := parser.AdditionalHeader()
			if err != nil {
				break
			}
			edns = edns || additional.Type == dnsmessage.TypeOPT
			_ = parser.SkipAdditional()
		}
		name := strings.ToLower(question.Name.String())
		truncated := datagram && name == "tc."+fixedZone
		reply := dnsmessage.Header{ID: header.ID, Response: true, Authoritative: true, RecursionDesired: header.RecursionDesired, Truncated: truncated}
		if name != "db."+fixedZone && name != "tc."+fixedZone {
			reply.RCode = dnsmessage.RCodeNameError
		}
		builder := dnsmessage.NewBuilder(nil, reply)
		builder.EnableCompression()
		_ = builder.StartQuestions()
		_ = builder.Question(question)
		_ = builder.StartAnswers()
		if address, ok := fixedMember[question.Type]; ok && reply.RCode == dnsmessage.RCodeSuccess && !truncated {
			resource := dnsmessage.ResourceHeader{Name: question.Name, Class: dnsmessage.ClassINET, TTL: 30}
			if address.Is4() {
				_ = builder.AResource(resource, dnsmessage.AResource{A: address.As4()})
			} else {
				_ = builder.AAAAResource(resource, dnsmessage.AAAAResource{AAAA: address.As16()})
			}
		}
		if edns {
			_ = builder.StartAdditionals()
			var opt dnsmessage.ResourceHeader
			_ = opt.SetEDNS0(1232, dnsmessage.RCodeSuccess, false)
			_ = builder.OPTResource(opt, dnsmessage.OPTResource{})
		}
		message, err := builder.Finish()
		if err != nil {
			return nil
		}
		return message
	}
}
