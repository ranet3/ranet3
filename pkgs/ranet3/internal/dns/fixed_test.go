// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build (linux && !android) || (darwin && !ios)

package dns

import (
	"net/netip"
	"strings"
	"sync/atomic"

	"golang.org/x/net/dns/dnsmessage"

	"ranet3.com/pkgs/ranet3/identity"
)

// The native rows query a fixed zone through the resolver: one member
// answering A and AAAA, and a name whose answer over UDP is truncated, which
// sends a client onto TCP
const fixedZone = "mesh.example.test."

var fixedMember = map[dnsmessage.Type]netip.Addr{
	dnsmessage.TypeA:    netip.MustParseAddr("192.0.2.7"),
	dnsmessage.TypeAAAA: netip.MustParseAddr("2001:db8::7"),
}

// fixedView publishes db and tc, each holding fixedMember's two addresses
var fixedView = newView(strings.TrimSuffix(fixedZone, "."), 1, []Member{
	{Identity: identity.MustParse("example/db"), Addresses: []netip.Addr{fixedMember[dnsmessage.TypeA], fixedMember[dnsmessage.TypeAAAA]}},
	{Identity: identity.MustParse("example/tc"), Addresses: []netip.Addr{fixedMember[dnsmessage.TypeA], fixedMember[dnsmessage.TypeAAAA]}},
})

// fixedAnswer answers the fixed zone through the resolver, counting each
// query by transport. Its UDP answer for tc keeps the question and the OPT
// alone with TC set, as an answer too long for the datagram would leave.
func fixedAnswer(datagrams, streams *atomic.Int32) answerer {
	resolver := responder{view: func() *View { return fixedView }, bound: func() []netip.Addr { return listenAddresses }}
	return func(query []byte, datagram bool) []byte {
		if !datagram {
			streams.Add(1)
			return resolver.respond(query, false)
		}
		datagrams.Add(1)
		reply := resolver.respond(query, true)
		var message dnsmessage.Message
		if reply == nil || message.Unpack(reply) != nil || len(message.Questions) != 1 || asciiLower(message.Questions[0].Name.String()) != "tc."+fixedZone {
			return reply
		}
		message.Header.Truncated = true
		message.Answers, message.Authorities = nil, nil
		var opt []dnsmessage.Resource
		for _, additional := range message.Additionals {
			if additional.Header.Type == dnsmessage.TypeOPT {
				opt = append(opt, additional)
			}
		}
		message.Additionals = opt
		truncated, err := message.Pack()
		if err != nil {
			return nil
		}
		return truncated
	}
}
