// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package dns

import (
	"net/netip"
	"slices"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"ranet3.com/pkgs/ranet3/identity"
)

var (
	boundTest = []netip.Addr{netip.MustParseAddr("127.0.0.153"), netip.IPv6Loopback()}
	viewTest  = newView(testZone, 7, []Member{
		{Identity: identity.MustParse("example/db"), Addresses: []netip.Addr{netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("2001:db8::10")}},
		{Identity: identity.MustParse("example/v6only"), Addresses: []netip.Addr{netip.MustParseAddr("2001:db8::11")}},
	})
)

func testResponder(view *View) responder {
	return responder{view: func() *View { return view }, bound: func() []netip.Addr { return boundTest }}
}

// ask builds a query for name and kind with id 0x1234, RD set, and an OPT of
// size and version where size is not zero
func ask(t testing.TB, name string, kind dnsmessage.Type, size int, version uint8) []byte {
	t.Helper()
	builder := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 0x1234, RecursionDesired: true})
	if err := builder.StartQuestions(); err != nil {
		t.Fatal(err)
	}
	if err := builder.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: kind, Class: dnsmessage.ClassINET}); err != nil {
		t.Fatal(err)
	}
	if size != 0 {
		if err := builder.StartAdditionals(); err != nil {
			t.Fatal(err)
		}
		var opt dnsmessage.ResourceHeader
		if err := opt.SetEDNS0(size, 0, false); err != nil {
			t.Fatal(err)
		}
		opt.TTL |= uint32(version) << 16
		if err := builder.OPTResource(opt, dnsmessage.OPTResource{}); err != nil {
			t.Fatal(err)
		}
	}
	message, err := builder.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return message
}

func parse(t testing.TB, response []byte) dnsmessage.Message {
	t.Helper()
	var message dnsmessage.Message
	if err := message.Unpack(response); err != nil {
		t.Fatalf("unpack %x: %v", response, err)
	}
	return message
}

// extended is the response's whole RCODE, its OPT's upper bits joined to the header's
func extended(message dnsmessage.Message) (dnsmessage.RCode, bool) {
	for _, additional := range message.Additionals {
		if additional.Header.Type == dnsmessage.TypeOPT {
			return dnsmessage.RCode(additional.Header.TTL>>24)<<4 | message.Header.RCode, true
		}
	}
	return message.Header.RCode, false
}

func TestRespondAnswersAMember(t *testing.T) {
	for _, test := range []struct {
		kind dnsmessage.Type
		want []dnsmessage.Type
	}{
		{dnsmessage.TypeA, []dnsmessage.Type{dnsmessage.TypeA}},
		{dnsmessage.TypeAAAA, []dnsmessage.Type{dnsmessage.TypeAAAA}},
		{dnsmessage.TypeALL, []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA}},
	} {
		t.Run(test.kind.String(), func(t *testing.T) {
			// the owner echoes the question's case, RFC 4343 section 4.1
			const name = "Db.MESH.example.org."
			message := parse(t, testResponder(viewTest).respond(ask(t, name, test.kind, 0, 0), true))
			h := message.Header
			if !h.Response || !h.Authoritative || h.RecursionAvailable || !h.RecursionDesired || h.ID != 0x1234 || h.RCode != dnsmessage.RCodeSuccess || h.Truncated {
				t.Fatalf("header %+v", h)
			}
			if len(message.Questions) != 1 || message.Questions[0].Name.String() != name {
				t.Fatalf("question %+v", message.Questions)
			}
			var kinds []dnsmessage.Type
			for _, answer := range message.Answers {
				if answer.Header.Name.String() != name || answer.Header.TTL != positiveTTL || answer.Header.Class != dnsmessage.ClassINET {
					t.Fatalf("answer header %+v", answer.Header)
				}
				switch body := answer.Body.(type) {
				case *dnsmessage.AResource:
					if netip.AddrFrom4(body.A) != netip.MustParseAddr("192.0.2.10") {
						t.Fatalf("A %v", body.A)
					}
				case *dnsmessage.AAAAResource:
					if netip.AddrFrom16(body.AAAA) != netip.MustParseAddr("2001:db8::10") {
						t.Fatalf("AAAA %v", body.AAAA)
					}
				}
				kinds = append(kinds, answer.Header.Type)
			}
			if !slices.Equal(kinds, test.want) || len(message.Authorities) != 0 || len(message.Additionals) != 0 {
				t.Fatalf("answers %v, authority %v, additional %v", kinds, message.Authorities, message.Additionals)
			}
		})
	}
}

// negative checks an authoritative answer without data whose authority section is the zone's SOA alone
func negative(t *testing.T, message dnsmessage.Message, rcode dnsmessage.RCode) {
	t.Helper()
	if !message.Header.Authoritative || message.Header.RCode != rcode || len(message.Answers) != 0 {
		t.Fatalf("header %+v, answers %v, want rcode %v", message.Header, message.Answers, rcode)
	}
	if len(message.Authorities) != 1 {
		t.Fatalf("authority %v", message.Authorities)
	}
	soa, ok := message.Authorities[0].Body.(*dnsmessage.SOAResource)
	if h := message.Authorities[0].Header; !ok || h.Name.String() != testZone+"." || h.TTL != negativeTTL {
		t.Fatalf("authority %+v", message.Authorities[0])
	}
	if soa.NS.String() != "ns."+testZone+"." || soa.MBox.String() != "hostmaster."+testZone+"." || soa.Serial != 7 || soa.MinTTL != negativeTTL {
		t.Fatalf("SOA %+v", soa)
	}
}

func TestRespondAnswersNoDataAndNoName(t *testing.T) {
	r := testResponder(viewTest)
	// v6only holds no IPv4 address, and its A query is NODATA, RFC 2308 section 2.2
	negative(t, parse(t, r.respond(ask(t, "v6only."+testZone+".", dnsmessage.TypeA, 0, 0), true)), dnsmessage.RCodeSuccess)
	negative(t, parse(t, r.respond(ask(t, "db."+testZone+".", dnsmessage.TypeMX, 0, 0), true)), dnsmessage.RCodeSuccess)
	negative(t, parse(t, r.respond(ask(t, testZone+".", dnsmessage.TypeA, 0, 0), true)), dnsmessage.RCodeSuccess)
	// a name nobody holds, and every name below it, RFC 8020 section 2
	for _, name := range []string{"web.", "x.db.", "x.ns.", "*.", "a.b.c."} {
		negative(t, parse(t, r.respond(ask(t, name+testZone+".", dnsmessage.TypeA, 0, 0), true)), dnsmessage.RCodeNameError)
	}
}

func TestRespondAnswersTheApexAndTheAuthority(t *testing.T) {
	r := testResponder(viewTest)
	soa := parse(t, r.respond(ask(t, "MESH.example.org.", dnsmessage.TypeSOA, 0, 0), true))
	if len(soa.Answers) != 1 || soa.Answers[0].Header.Name.String() != "MESH.example.org." || len(soa.Authorities) != 0 || !soa.Header.Authoritative {
		t.Fatalf("SOA answer %+v", soa)
	}
	if body := soa.Answers[0].Body.(*dnsmessage.SOAResource); body.Serial != 7 || body.NS.String() != "ns."+testZone+"." {
		t.Fatalf("SOA %+v", body)
	}
	ns := parse(t, r.respond(ask(t, testZone+".", dnsmessage.TypeNS, 0, 0), true))
	if len(ns.Answers) != 1 || ns.Answers[0].Body.(*dnsmessage.NSResource).NS.String() != "ns."+testZone+"." {
		t.Fatalf("NS answer %+v", ns.Answers)
	}
	var glue []netip.Addr
	for _, additional := range ns.Additionals {
		switch body := additional.Body.(type) {
		case *dnsmessage.AResource:
			glue = append(glue, netip.AddrFrom4(body.A))
		case *dnsmessage.AAAAResource:
			glue = append(glue, netip.AddrFrom16(body.AAAA))
		}
	}
	if !slices.Equal(glue, boundTest) {
		t.Fatalf("NS additional %v, want %v", glue, boundTest)
	}
	self := parse(t, r.respond(ask(t, "ns."+testZone+".", dnsmessage.TypeAAAA, 0, 0), true))
	if len(self.Answers) != 1 || netip.AddrFrom16(self.Answers[0].Body.(*dnsmessage.AAAAResource).AAAA) != netip.IPv6Loopback() {
		t.Fatalf("ns AAAA %+v", self.Answers)
	}
	// a family the resolver did not bind has no address
	unbound := responder{view: func() *View { return viewTest }, bound: func() []netip.Addr { return boundTest[:1] }}
	negative(t, parse(t, unbound.respond(ask(t, "ns."+testZone+".", dnsmessage.TypeAAAA, 0, 0), true)), dnsmessage.RCodeSuccess)
}

func TestRespondRefusesOutsideTheZoneAndFailsBeforeASnapshot(t *testing.T) {
	r := testResponder(viewTest)
	for _, name := range []string{"example.org.", "org.", ".", "db.mesh.example.com.", "xmesh.example.org."} {
		message := parse(t, r.respond(ask(t, name, dnsmessage.TypeA, 0, 0), true))
		if message.Header.RCode != dnsmessage.RCodeRefused || message.Header.Authoritative || len(message.Answers)+len(message.Authorities) != 0 || len(message.Questions) != 1 {
			t.Fatalf("%s answered %+v", name, message)
		}
	}
	message := parse(t, testResponder(nil).respond(ask(t, "db."+testZone+".", dnsmessage.TypeA, 0, 0), true))
	if message.Header.RCode != dnsmessage.RCodeServerFailure || message.Header.Authoritative || len(message.Answers) != 0 {
		t.Fatalf("before a snapshot %+v", message)
	}
	for _, kind := range []dnsmessage.Type{dnsmessage.TypeAXFR, typeIXFR} {
		if message := parse(t, r.respond(ask(t, testZone+".", kind, 0, 0), false)); message.Header.RCode != dnsmessage.RCodeRefused {
			t.Fatalf("%v answered %+v", kind, message.Header)
		}
	}
}

func TestRespondFoldsASCIICaseAlone(t *testing.T) {
	// U+212A KELVIN SIGN folds to k in Unicode, never in a DNS name
	view := newView(testZone, 7, []Member{{Identity: identity.MustParse("example/kb"), Addresses: []netip.Addr{netip.MustParseAddr("192.0.2.10")}}})
	var name dnsmessage.Name
	name.Length = uint8(copy(name.Data[:], "\u212ab."+testZone+"."))
	builder := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 1})
	_ = builder.StartQuestions()
	if err := builder.Question(dnsmessage.Question{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}); err != nil {
		t.Fatal(err)
	}
	query, err := builder.Finish()
	if err != nil {
		t.Fatal(err)
	}
	negative(t, parse(t, testResponder(view).respond(query, true)), dnsmessage.RCodeNameError)
	if message := parse(t, testResponder(view).respond(ask(t, "KB."+testZone+".", dnsmessage.TypeA, 0, 0), true)); len(message.Answers) != 1 {
		t.Fatalf("KB answered %+v", message)
	}
}

func TestRespondEDNS(t *testing.T) {
	r := testResponder(viewTest)
	plain := parse(t, r.respond(ask(t, "db."+testZone+".", dnsmessage.TypeA, 0, 0), true))
	if _, ok := extended(plain); ok {
		t.Fatal("a response carries OPT its request did not")
	}
	with := parse(t, r.respond(ask(t, "db."+testZone+".", dnsmessage.TypeA, 4096, 0), true))
	rcode, ok := extended(with)
	if !ok || rcode != dnsmessage.RCodeSuccess || int(with.Additionals[len(with.Additionals)-1].Header.Class) != maxEDNSDatagram {
		t.Fatalf("EDNS response %+v", with.Additionals)
	}
	bad := parse(t, r.respond(ask(t, "db."+testZone+".", dnsmessage.TypeA, 4096, 1), true))
	if rcode, ok := extended(bad); !ok || rcode != rcodeBadVersion || len(bad.Answers) != 0 || bad.Header.Authoritative {
		t.Fatalf("version 1 answered %v, %v: %+v", rcode, ok, bad)
	}
	if version := uint8(bad.Additionals[0].Header.TTL >> 16); version != 0 {
		t.Fatalf("BADVERS names version %d", version)
	}
	// a second OPT
	twice := ask(t, "db."+testZone+".", dnsmessage.TypeA, 4096, 0)
	opt := twice[len(twice)-11:]
	twice = append(twice, opt...)
	twice[11]++
	if message := parse(t, r.respond(twice, true)); message.Header.RCode != dnsmessage.RCodeFormatError {
		t.Fatalf("two OPT answered %+v", message.Header)
	} else if _, ok := extended(message); !ok {
		t.Fatal("the format error over two OPT carries no OPT")
	}
	// an option whose length runs past the OPT's data
	cut := ask(t, "db."+testZone+".", dnsmessage.TypeA, 4096, 0)
	cut[len(cut)-1] = 4
	cut = append(cut, 0, 10, 0, 8)
	if message := parse(t, r.respond(cut, true)); message.Header.RCode != dnsmessage.RCodeFormatError {
		t.Fatalf("a cut option answered %+v", message.Header)
	} else if _, ok := extended(message); !ok {
		t.Fatal("the format error over a cut option carries no OPT")
	}
	// two questions with OPT
	single := ask(t, "db."+testZone+".", dnsmessage.TypeA, 4096, 0)
	question := single[12 : len(single)-11]
	double := append(append(append(append([]byte{}, single[:5]...), 2), single[6:12]...), question...)
	double = append(append(double, question...), single[len(single)-11:]...)
	if message := parse(t, r.respond(double, true)); message.Header.RCode != dnsmessage.RCodeFormatError || len(message.Questions) != 0 {
		t.Fatalf("two questions with OPT answered %+v", message)
	} else if _, ok := extended(message); !ok {
		t.Fatal("the format error over two questions carries no OPT")
	}
	// RFC 3225 section 3, the DO bit comes back as it went
	secure := ask(t, "db."+testZone+".", dnsmessage.TypeA, 4096, 0)
	secure[len(secure)-4] |= 0x80
	if message := parse(t, r.respond(secure, true)); !message.Additionals[len(message.Additionals)-1].Header.DNSSECAllowed() {
		t.Fatal("the DO bit did not come back")
	}
	if message := parse(t, r.respond(single, true)); message.Additionals[len(message.Additionals)-1].Header.DNSSECAllowed() {
		t.Fatal("a DO bit came back that the query did not set")
	}
}

func TestRespondTruncatesOverUDPAlone(t *testing.T) {
	var members []Member
	for i := range 40 {
		members = append(members, Member{Identity: identity.MustParse("example/" + string(rune('a'+i%26)) + string(rune('a'+i/26))), Addresses: []netip.Addr{netip.AddrFrom4([4]byte{192, 0, 2, byte(i)})}})
	}
	view := newView(testZone, 1, members)
	// the apex's NS answer carries the authority's address records, and 40 of
	// them outgrow the 512 octets a UDP response without EDNS(0) takes
	var bound []netip.Addr
	for i := range 40 {
		bound = append(bound, netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 15: byte(i)}))
	}
	r := responder{view: func() *View { return view }, bound: func() []netip.Addr { return bound }}
	query := ask(t, testZone+".", dnsmessage.TypeNS, 0, 0)
	short := parse(t, r.respond(query, true))
	if !short.Header.Truncated || len(short.Answers)+len(short.Additionals)+len(short.Authorities) != 0 || len(short.Questions) != 1 {
		t.Fatalf("UDP answered %+v", short.Header)
	}
	if response := r.respond(ask(t, testZone+".", dnsmessage.TypeNS, 1232, 0), true); len(response) > 1232 {
		t.Fatalf("EDNS response of %d octets", len(response))
	} else if message := parse(t, response); message.Header.Truncated {
		if _, ok := extended(message); !ok {
			t.Fatal("a truncated EDNS response lost its OPT")
		}
	}
	whole := parse(t, r.respond(query, false))
	if whole.Header.Truncated || len(whole.Additionals) != 40 {
		t.Fatalf("TCP answered %+v with %d additional", whole.Header, len(whole.Additionals))
	}
}

func TestRespondRefusesMalformedQueries(t *testing.T) {
	r := testResponder(viewTest)
	good := ask(t, "db."+testZone+".", dnsmessage.TypeA, 0, 0)
	for name, test := range map[string]struct {
		query []byte
		rcode dnsmessage.RCode
		drop  bool
	}{
		"short header":               {good[:11], 0, true},
		"a response":                 {append([]byte{0x12, 0x34, 0x80}, good[3:]...), 0, true},
		"no question":                {append(append([]byte{}, good[:4]...), 0, 0, 0, 0, 0, 0, 0, 0), dnsmessage.RCodeFormatError, false},
		"two questions":              {append(append(append([]byte{}, good[:5]...), 2), append(good[6:], good[12:]...)...), dnsmessage.RCodeFormatError, false},
		"cut question":               {good[:len(good)-2], dnsmessage.RCodeFormatError, false},
		"dotted label":               {append(append(append([]byte{}, good[:12]...), 4, 'd', '.', 'b', 'x'), good[15:]...), dnsmessage.RCodeFormatError, false},
		"opcode status":              {append(append([]byte{}, good[0], good[1], good[2]|2<<3), good[3:]...), dnsmessage.RCodeNotImplemented, false},
		"opcode status, no question": {append(append([]byte{}, good[0], good[1], good[2]|2<<3), append(append([]byte{}, good[3:4]...), 0, 0, 0, 0, 0, 0, 0, 0)...), dnsmessage.RCodeNotImplemented, false},
		"class chaos":                {append(append([]byte{}, good[:len(good)-1]...), 3), dnsmessage.RCodeRefused, false},
		"cut answer":                 {append(append([]byte{}, good[:7]...), append([]byte{1}, good[8:]...)...), dnsmessage.RCodeFormatError, false},
	} {
		t.Run(name, func(t *testing.T) {
			response := r.respond(test.query, true)
			if test.drop {
				if response != nil {
					t.Fatalf("answered %x", response)
				}
				return
			}
			message := parse(t, response)
			if message.Header.RCode != test.rcode || message.Header.Authoritative || len(message.Answers) != 0 || message.Header.ID != 0x1234 {
				t.Fatalf("answered %+v, want %v", message.Header, test.rcode)
			}
			// RFC 1035 section 4.1.1, OPCODE is copied into the response
			if want := dnsmessage.OpCode(test.query[2] >> 3 & 0x0f); message.Header.OpCode != want {
				t.Fatalf("answered opcode %d, want %d", message.Header.OpCode, want)
			}
		})
	}
}
