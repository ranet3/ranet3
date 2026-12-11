// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/trust"
)

// authRequestFits reports whether a peer reassembles, at room octets of IKE message for each datagram, the largest IKE_AUTH request this node sends with IDi and IDr data of the lengths given and an AUTH under algorithm
// the request holds INITIAL_CONTACT and the default ESP offer of every cipher, the largest that cap.crypto lists make
func authRequestFits(t *testing.T, room, presented, asked int, algorithm trust.DeviceAlgorithm) bool {
	t.Helper()
	auth, err := BuildAuth(fixedKey(t, algorithm, 1), []byte("signed"))
	if err != nil {
		t.Fatal(err)
	}
	suite := SASuite{EncrID: ENCR_AES_GCM_16, EncrKeyBits: 256}
	params, err := aeadParams(suite.EncrID, suite.EncrKeyBits)
	if err != nil {
		t.Fatal(err)
	}
	key := make([]byte, params.KeyLen+params.SaltLen)
	tsv4, tsv6 := FullRangeV4(), FullRangeV6()
	inner := []RawPayload{
		{Type: PayloadIDi, Body: EncodeID(ID_KEY_ID, bytes.Repeat([]byte{0xab}, presented))},
		{Type: PayloadIDr, Body: EncodeID(ID_FQDN, bytes.Repeat([]byte{'s'}, asked))},
		{Type: PayloadN, Body: EncodeNotify(Notify{Type: N_INITIAL_CONTACT})},
		{Type: PayloadAUTH, Body: auth},
		{Type: PayloadSA, Body: EncodeSA([]Proposal{espProposal([]byte{0, 0, 0, 1})})},
		{Type: PayloadTSi, Body: EncodeTS([]TrafficSelector{tsv4, tsv6})},
		{Type: PayloadTSr, Body: EncodeTS([]TrafficSelector{tsv4, tsv6})},
	}
	out, err := (&ikeContext{suite: suite}).seal(key, Header{ExchangeType: IKE_AUTH, MessageID: 1}, inner)
	if err != nil {
		t.Fatal(err)
	}
	datagrams, err := out.fragments(out.capacity(room))
	if err != nil {
		t.Fatal(err)
	}
	var queue reassembly
	var message *opened
	for _, raw := range datagrams {
		decoded, err := DecodeMessage(raw)
		if err != nil {
			t.Fatal(err)
		}
		message, err = queue.take(suite, key, raw, decoded, time.Now())
		if errors.Is(err, errFragmentLimit) {
			return false
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if message == nil {
		t.Fatal("the receiver never completed the IKE_AUTH request")
	}
	return true
}

// the alias data and AUTH payload a request carries at either floor are at most the budget of the floor, to the octet, whatever the AUTH
func TestAuthBudgetsAreExact(t *testing.T) {
	for _, floor := range []struct {
		name   string
		room   int
		budget int
	}{
		{"IPv4", 576 - 20 - 8 - NonESPMarkerLen, authBudgetIPv4},
		{"IPv6", 1280 - 40 - 8 - NonESPMarkerLen, authBudgetIPv6},
	} {
		for _, algorithm := range deviceAlgorithms {
			data := floor.budget - authPayloadLen(algorithm)
			if !authRequestFits(t, floor.room, (data+1)/2, data/2, algorithm) {
				t.Errorf("%s floor, %s: %d octets of alias data do not fit", floor.name, algorithmName(algorithm), data)
			}
			if authRequestFits(t, floor.room, (data+2)/2, (data+1)/2, algorithm) {
				t.Errorf("%s floor, %s: %d octets of alias data fit, past the budget", floor.name, algorithmName(algorithm), data+1)
			}
		}
	}
	if got := []int{authPayloadLen(trust.Ed25519), authPayloadLen(trust.MLDSA44), authPayloadLen(trust.MLDSA65), authPayloadLen(trust.MLDSA87)}; got[0] != 80 || got[1] != 2442 || got[2] != 3331 || got[3] != 4649 {
		t.Errorf("AUTH payloads of %v octets", got)
	}
}

// a node is refused aliases only where an endpoint has both a local alias and exactly one remote alias whose data with its largest AUTH pass the budget of its floor
// two aliases of the longest data never pass it under Ed25519 or ML-DSA-44, and pass it under ML-DSA-65 and ML-DSA-87 at the IPv4 floor alone
func TestAuthBudgetRefusesAliasesTheLargestAuthLeavesNoRoomFor(t *testing.T) {
	server := identity.MustParse("testorg/server:1")
	longest := Aliases{
		Remote: RemoteAliases{FQDN: map[string]identity.Identity{strings.Repeat("s", maxAliasDataLen): server}},
		Local:  map[string]LocalAlias{server.String(): {KeyID: strings.Repeat("ab", maxAliasDataLen)}},
	}
	keys := []trust.DeviceSigner{fixedKey(t, trust.Ed25519, 1), fixedKey(t, trust.MLDSA44, 2), fixedKey(t, trust.MLDSA65, 3), fixedKey(t, trust.MLDSA87, 4)}
	for _, test := range []struct {
		sig   []trust.DeviceAlgorithm
		ipv4  bool
		taken bool
	}{
		{nil, true, true},
		{[]trust.DeviceAlgorithm{trust.MLDSA44, trust.Ed25519}, true, true},
		{[]trust.DeviceAlgorithm{trust.MLDSA65}, true, false},
		{[]trust.DeviceAlgorithm{trust.MLDSA65}, false, true},
		{[]trust.DeviceAlgorithm{trust.Ed25519, trust.MLDSA87}, true, false},
		{[]trust.DeviceAlgorithm{trust.MLDSA87}, false, true},
	} {
		err := longest.CheckAuthBudget(sigLists(false, test.sig...), keys, test.ipv4)
		if (err == nil) != test.taken {
			t.Errorf("sig %v, IPv4 %v: %v", test.sig, test.ipv4, err)
		}
	}
	err := longest.CheckAuthBudget(sigLists(false, trust.MLDSA87), keys, true)
	if want := "ike: auth.aliases present testorg/server:1 with 4096 octets of IDi data and ask it for 4096 of IDr data, which with the 4649-octet AUTH payload of mldsa87 pass the 11383 octets an IKE_AUTH request carries at the IPv4 floor of 576 within the reassembly limit of 16384"; err == nil || err.Error() != want {
		t.Errorf("the refusal reads %v, want %q", err, want)
	}
	if err := longest.CheckAuthBudget(sigLists(false, trust.MLDSA87), keys[:2], true); err != nil {
		t.Errorf("a node holding no ML-DSA-87 key was refused for its AUTH: %v", err)
	}
	for name, aliases := range map[string]Aliases{
		"no local alias":     {Remote: longest.Remote},
		"two remote aliases": {Remote: RemoteAliases{FQDN: map[string]identity.Identity{strings.Repeat("s", maxAliasDataLen): server, strings.Repeat("t", maxAliasDataLen): server}}, Local: longest.Local},
	} {
		if err := aliases.CheckAuthBudget(sigLists(true, trust.MLDSA87), keys, true); err != nil {
			t.Errorf("%s: refused %v", name, err)
		}
	}
}
