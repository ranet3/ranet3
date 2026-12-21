// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package exitchoice

import (
	"fmt"
	"net/netip"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/srv6"
)

func TestChoiceValidateKind(t *testing.T) {
	checkChoice(t, Choice{}, "kind")
	for _, kind := range []string{"unknown", "AUTO", "auto ", "default", "direct", "none"} {
		checkChoice(t, Choice{Kind: kind}, "kind")
	}
	checkChoice(t, Choice{Kind: "auto"}, "")
	checkChoice(t, Choice{Kind: "clear"}, "")
}

func TestChoiceValidatePath(t *testing.T) {
	longest := strings.Repeat("x", maxNameBytes)
	for _, name := range []string{
		"0", "Unresolved_1.A-b", longest,
		"Auto", "DEFAULT", "Direct", "None", "clear", "path", "list",
	} {
		checkChoice(t, Choice{Kind: "path", Name: name}, "")
	}
	for _, name := range []string{
		"", longest + "x", "auto", "default", "direct", "none",
		".x", "_x", "-x", " x", "x ", "x/y", "x\x00", "x\u00e9",
	} {
		checkChoice(t, Choice{Kind: "path", Name: name}, "name")
	}
}

func TestChoiceValidateExtraFields(t *testing.T) {
	for _, choice := range []Choice{
		{Kind: "path", Name: "example"},
		{Kind: "auto"},
		{Kind: "clear"},
	} {
		choice.SIDs = []netip.Addr{}
		checkChoice(t, choice, "sids")
		choice.SIDs = []netip.Addr{choiceSID(1)}
		checkChoice(t, choice, "sids")
	}
	for _, choice := range []Choice{
		{Kind: "list", SIDs: []netip.Addr{choiceSID(1)}},
		{Kind: "auto"},
		{Kind: "clear"},
	} {
		choice.Name = "example"
		checkChoice(t, choice, "name")
	}
}

func TestChoiceValidateListLength(t *testing.T) {
	sids := make([]netip.Addr, srv6.MaxSegments+1)
	for i := range sids {
		sids[i] = choiceSID(byte(len(sids) - i))
	}
	checkChoice(t, Choice{Kind: "list"}, "sids")
	checkChoice(t, Choice{Kind: "list", SIDs: sids[:0]}, "sids")
	checkChoice(t, Choice{Kind: "list", SIDs: sids[:1]}, "")
	checkChoice(t, Choice{Kind: "list", SIDs: sids[:srv6.MaxSegments]}, "")
	checkChoice(t, Choice{Kind: "list", SIDs: sids}, "sids")
}

func TestChoiceValidateSIDs(t *testing.T) {
	a, b, c := choiceSID(30), choiceSID(10), choiceSID(20)
	checkChoice(t, Choice{Kind: "list", SIDs: []netip.Addr{a, b, c}}, "")

	checkSIDError := func(position int, sids ...netip.Addr) {
		t.Helper()
		want := fmt.Sprintf(`\bsids\b\D*\b%d\b`, position)
		checkChoice(t, Choice{Kind: "list", SIDs: sids}, want)
	}
	checkSIDError(1, netip.Addr{})
	mapped := netip.AddrFrom16([16]byte{10: 0xff, 0xff, 192, 0, 2, 1})
	for _, bad := range []netip.Addr{
		{},
		mapped.Unmap(),
		mapped,
		netip.IPv6Unspecified(),
		netip.IPv6Loopback(),
		netip.IPv6LinkLocalAllNodes(),
		netip.AddrFrom16([16]byte{0xfe, 0x80, 15: 1}),
	} {
		checkSIDError(2, a, bad, b)
	}
	checkSIDError(3, a, b, c.WithZone("example"))
	checkChoice(t, Choice{Kind: "list", SIDs: []netip.Addr{a, a}}, `sids\[2\] duplicates sids\[1\]`)
	checkChoice(t, Choice{Kind: "list", SIDs: []netip.Addr{a, b, c, b}}, `sids\[4\] duplicates sids\[2\]`)
}

func choiceSID(last byte) netip.Addr {
	return netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 15: last})
}

func checkChoice(t *testing.T, choice Choice, want string) {
	t.Helper()
	before := choice
	before.SIDs = slices.Clone(choice.SIDs)
	err := choice.Validate()
	if !reflect.DeepEqual(choice, before) {
		t.Fatalf("Validate changed %#v to %#v", before, choice)
	}
	if want == "" {
		if err != nil {
			t.Errorf("Validate(%+v) returned %v", choice, err)
		}
		return
	}
	if err == nil || !regexp.MustCompile(want).MatchString(err.Error()) {
		t.Errorf("Validate(%+v) returned %v, want an error matching %q", choice, err, want)
	}
}
