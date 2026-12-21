// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package exitchoice

import (
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/srv6"
)

func TestEncodeUseRejectsInvalidInput(t *testing.T) {
	first := netip.MustParseAddr("2001:db8::1")
	second := first.Next()
	sids := []netip.Addr{second, first, second.Next()}
	tooMany := slices.Clone(sids)
	for len(tooMany) <= srv6.MaxSegments {
		tooMany = append(tooMany, tooMany[len(tooMany)-1].Next())
	}
	listEndingIn := func(sid netip.Addr) Choice {
		return Choice{Kind: "list", SIDs: []netip.Addr{second, first, sid}}
	}

	for _, tt := range []struct {
		name       string
		choice     Choice
		useDefault bool
	}{
		{"default with kind", Choice{Kind: "auto"}, true},
		{"default with name", Choice{Name: "edge"}, true},
		{"default with empty SIDs", Choice{SIDs: []netip.Addr{}}, true},
		{"default with SIDs", Choice{SIDs: sids}, true},
		{"default with path", Choice{Kind: "path", Name: "edge"}, true},
		{"default with list", Choice{Kind: "list", SIDs: sids}, true},
		{"default with clear", Choice{Kind: "clear"}, true},

		{"zero choice", Choice{}, false},
		{"name without kind", Choice{Name: "edge"}, false},
		{"SIDs without kind", Choice{SIDs: sids}, false},
		{"unknown kind", Choice{Kind: "other"}, false},
		{"uppercase kind", Choice{Kind: "AUTO"}, false},
		{"default kind", Choice{Kind: "default"}, false},
		{"clear", Choice{Kind: "clear"}, false},
		{"named auto", Choice{Kind: "auto", Name: "edge"}, false},
		{"auto with empty SIDs", Choice{Kind: "auto", SIDs: []netip.Addr{}}, false},
		{"auto with SIDs", Choice{Kind: "auto", SIDs: sids}, false},

		{"empty path", Choice{Kind: "path"}, false},
		{"long path", Choice{Kind: "path", Name: strings.Repeat("x", maxNameBytes+1)}, false},
		{"leading punctuation", Choice{Kind: "path", Name: ".edge"}, false},
		{"trailing space", Choice{Kind: "path", Name: "edge "}, false},
		{"invalid UTF-8", Choice{Kind: "path", Name: "edge\xff"}, false},
		{"reserved auto", Choice{Kind: "path", Name: "auto"}, false},
		{"reserved default", Choice{Kind: "path", Name: "default"}, false},
		{"reserved direct", Choice{Kind: "path", Name: "direct"}, false},
		{"reserved none", Choice{Kind: "path", Name: "none"}, false},
		{"path with empty SIDs", Choice{Kind: "path", Name: "edge", SIDs: []netip.Addr{}}, false},
		{"path with SIDs", Choice{Kind: "path", Name: "edge", SIDs: sids}, false},

		{"named list", Choice{Kind: "list", Name: "edge", SIDs: sids}, false},
		{"nil list", Choice{Kind: "list"}, false},
		{"empty list", Choice{Kind: "list", SIDs: []netip.Addr{}}, false},
		{"too many SIDs", Choice{Kind: "list", SIDs: tooMany}, false},
		{"duplicate SID", listEndingIn(second), false},
		{"invalid SID", listEndingIn(netip.Addr{}), false},
		{"IPv4", listEndingIn(netip.MustParseAddr("192.0.2.1")), false},
		{"mapped IPv4", listEndingIn(netip.MustParseAddr("::ffff:192.0.2.1")), false},
		{"zoned IPv6", listEndingIn(second.Next().WithZone("1")), false},
		{"unspecified", listEndingIn(netip.IPv6Unspecified()), false},
		{"loopback", listEndingIn(netip.IPv6Loopback()), false},
		{"link-local", listEndingIn(netip.MustParseAddr("fe80::1")), false},
		{"multicast", listEndingIn(netip.MustParseAddr("ff02::1")), false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			input := tt.choice
			input.SIDs = slices.Clone(tt.choice.SIDs)
			body, err := EncodeUse(input, tt.useDefault)
			if body != nil || err == nil {
				t.Errorf("EncodeUse returned %#v, %v, want nil and an error", body, err)
			}
			if !reflect.DeepEqual(input, tt.choice) {
				t.Errorf("EncodeUse changed the choice from %+v to %+v", tt.choice, input)
			}
		})
	}
}
