// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package control

import (
	"strings"
	"testing"

	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

func TestTrustRendersAsTheGoldenFiles(t *testing.T) {
	height, refusedHeight := uint64(3), uint64(4)
	nodes, organizations, shared := 2, 1, 1
	info := TrustDebug{
		Path:          trustPath,
		Height:        &height,
		Previous:      "0a0b",
		Digest:        "0c0d",
		Algorithm:     "Ed25519",
		Key:           "SHA256:AAAA",
		ReadAt:        "2026-12-04T12:00:00Z",
		Nodes:         &nodes,
		Organizations: &organizations,
		Shared:        &shared,
		Document:      &trustdoc.Document{Nodes: []trustdoc.Node{}},
		Refused: &TrustRefusalView{
			Reason:     "older",
			At:         "2026-12-04T12:01:00Z",
			Height:     &refusedHeight,
			Digest:     "0e0f",
			HeldHeight: &height,
			HeldDigest: "0c0d",
		},
	}

	goldenJSON(t, "trust.json", info)
	var out strings.Builder
	RenderTrustDebug(&out, info)
	golden(t, "trust.txt", []byte(out.String()))
}

func TestTrustDuplicateRefusalRendersAsTheGoldenFiles(t *testing.T) {
	height := uint64(3)
	nodes, organizations, shared := 2, 1, 0
	info := TrustDebug{
		Path:          trustPath,
		Height:        &height,
		Previous:      "0a0b",
		Digest:        "0c0d",
		Algorithm:     "Ed25519",
		Key:           "SHA256:AAAA",
		ReadAt:        "2026-12-04T12:00:00Z",
		Nodes:         &nodes,
		Organizations: &organizations,
		Shared:        &shared,
		Document: &trustdoc.Document{
			Nodes: []trustdoc.Node{
				{Addresses: []trustdoc.HostAddress{{Address: "192.0.2.10"}, {Address: "2001:db8::10"}}, Endpoints: []trustdoc.Endpoint{}, Name: "example/gateway"},
				{Addresses: []trustdoc.HostAddress{{Address: "192.0.2.20"}}, Endpoints: []trustdoc.Endpoint{}, Name: "example/my-laptop"},
			},
			Overlay: []string{"192.0.2.0/24", "2001:db8::/48"},
		},
		Refused: &TrustRefusalView{
			Reason:     "trust: signed payload: trust: overlay address 192.0.2.10 is allocated to both \"example/gateway\" and \"example/my-laptop\"",
			At:         "2026-12-04T12:01:00Z",
			HeldHeight: &height,
			HeldDigest: "0c0d",
			Family:     "ipv4",
			Owner:      "example/gateway",
			Other:      "example/my-laptop",
		},
	}

	goldenJSON(t, "trust-duplicate.json", info)
	var out strings.Builder
	RenderTrustDebug(&out, info)
	golden(t, "trust-duplicate.txt", []byte(out.String()))
}

func TestTrustRangesAndSharedEntriesRenderAsTheGoldenFile(t *testing.T) {
	height := uint64(3)
	nodes, organizations, shared := 2, 1, 0
	goldenJSON(t, "trust-ranges.json", TrustDebug{
		Path:          trustPath,
		Height:        &height,
		Previous:      "0a0b",
		Digest:        "0c0d",
		Algorithm:     "Ed25519",
		Key:           "SHA256:AAAA",
		ReadAt:        "2026-12-04T12:00:00Z",
		Nodes:         &nodes,
		Organizations: &organizations,
		Shared:        &shared,
		Document: &trustdoc.Document{
			Nodes: []trustdoc.Node{
				{Addresses: []trustdoc.HostAddress{{Address: "192.0.2.0/25"}, {Address: "2001:db8::53", Shared: true}}, Endpoints: []trustdoc.Endpoint{}, Name: "example/gateway"},
				{Addresses: []trustdoc.HostAddress{{Address: "2001:db8::53", Shared: true}, {Address: "192.0.2.10"}}, Endpoints: []trustdoc.Endpoint{}, Name: "example/my-laptop"},
			},
			Overlay: []string{"192.0.2.0/24", "2001:db8::/48"},
		},
	})
}
