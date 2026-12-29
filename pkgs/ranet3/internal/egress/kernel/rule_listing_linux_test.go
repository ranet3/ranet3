// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"net/netip"
	"os"
	"testing"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/egress"
	"ranet3.com/pkgs/ranet3/internal/netnstest"
	"ranet3.com/pkgs/ranet3/internal/nftables"
)

// writtenRules is the body of each rule requests write
func writtenRules(requests []nftables.Request) (bodies [][]byte) {
	for _, request := range requests {
		if request.Kind == nftables.Command(unix.NFT_MSG_NEWRULE) {
			bodies = append(bodies, request.Body)
		}
	}
	return bodies
}

// listedRequests is the write of the translator, of its source guard, of its
// probe of the connection label and of the antispoof filter, each apart
func listedRequests(t *testing.T) map[string][]nftables.Request {
	t.Helper()
	both, rules := []uint8{egress.FamilyIPv4, egress.FamilyIPv6}, everyTranslation()
	translator, err := translatorBatch(translatorContents(both, egress.DefaultShare, rules), rules, nftables.Contents{}, unix.NFT_CT_LABELS, false)
	if err != nil {
		t.Fatal(err)
	}
	guard, err := guardBatch(both, rules, false)
	if err != nil {
		t.Fatal(err)
	}
	probe, _, err := labelProbe(unix.NFT_CT_LABELS, false)
	if err != nil {
		t.Fatal(err)
	}
	sets := egress.BorderSets{
		CarveOuts: []egress.CarveOut{{Link: "eth0", Prefix: netip.MustParsePrefix("192.0.2.0/25")}},
		Carved:    ranges("192.0.2.5/32"),
		Owned:     ranges("192.0.2.200/32", "2001:db8:1::7/128"),
		None:      ranges("203.0.113.0/24", "2001:db8:2::/48"),
	}
	cfg := overlay(t, "192.0.2.0/24", "2001:db8:1::7/128")
	cfg.Antispoof = egress.Antispoof{Exempt: prefixes(t, "192.0.2.192/26"), Interface: map[string]egress.AntispoofInterface{
		"ethfifteenchars": {Exempt: prefixes(t, "2001:db8:1::7/128")}, "wl*": {Exempt: prefixes(t, "192.0.2.128/26")},
	}}
	rt := egress.BorderRuntime{Tun: "ranetfifteenchr", Inside: []string{"ranetfifteenchr", "lo"}, Sets: func(*egress.Border) egress.BorderSets { return sets }}
	desired, written, _ := newBorderFilter(cfg, rt, &fakeBorder{}).desired()
	antispoof, err := borderBatch(desired, written, nftables.Contents{}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	return map[string][]nftables.Request{"the translator": translator, "the source guard": guard, "the probe of the label": probe, "the antispoof filter": antispoof}
}

// Each rule this package writes fits the smallest buffer the kernel dumps by,
// so a dump lists it however short memory is
func TestRulesFitTheSmallestDump(t *testing.T) {
	for name, requests := range listedRequests(t) {
		t.Run(name, func(t *testing.T) { netnstest.RulesFitAPage(t, writtenRules(requests)) })
	}
}

// The kernel dumps each of those rules in no more bytes than counted for it.
// The probe of the label ends in a refusal, so none of its rules stands.
func TestNetlinkRulesDumpAsCounted(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	netnstest.EnterEmpty(t)
	conn, err := nftables.Dial()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	var bodies [][]byte
	for name, requests := range listedRequests(t) {
		if name == "the probe of the label" {
			continue
		}
		if err := conn.Batch(requests); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
		bodies = append(bodies, writtenRules(requests)...)
	}
	netnstest.RulesDumpAsCounted(t, bodies)
}
