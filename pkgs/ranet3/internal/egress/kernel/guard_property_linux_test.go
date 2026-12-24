// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"net/netip"
	"slices"
	"testing"

	"golang.org/x/sys/unix"
	"hegel.dev/go/hegel"

	"ranet3.com/pkgs/ranet3/internal/egress"
	"ranet3.com/pkgs/ranet3/internal/nftables"
	"ranet3.com/pkgs/ranet3/internal/pbt"
	"ranet3.com/pkgs/ranet3/schema"
)

// guardFamily holds the values the guard's property draws from in one family:
// addresses to give the exit or a leaf, the prefixes classes start from, each
// inside the one before it, an address of the uplink's and one a class names
type guardFamily struct {
	family    uint8
	addresses []netip.Addr
	froms     []schema.Prefix
	uplink    netip.Addr
	to        netip.Addr
}

var guardFamilies = []guardFamily{
	{egress.FamilyIPv4, []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.3"), netip.MustParseAddr("192.0.2.130")},
		[]schema.Prefix{schema.MustPrefix("0.0.0.0/0"), schema.MustPrefix("192.0.2.0/24"), schema.MustPrefix("192.0.2.0/30"), schema.MustPrefix("192.0.2.2/32")},
		netip.MustParseAddr("203.0.113.1"), netip.MustParseAddr("203.0.113.7")},
	{egress.FamilyIPv6, []netip.Addr{netip.MustParseAddr("3fff::1"), netip.MustParseAddr("3fff::2"), netip.MustParseAddr("3fff::3"), netip.MustParseAddr("3fff:0:0:1::1")},
		[]schema.Prefix{schema.MustPrefix("::/0"), schema.MustPrefix("3fff::/20"), schema.MustPrefix("3fff::/126"), schema.MustPrefix("3fff::2/128")},
		netip.MustParseAddr("2001:db8:1::1"), netip.MustParseAddr("2001:db8:1::7")},
}

// guardPacket is a packet at postrouting as the guard's model reads it. tracked
// is whether it has a flow, whose source is translated where translated is set.
type guardPacket struct {
	iif, oif            string
	source              netip.Addr
	tracked, translated bool
	// reply is whether it goes its connection's reply way, and original the
	// source and the destination of the connection's first packet
	reply    bool
	original [2]netip.Addr
}

// guardModel is whether p passes on an exit holding own under classes, judged
// apart from the guard's lines. What the exit sends with no flow passes, since
// the lines of its own addresses read the flow's status. Its reply passes in a
// connection to its source that began outside overlay, where overlay holds a
// prefix of the family, and one it forwards from another link does not.
func guardModel(own []netip.Addr, classes []egress.Class, overlay []netip.Prefix, p guardPacket) bool {
	bits, none := -1, false
	for _, class := range classes {
		if class.From.Contains(p.source) && class.From.Bits() > bits {
			bits, none = class.From.Bits(), class.To.None
		}
	}
	mesh, sent := p.iif == "ranet0", p.iif == ""
	switch {
	case p.oif == "ranet0" || none:
		return true
	case !mesh && (!slices.Contains(own, p.source) || !p.tracked):
		return true
	case sent && p.reply && p.original[1] == p.source:
		numbered := slices.DeleteFunc(slices.Clone(overlay), func(prefix netip.Prefix) bool { return prefix.Addr().Is4() != p.source.Is4() })
		if len(numbered) > 0 && !slices.ContainsFunc(numbered, func(prefix netip.Prefix) bool { return prefix.Contains(p.original[0]) }) {
			return true
		}
	}
	return p.tracked && p.translated
}

// For the classes and the own mesh addresses of a drawn exit, several in a
// family and each under its class, running and stopped, the guard's lines as
// they are encoded pass and drop each packet at postrouting as guardModel says,
// and count each they drop: from the mesh, from this host and from a third link,
// out of the tun, the loopback link and the uplink, from an own address, a leaf's
// and the uplink's, with no flow, an invalid one and a flow translated or not, in
// either direction of a connection between any of those addresses, under an
// overlay or none.
func TestGuardJudgesEachPacketAsItsModel(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		var cfg egress.Egress
		var own []netip.Addr
		var overlay []netip.Prefix
		for _, family := range guardFamilies {
			for _, address := range family.addresses {
				if hegel.Draw(ht, hegel.WeightedBooleans(2.0/3)) {
					own = append(own, address)
				}
			}
			for i, from := range family.froms {
				if to := hegel.Draw(ht, pbt.Spanning(0, 3)); to > 0 {
					cfg.Translate = append(cfg.Translate, egress.Class{From: from, To: []egress.Translation{{Auto: true}, {None: true}, {Addr: family.to}}[to-1]})
				}
				if i > 0 && hegel.Draw(ht, hegel.WeightedBooleans(1.0/3)) {
					overlay = append(overlay, from.Prefix)
				}
			}
		}
		tr := newTranslator(cfg, Runtime{Interface: "ranet0", MeshAddresses: own, Steered: true, Overlay: func() []netip.Prefix { return overlay }}, &fakeBackend{})
		rules := tr.desired()
		if hegel.Draw(ht, hegel.Booleans()) {
			rules, overlay = tr.stopped(), nil
		}
		batch, err := guardBatch([]uint8{egress.FamilyIPv4, egress.FamilyIPv6}, rules, true, nil)
		if err != nil {
			ht.Fatal(err)
		}
		sets := encodedSets(ht, batch)
		lines := slices.DeleteFunc(batch, func(request nftables.Request) bool { return request.Kind != nftables.Command(unix.NFT_MSG_NEWRULE) })

		for range 64 {
			family := hegel.Draw(ht, hegel.SampledFrom(guardFamilies))
			state := hegel.Draw(ht, hegel.SampledFrom([]uint32{nftables.CTStateNew, nftables.CTStateNew, nftables.CTStateNew, nftables.CTStateInvalid, nftables.CTStateUntracked}))
			p := guardPacket{
				iif:     hegel.Draw(ht, hegel.SampledFrom([]string{"", "", "ranet0", "lan0"})),
				oif:     hegel.Draw(ht, hegel.SampledFrom([]string{"up0", "up0", "up0", "ranet0", "lo"})),
				source:  hegel.Draw(ht, hegel.SampledFrom(append(slices.Clone(family.addresses), family.uplink))),
				tracked: state == nftables.CTStateNew,
			}
			p.translated = p.tracked && hegel.Draw(ht, hegel.Booleans())
			p.reply = p.tracked && hegel.Draw(ht, hegel.Booleans())
			ends := append(slices.Clone(family.addresses), family.uplink, family.to)
			p.original = [2]netip.Addr{hegel.Draw(ht, hegel.SampledFrom(ends)), p.source}
			if hegel.Draw(ht, hegel.WeightedBooleans(1.0/4)) {
				p.original[1] = hegel.Draw(ht, hegel.SampledFrom(ends))
			}
			wire := drawnPacket{iif: p.iif, source: p.source, destination: family.to}.carrying(unix.IPPROTO_UDP, 9)
			wire.oif, wire.ctState, wire.sets, wire.reply, wire.original = p.oif, state, sets, p.reply, p.original
			if p.translated {
				wire.ctStatus = guardSrcNAT
			}
			pass := guardModel(own, cfg.Translate, overlay, p)
			if run := runChain(ht, lines, wire); run.accept != pass || run.counted == pass {
				ht.Fatalf("own %v under %v and the overlay %v: %+v, from %s, runs as %+v, want it to pass %t", own, cfg.Translate, overlay, p, p.source, run, pass)
			}
		}
	})
}
