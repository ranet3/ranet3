// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"testing"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/goldentest"
	"ranet3.com/pkgs/ranet3/internal/netlink"
	"ranet3.com/pkgs/ranet3/internal/nftables"
)

// Every request of the new switch is checked byte for byte against its fixed
// digest. The unchanged requests of the original two chains retain their
// readable byte golden. The root test checks the nft listing independently.
func TestFallbackBatchKeepsItsBytes(t *testing.T) {
	var old, all bytes.Buffer
	write := func(name string, requests []nftables.Request, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		fmt.Fprintln(&old, name)
		fmt.Fprintln(&all, name)
		pastOutput := false
		for _, request := range requests {
			fmt.Fprintf(&all, "  kind %#06x flags %#06x body %x\n", request.Kind, request.Flags, request.Body)
			// The original golden holds the first two chains and seven sets.
			// Routed's first anonymous set precedes its first rule, so the
			// boundary is the counted drop ending output, not routed's rule.
			if pastOutput || bytes.Contains(request.Body, []byte("routed\x00")) ||
				bytes.Contains(request.Body, []byte("from4\x00")) || bytes.Contains(request.Body, []byte("from6\x00")) {
				continue
			}
			fmt.Fprintf(&old, "  kind %#06x flags %#06x body %x\n", request.Kind, request.Flags, request.Body)
			if request.Kind == nftables.Command(unix.NFT_MSG_NEWRULE) &&
				bytes.Contains(request.Body, []byte("output\x00")) && bytes.Contains(request.Body, []byte("counter drop\x00")) {
				pastOutput = true
			}
		}
	}
	whole, err := fallbackBatch(fallbackSample, nftables.Contents{}, false)
	write("the switch of every line", whole, err)
	requests, err := fallbackBatch(fallbackSets{tun: "ranetsw0"}, nftables.Contents{}, false)
	write("the switch with nothing forwarded, no LAN, no own prefix and no service", requests, err)
	stale := nftables.Contents{Chains: fallbackChains[:1], Sets: fallbackNamed[:1]}
	remade, err := fallbackBatch(fallbackSample, stale, false)
	write("the switch remaking its first chain and its first set", remade, err)
	goldentest.Check(t, "./internal/kernel", "testdata/fallback.golden", old.Bytes())
	if got := fmt.Sprintf("%x", sha256.Sum256(all.Bytes())); got != "41649a8b27d7da2f4687de01a1e5e62c86420a6af3cf57a52b42ea9d223b9452" {
		t.Errorf("the complete switch's netlink requests have SHA-256 %s, want the byte golden", got)
	}
	deletions := slices.DeleteFunc(slices.Clone(remade), func(r nftables.Request) bool {
		return r.Kind != nftables.Command(unix.NFT_MSG_DELCHAIN) && r.Kind != nftables.Command(unix.NFT_MSG_DELSET) && r.Kind != nftables.Command(unix.NFT_MSG_DELTABLE)
	})
	want := []nftables.Request{stale.Chains[0].Delete(unix.NFPROTO_INET), stale.Sets[0].Delete(unix.NFPROTO_INET)}
	if len(remade) != len(whole)+2 || !reflect.DeepEqual(deletions, want) {
		t.Errorf("the switch remade sends %d requests deleting %+v, want the %d of the whole switch and the deletions %+v", len(remade), deletions, len(whole), want)
	}
}

func checkTakeoverBatch(t *testing.T, sets fallbackSets, stale nftables.Contents, dormant bool) {
	t.Helper()
	whole, err := fallbackBatch(sets, nftables.Contents{}, false)
	if err != nil {
		t.Fatal(err)
	}
	if dormant {
		whole[0] = nftables.AdoptTable(unix.NFPROTO_INET, nftables.Table)
	}
	var deletes []nftables.Request
	for _, chain := range stale.Chains {
		deletes = append(deletes, chain.Delete(unix.NFPROTO_INET))
	}
	for _, set := range stale.Sets {
		deletes = append(deletes, set.Delete(unix.NFPROTO_INET))
	}
	batch, err := fallbackBatch(sets, stale, dormant)
	if err != nil {
		t.Fatal(err)
	}
	var removed, kept []nftables.Request
	for _, req := range batch {
		switch req.Kind {
		case nftables.Command(unix.NFT_MSG_DELCHAIN), nftables.Command(unix.NFT_MSG_DELSET):
			removed = append(removed, req)
		default:
			kept = append(kept, req)
		}
	}
	if !reflect.DeepEqual(removed, deletes) || !reflect.DeepEqual(kept, whole) {
		t.Fatalf("takeover of %+v sent %d deletes and %d other requests, want the stale objects and the whole switch in one batch", stale, len(removed), len(kept))
	}
}

func TestFallbackTakeoverBatch(t *testing.T) {
	for _, stale := range []nftables.Contents{{}, {Chains: fallbackChains[:1]}, {Sets: fallbackNamed[:1]}, {Chains: fallbackChains, Sets: fallbackNamed}} {
		for _, dormant := range []bool{false, true} {
			checkTakeoverBatch(t, fallbackSample, stale, dormant)
		}
	}
}

// A switch listing a hundred services of each protocol is written in one
// transaction, each line's text within the 128 bytes of the comment the
// readback knows it by
func TestFallbackBatchTakesAnyNumberOfServices(t *testing.T) {
	many := fallbackSample
	many.tcp, many.udp = nil, nil
	for port := uint16(1000); port < 1200; port += 2 {
		many.tcp = append(many.tcp, Service{Protocol: "tcp", First: port, Last: port})
		many.udp = append(many.udp, Service{Protocol: "udp", First: port, Last: port})
	}
	if _, err := fallbackBatch(many, nftables.Contents{}, false); err != nil {
		t.Fatalf("the table of a hundred services of each protocol: %v", err)
	}
}

// The switch's monitor wakes for another writer's change to each of its sets
func TestFallbackMonitorWakesForEachOfItsSets(t *testing.T) {
	const own, other = 7, 9
	for _, set := range fallbackNamed {
		for _, command := range []int{unix.NFT_MSG_NEWSET, unix.NFT_MSG_DELSET, unix.NFT_MSG_NEWSETELEM, unix.NFT_MSG_DELSETELEM} {
			tableAttr, nameAttr := uint16(unix.NFTA_SET_TABLE), uint16(unix.NFTA_SET_NAME)
			if command == unix.NFT_MSG_NEWSETELEM || command == unix.NFT_MSG_DELSETELEM {
				tableAttr, nameAttr = unix.NFTA_SET_ELEM_LIST_TABLE, unix.NFTA_SET_ELEM_LIST_SET
			}
			body := netlink.PutAttrString(netlink.PutAttrString(nftables.PutNfgenmsg(nil, unix.NFPROTO_INET), tableAttr, nftables.Table), nameAttr, set.Name)
			if !fallbackScope.ChangedByAnother(netlink.Message{Kind: nftables.Command(command), Pid: other, Data: body}, own) {
				t.Errorf("another writer's message %d naming the set %s does not wake the switch", command, set.Name)
			}
		}
	}
}

// The debug read spells each element as nft lists it: a link's name, a port,
// a range of ports, an address, a prefix, and a range that is no prefix as its
// two ends
func TestIntervalTextSpellsEachElementAsNftDoes(t *testing.T) {
	named := func(name string) nftables.Set {
		return fallbackNamed[slices.IndexFunc(fallbackNamed, func(set nftables.Set) bool { return set.Name == name })]
	}
	address := func(text string) []byte { return netip.MustParseAddr(text).AsSlice() }
	for _, c := range []struct {
		set      string
		interval nftables.Interval
		want     string
	}{
		{"forwarded", nftables.Key(nftables.InterfaceName("docker0")), "docker0"},
		{"lan4", nftables.Interval{First: address("198.51.100.7"), Last: address("198.51.100.7")}, "198.51.100.7"},
		{"lan4", nftables.Interval{First: address("198.51.100.0"), Last: address("198.51.100.127")}, "198.51.100.0/25"},
		{"lan4", nftables.Interval{First: address("0.0.0.0"), Last: address("255.255.255.255")}, "0.0.0.0/0"},
		{"lan4", nftables.Interval{First: address("198.51.100.0"), Last: address("198.51.100.128")}, "198.51.100.0-198.51.100.128"},
		{"lan4", nftables.Interval{First: address("198.51.100.1"), Last: address("198.51.100.2")}, "198.51.100.1-198.51.100.2"},
		{"lan6", nftables.Interval{First: address("2001:db8:a::"), Last: address("2001:db8:a::ffff:ffff:ffff:ffff")}, "2001:db8:a::/64"},
		{"tcpports", nftables.Interval{First: []byte{0, 22}, Last: []byte{0, 22}}, "22"},
		{"udpports", nftables.Interval{First: []byte{0xea, 0x60}, Last: []byte{0xee, 0x48}}, "60000-61000"},
	} {
		if got := named(c.set).Text(c.interval); got != c.want {
			t.Errorf("%s's element %x-%x reads %q, want %q", c.set, c.interval.First, c.interval.Last, got, c.want)
		}
	}
}
