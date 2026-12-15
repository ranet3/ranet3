// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package netstack

import (
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"testing"
	"time"
)

// withheldArms are the senders BenchmarkDecideWithheld and BenchmarkICMPTake draw for, one and many of each family
var withheldArms = []struct{ family, sources int }{{4, 1}, {4, 64}, {6, 1}, {6, 4096}}

// withheldAddrs is count senders of family, each in a shard that holds them all under seed
// the IPv4 senders are 192.0.2.128 on, and the IPv6 ones are drawn inside 3fff::/20 by a generator of a fixed seed, so they spread as a flood of spoofed sources would
// an IPv6 sender whose shard already holds its 96 is drawn again, which 4096 senders call for under 15 of the 2000 seeds
// TestWithheldSendersFitTheirShardsUnderEachSeed draws, so every run, at every tree, draws the same ones under every seed but those
// the limit's seed is new to each process, and without the redraw the table would give a sender's place in a process of those
func withheldAddrs(seed [2]uint64, family, count int) []netip.Addr {
	draw := rand.New(rand.NewPCG(4096, 6))
	seen := make(map[netip.Addr]bool, count)
	var held [icmpShards]int
	sources := make([]netip.Addr, count)
	for i := range sources {
		sources[i] = netip.AddrFrom4([4]byte{192, 0, 2, byte(128 + i)})
		for family == 6 && (!sources[i].Is6() || seen[sources[i]] || held[icmpShardIndex(seed, sources[i])] == icmpSources/icmpShards) {
			var address [16]byte
			binary.BigEndian.PutUint64(address[:8], 0x3fff<<48|draw.Uint64()>>20)
			binary.BigEndian.PutUint64(address[8:], draw.Uint64())
			sources[i] = netip.AddrFrom16(address)
		}
		seen[sources[i]] = true
		held[icmpShardIndex(seed, sources[i])]++
	}
	return sources
}

// withheldSources is withheldAddrs under the limit's seed, each held in m's table with its bucket spent, and m's cap full after
// the cap goes back to full before each sender, since the cap withholds a draw before the sender's bucket sees it
// it fails b unless the table holds every sender once all have drawn, so no arm draws for a sender the table gave the place of
func withheldSources(b *testing.B, m *Mesh, family, count int) []netip.Addr {
	sources := withheldAddrs(icmpSeed, family, count)
	for _, source := range sources {
		refillCap(m)
		for m.takeICMPToken(source) {
		}
	}
	refillCap(m)
	for _, source := range sources {
		if !holdsSource(m, source) {
			b.Fatalf("the table does not hold %s once all %d senders have drawn", source, count)
		}
	}
	return sources
}

// withheldSeeds is how many seeds TestWithheldSendersFitTheirShardsUnderEachSeed draws from its generator
const withheldSeeds = 2000

// under each seed the senders of each withheld arm are distinct, the IPv6 ones inside 3fff::/20, and at most a shard's 96 in any shard
func TestWithheldSendersFitTheirShardsUnderEachSeed(t *testing.T) {
	prefix := netip.MustParsePrefix("3fff::/20")
	draw := rand.New(rand.NewPCG(96, 4096))
	crowded := 0
	for range withheldSeeds {
		seed := [2]uint64{draw.Uint64(), draw.Uint64()}
		for _, arm := range withheldArms {
			var counts [icmpShards]int
			seen := make(map[netip.Addr]bool, arm.sources)
			for _, source := range withheldAddrs(seed, arm.family, arm.sources) {
				if seen[source] || arm.family == 6 && !prefix.Contains(source) {
					t.Fatalf("under seed %016x %016x the IPv%d senders hold %s twice or outside %s", seed[0], seed[1], arm.family, source, prefix)
				}
				seen[source] = true
				counts[icmpShardIndex(seed, source)]++
			}
			if slices.Max(counts[:]) > icmpSources/icmpShards {
				crowded++
			}
		}
	}
	if crowded > 0 {
		t.Errorf("the senders of an arm crowd a shard under %d of %d seeds", crowded, withheldSeeds)
	}
}

// BenchmarkICMPShard is the pick of a source's shard alone, which a draw makes before it takes the shard's lock, over a run of 1024 sequential sources of each family
func BenchmarkICMPShard(b *testing.B) {
	var l icmpLimit
	for _, run := range []struct {
		name  string
		first netip.Addr
	}{{"IPv4", netip.MustParseAddr("198.18.0.0")}, {"IPv6", netip.MustParseAddr("2001:db8:1::")}} {
		sources := sequentialSources(run.first, 1024)
		b.Run(run.name, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; b.Loop(); i++ {
				l.shard(sources[i%len(sources)])
			}
		})
	}
}

// BenchmarkICMPTake is the limit's draw alone at BenchmarkDecideWithheld's arms, on the mesh's clock
// each goroutine RunParallel starts drawing for every sender in turn, as each emitter of that benchmark does
// take is the limit with its counts, and takeICMPToken the draw an answer makes, which adds the withheld report
func BenchmarkICMPTake(b *testing.B) {
	for _, via := range []struct {
		name string
		draw func(m *Mesh, source netip.Addr)
	}{
		{"take", func(m *Mesh, source netip.Addr) { m.icmpLimit.take(int64(time.Since(m.segmentsStarted)), source) }},
		{"takeICMPToken", func(m *Mesh, source netip.Addr) { m.takeICMPToken(source) }},
	} {
		for _, c := range withheldArms {
			b.Run(fmt.Sprintf("%s IPv%d sources=%d", via.name, c.family, c.sources), func(b *testing.B) {
				m := benchTransitMesh(b)
				sources := withheldSources(b, m, c.family, c.sources)
				b.ReportAllocs()
				b.ResetTimer()
				b.RunParallel(func(pb *testing.PB) {
					for i := 0; pb.Next(); i = (i + 1) % len(sources) {
						via.draw(m, sources[i])
					}
				})
			})
		}
	}
}
