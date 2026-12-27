// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"slices"
	"testing"

	"golang.org/x/sys/unix"
	"hegel.dev/go/hegel"

	"ranet3.com/pkgs/ranet3/internal/nftables"
	"ranet3.com/pkgs/ranet3/internal/pbt"
)

// downModel holds the facts a node that is down may rest its write on: the
// table and its dormant flag, the filter's chains that stand, whether they hold
// the filter as written, whether the node knows the last filter for its own,
// which a pass of a running node and the table's deletion forget until a pass
// of the node that is down reads it, and the count of the monitor's stops as it learned that, which a
// loss moves
type downModel struct {
	table, dormant, whole, own bool
	chains                     []string
	stops                      uint64
}

// In every order of other writers' changes and of stands of a running node, with
// a pass of a node that is down behind any of them and behind the last, such a
// pass commits one transaction where the table the filter was last read in is
// there and awake, none of the filter's chains stands and the last filter is
// known to be the node's own, and none anywhere else.
func TestNetlinkSourcedFilterOnANodeThatIsDownIsWrittenWhereTheModelAllowsAlone(t *testing.T) {
	d := openDownFilter(t)
	rival, rivalDormant := rivalPass(t, d, false), rivalPass(t, d, true)
	names := sourcedScope.Chains
	// begin is a table of its own for each case, with the filter as the running node writes it
	written, err := d.filter.batch(nftables.Contents{}, false)
	if err != nil {
		t.Fatal(err)
	}
	begin := append([]nftables.Request{nftables.AdoptTable(unix.NFPROTO_INET, nftables.Table), nftables.DeleteTable(unix.NFPROTO_INET, nftables.Table)}, written...)
	pbt.Check(t, func(ht *hegel.T) {
		send := func(requests ...nftables.Request) {
			if err := d.other.Batch(requests); err != nil {
				ht.Fatalf("another writer's batch: %v", err)
			}
		}
		stand := func() {
			d.plat.forgetSourcedFilter()
			if err := d.plat.standSourcedFilter(d.filter.tun, d.filter.to, d.filter.from); err != nil {
				ht.Fatalf("stand the filter: %v", err)
			}
		}
		// settled is the count of the monitor's stops once it has read all there is
		settled := func() uint64 {
			if err := d.settle(); err != nil {
				ht.Fatal(err)
			}
			stops, _ := d.plat.sourcedWatch.monitor.Reading()
			return stops
		}
		// committed is how many transactions one pass of the node that is down commits
		committed := func() uint32 {
			before, err := d.other.Generation()
			if err != nil {
				ht.Fatal(err)
			}
			d.plat.mendSourcedFilter()
			after, err := d.other.Generation()
			if err != nil {
				ht.Fatal(err)
			}
			return after - before
		}
		if err := d.plat.sourcedWatch.conn.Batch(begin); err != nil {
			ht.Fatalf("begin with the node's own filter: %v", err)
		}
		m := downModel{table: true, whole: true, own: true, chains: names, stops: settled()}
		if wrote := committed(); wrote != 0 {
			ht.Fatalf("the pass over the filter a case begins with committed %d transactions", wrote)
		}
		var order []string
		judge := func() {
			stops := settled()
			m.own = m.own && stops == m.stops
			writes := m.table && !m.dormant && len(m.chains) == 0 && m.own
			if wrote := committed(); writes && wrote != 1 || !writes && wrote != 0 {
				ht.Fatalf("after %v over %+v the pass committed %d transactions, want one %t", order, m, wrote, writes)
			}
			if writes {
				m.whole, m.chains = true, names
				// the monitor can lose what the write itself notifies, and only a pass behind that learns the filter anew
				if behind := settled(); behind != stops {
					stops = behind
					if wrote := committed(); wrote != 0 {
						ht.Fatalf("after %v the pass behind the write committed %d transactions", order, wrote)
					}
				}
			}
			if m.whole && !m.dormant {
				m.own, m.stops = true, stops
			}
			order = append(order, "judged")
		}
		steps := map[string]func(){
			"delete some": func() {
				gone := hegel.Draw(ht, hegel.Lists(hegel.SampledFrom(names)).MaxSize(len(names)))
				var requests []nftables.Request
				for _, chain := range sourcedContents.Chains {
					if slices.Contains(m.chains, chain.Name) {
						requests = append(requests, chain.Flush(unix.NFPROTO_INET))
					}
				}
				var left []string
				for _, chain := range sourcedContents.Chains {
					switch {
					case !slices.Contains(m.chains, chain.Name):
					case slices.Contains(gone, chain.Name):
						requests = append(requests, chain.Delete(unix.NFPROTO_INET))
					default:
						left = append(left, chain.Name)
					}
				}
				send(requests...)
				m.chains, m.whole = left, false
			},
			"delete all": func() {
				var requests []nftables.Request
				for _, chain := range sourcedContents.Chains {
					if slices.Contains(m.chains, chain.Name) {
						requests = append(requests, chain.Flush(unix.NFPROTO_INET))
					}
				}
				for _, chain := range sourcedContents.Chains {
					if slices.Contains(m.chains, chain.Name) {
						requests = append(requests, chain.Delete(unix.NFPROTO_INET))
					}
				}
				send(requests...)
				m.chains, m.whole = nil, false
			},
			"rival": func() {
				if m.dormant {
					send(rivalDormant...)
					send(nftables.NewTable(unix.NFPROTO_INET, nftables.Table))
				} else {
					send(rival...)
				}
				m = downModel{table: true, chains: names, stops: m.stops}
			},
			"sleep": func() {
				if err := makeFlaggedTable(d.other, unix.NFT_TABLE_F_DORMANT, nil); err != nil {
					ht.Fatalf("set the table dormant: %v", err)
				}
				m.table, m.dormant = true, true
			},
			"wake": func() {
				send(nftables.NewTable(unix.NFPROTO_INET, nftables.Table))
				m.table, m.dormant = true, false
			},
			"drop": func() {
				send(tableDeleted()...)
				m = downModel{stops: m.stops}
			},
			"up": func() {
				stand()
				m = downModel{table: true, whole: true, chains: names, stops: m.stops}
			},
		}
		// changing is the steps that change something where the model stands, and an up, which beside a whole filter only forgets it
		changing := func() []string {
			if !m.table {
				return []string{"rival", "sleep", "up", "wake"}
			}
			kinds := []string{"drop", "rival", "up"}
			if m.dormant {
				kinds = append(kinds, "wake")
			} else {
				kinds = append(kinds, "sleep")
			}
			if len(m.chains) != 0 {
				kinds = append(kinds, "delete all", "delete some")
			}
			return kinds
		}
		count := hegel.Draw(ht, hegel.Integers(1, 6))
		for i := range count {
			kind := hegel.Draw(ht, hegel.SampledFrom(changing()))
			steps[kind]()
			order = append(order, kind)
			if i == count-1 || hegel.Draw(ht, hegel.Booleans()) {
				judge()
			}
		}
	})
}
