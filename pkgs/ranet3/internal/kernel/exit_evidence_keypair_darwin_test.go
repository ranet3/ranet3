// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"net/netip"
	"testing"

	"golang.org/x/sys/unix"
)

func TestExitEvidenceKeyPair(t *testing.T) {
	dst := prefix("2001:db8:3:1::/64")
	key := ownKey{routeKey: routeKey{destination: dst, scoped: true}}
	for _, tc := range []struct {
		name   string
		reject bool
	}{
		{"live", false},
		{"reject", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, sock := testPlatform(t, Table{}, Runtime{})
			p.host = nil
			p.hosts = hostTable{
				mesh:   testIndex,
				routes: []hostRoute{{destination: prefix("2001:db8:3::/48"), index: testIndex + 1}},
			}
			reads := 0
			p.addrs = func() ([]netip.Prefix, error) {
				reads++
				return []netip.Prefix{prefix("2001:db8:4:1::7/128")}, nil
			}
			holder := Route{
				Destination: dst, Source: prefix("2001:db8:4::/48"),
				Metric: routeMetric(dst, tc.reject), Unreachable: tc.reject,
			}
			if err := p.AddRoute(holder); err != nil {
				t.Fatalf("install %v returned %v", holder, err)
			}
			entry, ok := p.ours[key]
			if !ok || !entry.confirmed || entry.unreachable != tc.reject {
				t.Fatalf("after add, key %+v present %v with entry %+v", key, ok, entry)
			}

			narrow := prefix("2001:db8:4:1::/64")
			keypairEvidence := func(stage string, reject bool, wantSource netip.Prefix, want routeOmission, held bool) {
				t.Helper()
				piece := Route{Destination: dst, Cover: !reject, Unreachable: reject}
				if got := p.holdsPiece(piece); got != held {
					t.Errorf("%s holdsPiece(%v) = %v, want %v", stage, piece, got, held)
				}
				offer := Route{
					Destination: dst, Source: narrow,
					Metric: routeMetric(dst, reject), Unreachable: reject,
				}
				err := p.AddRoute(offer)
				if err != want {
					t.Logf("%s, key %+v", stage, key)
				}
				shapeSkipCause(t, offer, err, want)
				if src, ok := p.scoped[dst]; !ok || src != wantSource || len(sock.sent) != 1 {
					t.Fatalf("%s source %v present %v, writes %d, want %v and one write", stage, src, ok, len(sock.sent), wantSource)
				}
			}
			keypairEvidence("after add", tc.reject, holder.Source, omitEquivalent, true)

			// Direct inputs only. Scoped writes record both keys and unscoped entries never carry confirmation.
			p.ours = make(map[ownKey]ownEntry)
			keypairEvidence("source alone", tc.reject, holder.Source, omitConflict, false)
			other := key
			other.scoped = false
			p.ours[other] = entry
			keypairEvidence("wrong scope", tc.reject, holder.Source, omitConflict, false)
			if _, ok := p.ours[key]; ok {
				t.Fatalf("a skipped offer created ownership at %+v", key)
			}

			flags := unix.RTF_UP | unix.RTF_STATIC | unix.RTF_IFSCOPE
			if tc.reject {
				flags |= unix.RTF_REJECT
			}
			row := dumpEntry{index: testIndex, flags: flags, dst: dst, gateway: ourGateway()}
			got := heldPieceDump(t, p, dumpRIB(t, row), 1)[0]
			want := holder
			want.Scoped = true
			if got != want {
				t.Fatalf("decoded %v, want %v", got, want)
			}
			entry, ok = p.ours[key]
			if !ok || !entry.confirmed || entry.unreachable != tc.reject {
				t.Fatalf("after dump, key %+v present %v with entry %+v", key, ok, entry)
			}
			keypairEvidence("opposite reject flag", !tc.reject, holder.Source, omitConflict, false)
			keypairEvidence("exact scoped row", tc.reject, holder.Source, omitEquivalent, true)

			// Direct inputs. Only the source record changes at the confirmed key.
			p.scoped[dst] = netip.Prefix{}
			keypairEvidence("recorded zero source", tc.reject, netip.Prefix{}, omitEquivalent, true)

			delete(p.scoped, dst)
			piece := Route{Destination: dst, Cover: !tc.reject, Unreachable: tc.reject}
			if p.holdsPiece(piece) {
				t.Errorf("holdsPiece(%v) returned true without a source record", piece)
			}
			offer := holder
			offer.Source = narrow
			sock.err = unix.EEXIST
			if err := p.AddRoute(offer); err != errRouteSkipped || len(sock.sent) != 2 {
				t.Fatalf("missing source record, AddRoute(%v) returned %T %v, writes %d, want errRouteSkipped and two writes", offer, err, err, len(sock.sent))
			}
			if src, ok := p.scoped[dst]; ok || p.ours[key] != entry {
				t.Fatalf("after EEXIST, source %v present %v, entry %+v, want no record and %+v", src, ok, p.ours[key], entry)
			}
			if reads != 2 {
				t.Fatalf("got %d address reads, want one before and one after the dump", reads)
			}
		})
	}
}
