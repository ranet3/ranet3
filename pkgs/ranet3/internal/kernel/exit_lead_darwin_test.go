// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"net/netip"
	"testing"

	"golang.org/x/sys/unix"
)

// The platform tells an unscoped default from a scoped one by what it wrote and by what it read back, after the exit that
// had it unscoped is gone too.
func TestDarwinTellsTheUnscopedDefaults(t *testing.T) {
	for _, dst := range []netip.Prefix{prefix("0.0.0.0/0"), prefix("::/0"), prefix("128.0.0.0/1"), prefix("8000::/1")} {
		t.Run(dst.String(), func(t *testing.T) {
			p, sock := testPlatform(t, Table{}, Runtime{})
			route := Route{Destination: dst, Metric: routeMetric(dst, false)}
			want := func(when string, unscoped bool) {
				t.Helper()
				for _, scoped := range []bool{false, true} {
					asked := route
					asked.Scoped = scoped
					if got := p.unscoped(asked); got != unscoped {
						t.Errorf("%s, asked of a route scoped %t: unscoped %t, want %t", when, scoped, got, unscoped)
					}
				}
			}
			row := func(flags int) dumpEntry {
				return dumpEntry{index: testIndex, flags: unix.RTF_UP | unix.RTF_STATIC | flags, dst: dst, gateway: ourGateway()}
			}
			want("nothing written", false)

			p.covered = []Family{familyOf(dst.Addr())}
			if err := p.AddRoute(route); err != nil {
				t.Fatal(err)
			}
			want("written under an exit", true)

			p.covered = nil
			heldPieceDump(t, p, dumpRIB(t, row(0)), 1)
			want("read back with no exit", true)
			sock.err = unix.EBUSY
			if err := p.DelRoute(route); err == nil {
				t.Fatal("a refused delete returned no error")
			}
			want("its delete refused", true)
			sock.err = nil
			if err := p.AddRoute(route); err != nil {
				t.Fatal(err)
			}
			want("a scoped one beside it", true)
			if err := p.DelRoute(route); err != nil {
				t.Fatal(err)
			}
			want("the scoped one alone", false)
			heldPieceDump(t, p, dumpRIB(t, row(unix.RTF_IFSCOPE)), 1)
			want("read back scoped alone", false)
			heldPieceDump(t, p, dumpRIB(t, row(unix.RTF_IFSCOPE), row(0)), 2)
			want("read back in both scopes", true)
		})
	}
}
