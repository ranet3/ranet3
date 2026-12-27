// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"errors"
	"net/netip"
	"testing"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/schema"
)

// endedPlatform is the platform whose sourced protection fails to stand, and whose switch takes no write while unwritable
type endedPlatform struct {
	*netlinkPlatform
	unwritable bool
}

func (*endedPlatform) standSourced(*Reconciler, passNetwork) error { return unix.EIO }

func (p *endedPlatform) writeFallback(sets fallbackSets, remake bool) error {
	if p.unwritable {
		return unix.EPERM
	}
	return p.netlinkPlatform.writeFallback(sets, remake)
}

// sendBetween sends a datagram of one byte to the discard port of to, bound to from where that is valid
func sendBetween(t *testing.T, from, to netip.Addr) error {
	t.Helper()
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if from.IsValid() {
		if err := unix.Bind(fd, &unix.SockaddrInet4{Addr: from.As4()}); err != nil {
			t.Fatal(err)
		}
	}
	return unix.Sendto(fd, []byte("x"), 0, &unix.SockaddrInet4{Port: 9, Addr: to.As4()})
}

// A pass that ends at the sourced protection leaves the host's own traffic no way beyond the LAN by the uplink. While the chains are gone
// and cannot be written, a send from the uplink's address meets 5450 and not main's default. Beside chains that stand 5450 is back where
// it was deleted, so a send fails at once. Without 5410 it stays out, since it would refuse the LAN, the chains drop the send, and the
// switch does not read holding. The LAN is reached throughout.
func TestNetlinkEndedPassKeepsTheHostOffTheUplink(t *testing.T) {
	const device, uplink = "ranetsw0", "ranetup0"
	host, neighbor, beyond := netip.MustParseAddr("198.51.100.10"), netip.MustParseAddr("198.51.100.20"), netip.MustParseAddr("203.0.113.9")
	refusal := Rule{Family: FamilyIPv4, Priority: priorityRefused, IIF: linuxLoopback, action: actionUnreachable}
	for _, c := range []struct {
		name string
		// turn changes the kernel between the whole pass and the one that ends early
		turn func(*endedPlatform) error
		// from is the address the sends are bound to, none where it is not valid
		from  netip.Addr
		want  error
		state FallbackState
	}{
		{"chains that cannot be written", func(p *endedPlatform) error {
			p.unwritable = true
			return p.deleteFallback()
		}, host, unix.ENETUNREACH, FallbackNotHolding},
		{"no 5450", func(p *endedPlatform) error { return p.DelRule(refusal) }, netip.Addr{}, unix.ENETUNREACH, FallbackHolding},
		{"no 5450 and no 5410", func(p *endedPlatform) error {
			return errors.Join(p.DelRule(refusal), p.DelRule(main5410(FamilyIPv4)))
		}, netip.Addr{}, unix.EPERM, FallbackNotHolding},
	} {
		t.Run(c.name, func(t *testing.T) {
			plat := rootRulePlatform(t, device)
			table, runtime := fallbackNoneOverUplink(t, device, uplink)
			plat.retable(table)
			r := newReconciler(table, runtime, table.Assigned(nil), netstack.NewRouteTable(), plat)
			if err := r.reconcile(); err != nil {
				t.Fatal(err)
			}
			if err := sendBetween(t, netip.Addr{}, beyond); !errors.Is(err, unix.ENETUNREACH) {
				t.Fatalf("past the whole pass a send beyond the LAN was answered %v, want %v", err, unix.ENETUNREACH)
			}
			if err := sendBetween(t, host, beyond); !errors.Is(err, unix.EPERM) {
				t.Fatalf("past the whole pass a send beyond the LAN from the uplink's address was answered %v, want %v", err, unix.EPERM)
			}
			r.table.Sourced = &Sourced{To: []schema.Prefix{schema.MustPrefix("3fff:db8:20::/64")}, ID: 201}
			plat.retable(r.table)
			ended := &endedPlatform{netlinkPlatform: plat}
			r.use(ended)
			if err := c.turn(ended); err != nil {
				t.Fatal(err)
			}
			if err := r.reconcile(); !errors.Is(err, unix.EIO) {
				t.Fatalf("the pass returned %v, want %v", err, unix.EIO)
			}
			if err := sendBetween(t, c.from, beyond); !errors.Is(err, c.want) {
				t.Errorf("a send beyond the LAN was answered %v, want %v", err, c.want)
			}
			if err := sendBetween(t, c.from, neighbor); err != nil {
				t.Errorf("a send to the LAN was answered %v, want it sent", err)
			}
			if status := r.Stats().Exit.Fallback; status == nil || status.State != c.state {
				t.Errorf("the switch reads %+v, want %s", status, c.state)
			}
		})
	}
}
