// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"context"
	"net/netip"
	"reflect"
	"slices"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/egress"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/schema"
)

type fakeExit struct {
	status   egress.Status
	announce func() []netip.Prefix
	enable   func(bool)
	write    func(frames [][]byte, hold netstack.Hold)
}

var _ egress.Exit = (*fakeExit)(nil)

func (f *fakeExit) Run(ctx context.Context) error {
	<-ctx.Done()
	return nil
}

func (f *fakeExit) Close() error { return nil }

func (f *fakeExit) SetEnabled(on bool) {
	if f.enable != nil {
		f.enable(on)
	}
}

func (f *fakeExit) Egress(frames [][]byte, hold netstack.Hold) {
	if f.write != nil {
		f.write(frames, hold)
	}
}

func (f *fakeExit) Announce() []netip.Prefix {
	if f.announce == nil {
		return nil
	}
	return f.announce()
}

func (f *fakeExit) Status() egress.Status { return f.status }

// The status renders an exit's Status field for field, its families ready
// from the exit's own word rather than from what the capability advertises,
// the limit, its refusals and the packets dropped with no tracked flow from
// every exit's part, and the rules' counters and the host's connection table
// from the backend's detail, zero or left out where it has none
func TestStatusRendersTheExitsStatusFieldForField(t *testing.T) {
	passAt := time.Date(2026, 10, 25, 7, 0, 0, 0, time.UTC)
	advertise := []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}
	count, most := uint64(9000), uint64(262144)
	status := egress.Status{
		Backend: "nftables", Where: "nftables table inet ranet3 chains forward, forward6 and postrouting",
		Ready4: true, Unready: "ipv6 is not forwarded", Skipped: "ipv6 has no member to read from",
		Advertise: advertise, Announced: advertise[:1],
		Translate: []egress.Class{
			{From: schema.MustPrefix("0.0.0.0/0"), To: egress.Translation{Addr: netip.MustParseAddr("198.51.100.7")}},
			{From: schema.MustPrefix("198.51.100.0/24"), To: egress.Translation{None: true}},
		},
		Return: true,
		Share:  1000, Refused4: 7, Refused6: 1, Dropped4: 4, Dropped6: 2,
		PassAt: passAt, Err: "list rules: no",
		Rules: &egress.Rules{
			Installed: 3, Flows: 5, Bytes: 420, Untranslated: 2, ConntrackCount: &count, ConntrackMax: &most,
			Conflicts: []string{"ip table nat chain POSTROUTING at priority 100"},
		},
	}
	want := control.EgressStatus{
		Enabled: true, Where: status.Where,
		Ready: []string{"ipv4"}, Unready: status.Unready, Skipped: status.Skipped,
		Translate: []control.EgressClass{
			{From: netip.MustParsePrefix("0.0.0.0/0"), To: "198.51.100.7"},
			{From: netip.MustParsePrefix("198.51.100.0/24"), To: "none"},
		},
		Return:    true,
		Advertise: advertise, Announced: advertise[:1],
		Share: 1000, Refused: control.EgressPackets{IPv4: 7, IPv6: 1}, Dropped: control.EgressPackets{IPv4: 4, IPv6: 2},
		PassAt: passAt, Installed: 3, Flows: 5, Bytes: 420, Untranslated: 2, ConntrackCount: &count, ConntrackMax: &most,
		Conflicts: status.Rules.Conflicts, Err: status.Err,
	}
	c := writable(t)
	if got := c.exitStatus(); !reflect.DeepEqual(got, control.EgressStatus{}) {
		t.Errorf("a node with no exit reports %+v, want the capability off", got)
	}
	exit := &fakeExit{status: status}
	c.SetExit(exit)
	if got := c.exitStatus(); !reflect.DeepEqual(got, want) {
		t.Errorf("the status renders\n%+v\nwant\n%+v", got, want)
	}
	exit.status.Ready4, exit.status.Ready6, exit.status.Rules = false, true, nil
	want.Ready, want.Installed, want.Flows, want.Bytes, want.Untranslated, want.Conflicts = []string{"ipv6"}, 0, 0, 0, 0, nil
	want.ConntrackCount, want.ConntrackMax = nil, nil
	if got := c.exitStatus(); !reflect.DeepEqual(got, want) {
		t.Errorf("an exit holding no rules renders\n%+v\nwant\n%+v", got, want)
	}
}

// verbExit is an exit whose status runs verb first, as a command that comes while a status is read
type verbExit struct {
	fakeExit
	verb func()
}

func (v *verbExit) Status() egress.Status {
	v.verb()
	return v.fakeExit.Status()
}

// A status names the same stop at the exit and beside it, also where the command that stops comes while it is read
func TestStatusNamesOneStopWhereACommandComesMeanwhile(t *testing.T) {
	for verb, stop := range map[string]func(*Client) error{
		"disable reconciler": func(c *Client) error {
			_, err := c.SetSubsystem(context.Background(), control.SubsystemReconciler, false)
			return err
		},
		"down": func(c *Client) error {
			_, err := c.Down(context.Background())
			return err
		},
	} {
		t.Run(verb, func(t *testing.T) {
			c, _, _ := downable(t, t.TempDir())
			c.SetExit(&verbExit{verb: func() {
				if err := stop(c); err != nil {
					t.Errorf("the %s while a status is read failed: %v", verb, err)
				}
			}})
			for _, behind := range []bool{false, true} {
				status, want := c.Status(), ""
				switch {
				case status.Down != nil:
					want = control.ExitStoppedDown
				case slices.Contains(status.Disabled, control.SubsystemReconciler):
					want = control.ExitStoppedDisabled
				}
				if status.Exit.Stopped != want || behind && want == "" {
					t.Errorf("behind the %s %t, the status has the exit stopped by %q beside the stop %q", verb, behind, status.Exit.Stopped, want)
				}
			}
		})
	}
}
