// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/kernel"
)

// kernelRendered is the Kernel row of status and the Kernel: note below the table, as RenderStatus prints them
func kernelRendered(status control.Status) (row, note string) {
	var out strings.Builder
	control.RenderStatus(&out, status)
	for line := range strings.Lines(out.String()) {
		name, value, _ := strings.Cut(strings.TrimSpace(line), " ")
		switch name {
		case "Kernel":
			row = strings.TrimSpace(value)
		case "Kernel:":
			note = strings.TrimSpace(value)
		}
	}
	return row, note
}

// The control surface reports cap.exit's mode as the last pass ran it, each
// forwarded link, skip and unaddressed family, and no mode at all in mode off.
func TestExitStatusReportsThePassAndNothingInModeOff(t *testing.T) {
	if got := kernelExit(nil); got != nil {
		t.Errorf("mode off reports %+v, want no mode", got)
	}
	got := kernelExit(&kernel.ExitStatus{
		Forwarded:   []string{"br-1", "docker0"},
		Skipped:     []kernel.ForwardSkip{{Entry: "e*", Link: "eth0", Reason: "the link the IPv4 default leaves by"}},
		Unaddressed: []kernel.Family{kernel.FamilyIPv6},
	})
	want := &control.KernelExit{
		Forwarded:   []string{"br-1", "docker0"},
		Skipped:     []control.KernelSkip{{Entry: "e*", Link: "eth0", Reason: "the link the IPv4 default leaves by"}},
		Unaddressed: []string{"ipv6"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("the pass's mode reports %+v, want %+v", got, want)
	}
}

// the control surface carries the switch's drops once a read of the reconciler's process found them, and none before
func TestExitStatusCarriesTheSwitchsDropsOnceRead(t *testing.T) {
	for _, c := range []struct {
		fallback kernel.FallbackStatus
		want     *control.FallbackDrops
	}{
		{kernel.FallbackStatus{State: kernel.FallbackNotHolding, Fault: "netlink: dump interrupted"}, nil},
		{kernel.FallbackStatus{State: kernel.FallbackHolding, Dropped: 5, DroppedBytes: 300, DropsRead: true}, &control.FallbackDrops{Packets: 5, Bytes: 300}},
		{kernel.FallbackStatus{State: kernel.FallbackNotHolding, Fault: "netlink: dump interrupted", DropsRead: true}, &control.FallbackDrops{}},
	} {
		got := kernelExit(&kernel.ExitStatus{Fallback: &c.fallback}).Fallback
		if !reflect.DeepEqual(got.Dropped, c.want) {
			t.Errorf("the switch %+v reports drops %+v, want %+v", c.fallback, got.Dropped, c.want)
		}
	}
	// macOS's rejects count nothing, which the status says rather than waiting for a read
	if got := kernelExit(&kernel.ExitStatus{Fallback: &kernel.FallbackStatus{State: kernel.FallbackHolding, Uncounted: true}}).Fallback; got.Dropped != nil || !got.Uncounted {
		t.Errorf("an uncounted switch reports %+v, want no drops and uncounted", got)
	}
}

// the control surface carries the reconciler's path as each state reads it, up with the families installed and down with the SID and the table's answer, and none outside mode 3
func TestExitPathStatusCarriesEachState(t *testing.T) {
	via := []netip.Addr{netip.MustParseAddr("3fff:b:0:206::1"), netip.MustParseAddr("3fff:b:0:306::3")}
	source := netip.MustParseAddr("3fff::2")
	for name, c := range map[string]struct {
		path *kernel.PathStatus
		want *control.KernelExitPath
	}{
		"outside mode 3": {},
		"up": {
			&kernel.PathStatus{Via: via, Source: source, Installed: []kernel.Family{kernel.FamilyIPv4, kernel.FamilyIPv6}},
			&control.KernelExitPath{Via: []string{"3fff:b:0:206::1", "3fff:b:0:306::3"}, Source: "3fff::2", State: "up", Installed: []string{"ipv4", "ipv6"}},
		},
		"down": {
			&kernel.PathStatus{Via: via, Source: source, Down: via[1], Verdict: "held"},
			&control.KernelExitPath{Via: []string{"3fff:b:0:206::1", "3fff:b:0:306::3"}, Source: "3fff::2", State: "down", Down: "3fff:b:0:306::3", Verdict: "held"},
		},
	} {
		if got := kernelExitPath(c.path); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: the path reads %+v, want %+v", name, got, c.want)
		}
	}
}

// The control surface carries the reconciler's count of the overlay prefixes its down set refuses, and says where its last pass
// could not list the rules so the count is not known
func TestKernelStatusCarriesTheHeldCountOrThatItIsNotKnown(t *testing.T) {
	table := kernel.Table{ID: kernel.DefaultTable, Proto: kernel.DefaultProtocol}
	for _, stats := range []kernel.Stats{{Held: 2}, {HeldUnknown: true}} {
		got := kernelStatusOf("table 200 protocol 155", table, stats, true)
		if got.Held != stats.Held || got.HeldUnknown != stats.HeldUnknown {
			t.Errorf("the record %+v reports held %d, unknown %v", stats, got.Held, got.HeldUnknown)
		}
	}
}

// The control surface carries each write the reconciler's last pass owes beside a running set, by prefix
func TestKernelStatusCarriesTheWritesOwed(t *testing.T) {
	table := kernel.Table{ID: kernel.DefaultTable, Proto: kernel.DefaultProtocol}
	owed := []string{"delete the pair of 192.0.2.0/25 (32765, 32764)", "delete the refusal of 3fff::/21 (32765)"}
	if got := kernelStatusOf("table 200 protocol 155", table, kernel.Stats{Owed: owed}, true); !reflect.DeepEqual(got.Owed, owed) || got.Held != 0 {
		t.Errorf("the record owing %q reports %q and held %d", owed, got.Owed, got.Held)
	}
}

// A start whose pass has not ended still holds the stopped pass's record, which
// the Kernel row reads as no pass yet rather than ready with the reconciler not
// disabled, while a stopped reconciler keeps that record's time and reads disabled
func TestKernelStatusReadsAStoppedRecordAsNoPassOfAStart(t *testing.T) {
	at := time.Now()
	table := kernel.Table{ID: kernel.DefaultTable, Proto: kernel.DefaultProtocol}
	for _, c := range []struct {
		name    string
		stats   kernel.Stats
		enabled bool
		ready   bool
		note    string
		passAt  time.Time
	}{
		{"start before its pass", kernel.Stats{At: at, Stopped: true}, true, false, "no pass yet", time.Time{}},
		{"stopped reconciler", kernel.Stats{At: at, Stopped: true}, false, false, "reconciler disabled", at},
		{"start after its pass", kernel.Stats{At: at}, true, true, "", at},
	} {
		status := kernelStatusOf("table 200 protocol 155", table, c.stats, c.enabled)
		row, note := kernelRendered(control.Status{Kernel: status})
		if strings.HasPrefix(row, "ready") != c.ready || note != c.note || !status.PassAt.Equal(c.passAt) || status.Disabled == c.enabled {
			t.Errorf("%s: the Kernel row read %q with the note %q, pass_at %v and disabled %v, want ready %v, the note %q, pass_at %v and disabled %v",
				c.name, row, note, status.PassAt, status.Disabled, c.ready, c.note, c.passAt, !c.enabled)
		}
	}
}
