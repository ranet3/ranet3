// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/kernel"
)

func TestReconcilerPreparesTheFinalTable(t *testing.T) {
	var routes kernel.Reconciler
	r := ReconcilerOf(&routes)
	if r.PrepareFinal == nil {
		t.Fatal("missing final table preparation")
	}
	table := kernel.Table{Proto: 4}
	want := table.Validate()
	if want == nil {
		t.Fatal("expected a reserved protocol")
	}
	accept, err := r.PrepareFinal(table, nil, nil)
	if accept != nil || err == nil || err.Error() != want.Error() {
		t.Fatalf("final table preparation returned an offer %t and error %v, want no offer and %v", accept != nil, err, want)
	}
}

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

// SID resolution is independent of which defaults the last pass installed.
func TestExitPathStatusCarriesEachState(t *testing.T) {
	sids := []netip.Addr{netip.MustParseAddr("3fff:b:0:206::1"), netip.MustParseAddr("3fff:b:0:306::3")}
	wantSIDs := []string{"3fff:b:0:206::1", "3fff:b:0:306::3"}
	source := netip.MustParseAddr("3fff::2")
	for name, c := range map[string]struct {
		path *kernel.PathStatus
		want *control.KernelExitPath
	}{
		"no selected path": {},
		"up": {
			&kernel.PathStatus{SIDs: sids, Source: source, Installed: []kernel.Family{kernel.FamilyIPv4, kernel.FamilyIPv6}},
			&control.KernelExitPath{SIDs: wantSIDs, Source: "3fff::2", State: "up", Installed: []string{"ipv4", "ipv6"}},
		},
		"up without installed defaults": {
			&kernel.PathStatus{SIDs: sids, Source: source},
			&control.KernelExitPath{SIDs: wantSIDs, Source: "3fff::2", State: "up"},
		},
		"down": {
			&kernel.PathStatus{SIDs: sids, Source: source, Down: sids[1], Verdict: "held"},
			&control.KernelExitPath{SIDs: wantSIDs, Source: "3fff::2", State: "down", Down: "3fff:b:0:306::3", Verdict: "held"},
		},
		"down with one installed default": {
			&kernel.PathStatus{SIDs: sids, Source: source, Down: sids[0], Verdict: "held", Installed: []kernel.Family{kernel.FamilyIPv6}},
			&control.KernelExitPath{SIDs: wantSIDs, Source: "3fff::2", State: "down", Down: "3fff:b:0:206::1", Verdict: "held", Installed: []string{"ipv6"}},
		},
	} {
		if got := kernelExitPath(c.path); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: the path reads %+v, want %+v", name, got, c.want)
		}
	}
}

func TestKernelExitPathKeepsPacketOrderAndDownSID(t *testing.T) {
	waypoint := netip.MustParseAddr("3fff::1")
	down := netip.MustParseAddr("3fff::4")
	path := &kernel.PathStatus{
		SIDs:    []netip.Addr{netip.MustParseAddr("3fff::3"), waypoint, down, waypoint},
		Source:  netip.MustParseAddr("3fff::2"),
		Down:    down,
		Verdict: "held",
	}
	want := &control.KernelExitPath{
		SIDs:    []string{"3fff::3", "3fff::1", "3fff::4", "3fff::1"},
		Source:  "3fff::2",
		State:   "down",
		Down:    "3fff::4",
		Verdict: "held",
	}
	if got := kernelExitPath(path); !reflect.DeepEqual(got, want) {
		t.Errorf("the path reads %+v, want %+v", got, want)
	}
}

func TestKernelExitPathOwnsEachResult(t *testing.T) {
	sid := netip.MustParseAddr("3fff::1")
	path := &kernel.PathStatus{
		SIDs: []netip.Addr{sid}, Source: netip.MustParseAddr("3fff::2"),
		Down: sid, Verdict: "held", Installed: []kernel.Family{kernel.FamilyIPv4},
	}
	wantFirst := &control.KernelExitPath{
		SIDs: []string{"3fff::1"}, Source: "3fff::2", State: "down",
		Down: "3fff::1", Verdict: "held", Installed: []string{"ipv4"},
	}
	first := kernelExitPath(path)
	path.SIDs[0] = netip.MustParseAddr("3fff::3")
	path.Source = netip.MustParseAddr("3fff::4")
	path.Down, path.Verdict = path.SIDs[0], "unreachable"
	path.Installed[0] = kernel.FamilyIPv6
	if !reflect.DeepEqual(first, wantFirst) {
		t.Fatalf("after the input changed, the first path reads %+v, want %+v", first, wantFirst)
	}

	second := kernelExitPath(path)
	wantSecond := &control.KernelExitPath{
		SIDs: []string{"3fff::3"}, Source: "3fff::4", State: "down",
		Down: "3fff::3", Verdict: "unreachable", Installed: []string{"ipv6"},
	}
	if !reflect.DeepEqual(second, wantSecond) {
		t.Fatalf("the second path reads %+v, want %+v", second, wantSecond)
	}
	if !reflect.DeepEqual(first, wantFirst) {
		t.Fatalf("after the second conversion, the first path reads %+v, want %+v", first, wantFirst)
	}

	second.SIDs[0], second.Installed[0] = "", ""
	if !reflect.DeepEqual(first, wantFirst) {
		t.Errorf("after the second result changed, the first path reads %+v, want %+v", first, wantFirst)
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

// A table that waits for its kill switch leaves the last pass clean while the
// rejects already written for it refuse traffic, so the Kernel row reads not
// ready and a line under the rows says what is refused and why.
func TestKernelStatusTellsOfTrafficRefusedForAWaitingTable(t *testing.T) {
	table := kernel.Table{ID: kernel.DefaultTable, Proto: kernel.DefaultProtocol}
	const line = "\nKernel: this host's unbound traffic is refused for a reloaded cap.table that is not in force yet: "
	for _, waiting := range []string{"", "write the kill switch: first\nsecond"} {
		stats := kernel.Stats{At: time.Now(), SwitchWaiting: waiting}
		var out strings.Builder
		control.RenderStatus(&out, control.Status{Kernel: kernelStatusOf("interface utun6", table, stats, true)})
		want := waiting != ""
		if got := strings.Contains(out.String(), line+"write the kill switch: first second\n"); got != want {
			t.Errorf("waiting for %q the status tells of refused traffic %v, want %v:\n%s", waiting, got, want, out.String())
		}
		if got := strings.Contains(out.String(), "not ready, 0 installed"); got != want {
			t.Errorf("waiting for %q the Kernel row reads not ready %v, want %v:\n%s", waiting, got, want, out.String())
		}
	}
}

// A start whose pass has not ended still holds the stopped pass's record. The
// status answer says it is starting, which the Kernel row reads as not ready
// with the reconciler not disabled, and keeps the stopped pass's time as the
// metrics do. A stopped reconciler keeps that time too and reads disabled.
func TestKernelStatusReadsAStoppedRecordAsNoPassOfAStart(t *testing.T) {
	at := time.Unix(1764000000, 0)
	gauge := fmt.Sprintf("ranet3_kernel_pass_timestamp_seconds %d\n", at.Unix())
	table := kernel.Table{ID: kernel.DefaultTable, Proto: kernel.DefaultProtocol}
	for _, c := range []struct {
		name     string
		stats    kernel.Stats
		enabled  bool
		ready    bool
		note     string
		starting bool
	}{
		{"start before its pass", kernel.Stats{At: at, Stopped: true}, true, false, "no pass since it started", true},
		{"stopped reconciler", kernel.Stats{At: at, Stopped: true}, false, false, "reconciler disabled", false},
		{"start after its pass", kernel.Stats{At: at}, true, true, "", false},
	} {
		node := testClient(t)
		node.SetReconciler(Reconciler{Status: func() control.KernelStatus {
			return kernelStatusOf("table 200 protocol 155", table, c.stats, c.enabled)
		}})
		// the command reads the answer off the socket
		body, err := json.Marshal(node.Status())
		if err != nil {
			t.Fatal(err)
		}
		var status control.Status
		if err := json.Unmarshal(body, &status); err != nil {
			t.Fatal(err)
		}
		row, note := kernelRendered(status)
		var scrape strings.Builder
		node.renderKernel(&scrape)
		if strings.HasPrefix(row, "ready") != c.ready || note != c.note || status.Kernel.Starting != c.starting || !status.Kernel.PassAt.Equal(at) ||
			status.Kernel.Disabled == c.enabled || !strings.Contains(scrape.String(), gauge) {
			t.Errorf("%s: the Kernel row read %q with the note %q, starting %v, pass_at %v, disabled %v and the scrape\n%s\nwant ready %v, the note %q, starting %v, pass_at %v, disabled %v and %q",
				c.name, row, note, status.Kernel.Starting, status.Kernel.PassAt, status.Kernel.Disabled, scrape.String(), c.ready, c.note, c.starting, at, !c.enabled, gauge)
		}
	}
}
