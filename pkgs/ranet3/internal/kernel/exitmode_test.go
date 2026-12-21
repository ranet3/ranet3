// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"reflect"
	"testing"

	"ranet3.com/pkgs/ranet3/schema"
)

func TestExitModeFallback(t *testing.T) {
	for _, c := range []struct {
		fallback Fallback
		refuses  bool
		valid    bool
	}{
		{"", true, true},
		{FallbackNone, true, true},
		{FallbackUplink, false, true},
		{"UPLINK", true, false},
	} {
		mode := ExitMode{Fallback: c.fallback}
		if got := mode.Refuses(); got != c.refuses {
			t.Errorf("Refuses() for fallback %q returned %t, want %t", c.fallback, got, c.refuses)
		}
		if err := mode.Validate(); (err == nil) != c.valid {
			t.Errorf("Validate() for fallback %q returned %v, want valid = %t", c.fallback, err, c.valid)
		}
	}
}

func TestExitModeValidatesFallbackPolicy(t *testing.T) {
	inbound := []string{"443/tcp"}
	lan := []schema.Prefix{schema.MustPrefix("203.0.113.0/24")}
	for _, fallback := range []Fallback{"", FallbackNone} {
		mode := ExitMode{Fallback: fallback, Inbound: inbound, LAN: lan}
		if err := mode.Validate(); err != nil {
			t.Errorf("fallback %q refused valid inbound and lan entries with %v", fallback, err)
		}
		if err := (ExitMode{Fallback: fallback, Forward: []string{"["}}).Validate(); err == nil {
			t.Errorf("fallback %q accepted a malformed forward pattern", fallback)
		}
		if err := (ExitMode{Fallback: fallback, Inbound: []string{"0/tcp"}}).Validate(); err == nil {
			t.Errorf("fallback %q accepted inbound port 0", fallback)
		}
		if err := (ExitMode{Fallback: fallback, LAN: []schema.Prefix{{}}}).Validate(); err == nil {
			t.Errorf("fallback %q accepted an invalid lan prefix", fallback)
		}
	}
	if err := (ExitMode{Fallback: FallbackUplink, Inbound: inbound}).Validate(); err == nil {
		t.Error("uplink accepted inbound services")
	}
	if err := (ExitMode{Fallback: FallbackUplink, LAN: lan}).Validate(); err == nil {
		t.Error("uplink accepted lan prefixes")
	}
}

// defaultsBy is a host whose IPv4 default leaves by v4 and whose IPv6 default leaves by v6, each holding the links named
func defaultsBy(v4, v6 string, links ...string) NetworkState {
	var state NetworkState
	state.IPv4.Default.Interface, state.IPv6.Default.Interface = v4, v6
	for _, name := range links {
		state.IPv4.Links = append(state.IPv4.Links, Link{Name: name})
		state.IPv6.Links = append(state.IPv6.Links, Link{Name: name})
	}
	return state
}

// a name forward writes is refused where it is the tun or the link either
// family's default leaves by, and a pattern matching one is left to the
// expansion, which skips it
func TestForwardRefusesTheTunAndTheUplinkByName(t *testing.T) {
	host := defaultsBy("eth0", "wlan0", "docker0", "eth0", "wlan0")
	for entry, says := range map[string]string{
		"ranet3": "kernel: cap.exit forward ranet3 is the mesh's own tun, whose traffic never follows the mode: remove it from forward",
		"eth0":   "kernel: cap.exit forward eth0 is the link the IPv4 default leaves by, whose traffic never follows the mode: remove it from forward",
		"wlan0":  "kernel: cap.exit forward wlan0 is the link the IPv6 default leaves by, whose traffic never follows the mode: remove it from forward",
	} {
		err := ExitMode{Forward: []string{"docker0", entry}}.RefuseNamed("ranet3", host)
		if err == nil || err.Error() != says {
			t.Errorf("forward %s was refused with %v, want %q", entry, err, says)
		}
	}
	for _, forward := range [][]string{{"docker0"}, {"eth*"}, {"ranet?"}, {"*"}, {`eth\0`}, {"veth9"}} {
		if err := (ExitMode{Forward: forward}).RefuseNamed("ranet3", host); err != nil {
			t.Errorf("forward %v was refused: %v", forward, err)
		}
	}
	// a host with no default refuses the tun alone
	if err := (ExitMode{Forward: []string{"eth0"}}).RefuseNamed("ranet3", NetworkState{}); err != nil {
		t.Errorf("forward eth0 on a host with no default was refused: %v", err)
	}
}

// the mode reaches the reconciler through the table, and normalizing puts forward in one order with each entry once
func TestTableCarriesTheModeNormalized(t *testing.T) {
	if mode := (Table{}).Normalized().Mode(); mode != nil {
		t.Errorf("a table with no mode normalized to %+v", mode)
	}
	written := &ExitMode{Forward: []string{"eth1", "docker*", "eth1"}}
	table := Table{}.WithMode(written)
	if got, want := table.Normalized().Mode(), (&ExitMode{Forward: []string{"docker*", "eth1"}}); !reflect.DeepEqual(got, want) {
		t.Errorf("the table runs the mode %+v, want %+v", got, want)
	}
	if !reflect.DeepEqual(Table{}.WithMode(&ExitMode{}).Normalized(), Table{}.WithMode(&ExitMode{Forward: []string{}}).Normalized()) {
		t.Error("an empty forward and none normalize apart")
	}
	if reflect.DeepEqual(Table{}.Normalized(), Table{}.WithMode(&ExitMode{}).Normalized()) {
		t.Error("mode off and mode 2 with no forward normalize alike")
	}
	if err := (Table{}.WithMode(&ExitMode{Forward: []string{Loopback}})).Validate(); err == nil {
		t.Error("a table running a mode forwarding the loopback link was taken")
	}
}
