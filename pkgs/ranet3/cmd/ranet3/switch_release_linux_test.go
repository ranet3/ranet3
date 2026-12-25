// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package main

import (
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/kernel"
)

// sourcedChains are the chains of the sourced filter
var sourcedChains = []string{"sourced", "sourcedcheck", "sourcedoutput"}

// goes fails t unless the kill switch read found is gone whole and open, its chains and its rules at 5445 and 5450, and every other
// rule and the sourced filter's chains stand as they did
func (s *heldSwitch) goes(t *testing.T, when string, sourced []string) {
	t.Helper()
	if got := standingChains(t); len(got) != 0 {
		t.Errorf("%s the kill switch's chains are %q, want none", when, got)
	}
	switched := switchRules(s.rules)
	want := slices.DeleteFunc(slices.Clone(s.rules), func(rule kernel.DumpedRule) bool { return slices.Contains(switched, rule) })
	if got := dumpRules(t); !slices.Equal(got, want) {
		t.Errorf("%s the rules are %+v, want %+v, which lack the kill switch's %+v alone", when, got, want, switched)
	}
	if got := chainsHeld(t, sourcedChains...); !slices.Equal(got, sourced) {
		t.Errorf("%s the sourced filter's chains are %q, want %q", when, got, sourced)
	}
	if silent := s.end.silent(); len(silent) != 0 {
		t.Errorf("%s nothing arrives of the senders %q, want both to arrive", when, silent)
	}
}

// clears starts the owner's daemon once more on file, its node file as the test wrote it, takes out the sourced key where it holds
// one, which retires that key's rules, and stops the daemon, so the namespace ends without a rule or a table of an earlier run
func clears(t *testing.T, f *daemonFiles, file []byte) {
	t.Helper()
	if err := os.WriteFile(f.opts.configPath, file, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(f.opts.stateDir, "down")); err != nil {
		t.Fatal(err)
	}
	last := startInstance(t, "the last start", f, "")
	if !last.runs(t) {
		t.Fatalf("the last start exited %d before it ran", last.status(t))
	}
	if strings.Contains(string(file), sourcedKey) {
		rewrite(t, f.opts.configPath, sourcedKey, "")
		if status, answer := ask(t, f.opts.controlPath, http.MethodPost, control.PathReload, &control.Request{}); status != http.StatusOK {
			t.Errorf("the reload without the sourced key answered %d %q", status, answer)
		}
	}
	if code := last.end(t); code != 0 {
		t.Errorf("the last start exited %d after SIGTERM, want 0", code)
	}
}

// releases are the two starts that take a kill switch away. One is of a node taken down and refused at its antispoof filter, so no
// pass of its reconciler takes a rule the release left. The other has no cap.table, so it has no reconciler.
var releases = []struct {
	name string
	// asksNone makes the owner's files those of the next start
	asksNone func(*testing.T, *daemonFiles)
	filter   string
}{
	{name: "node taken down", asksNone: takeDown, filter: refusedFilter},
	{name: "no cap.table", asksNone: withoutTable},
}

// releasedWhole has leave end an owner on caps with its kill switch standing, and fails t unless each of releases takes the switch
// away whole
func releasedWhole(t *testing.T, caps string, leave func(*testing.T, *instance)) {
	for _, test := range releases {
		t.Run(test.name, func(t *testing.T) {
			ownNamespace(t, func(t *testing.T) {
				s := startOwner(t, caps)
				f := s.owner.files
				file, err := os.ReadFile(f.opts.configPath)
				if err != nil {
					t.Fatal(err)
				}
				leave(t, s.owner)
				s.read(t)
				sourced := chainsHeld(t, sourcedChains...)
				test.asksNone(t, f)
				next := startInstance(t, "the next start", f, test.filter)
				want := 1
				if test.filter != refusedFilter {
					want = 0
					if !next.runs(t) {
						t.Fatalf("the next start exited %d before it ran", next.status(t))
					}
					s.goes(t, "beside the next start", sourced)
					next.signal(t, syscall.SIGTERM)
				}
				if code := next.status(t); code != want {
					t.Errorf("the next start exited %d, want %d", code, want)
				}
				s.goes(t, "past the next start", sourced)
				clears(t, f, file)
			})
		})
	}
}

// A kill switch whose owner SIGKILL ended goes whole at the next start that asks for none, and the host's traffic leaves again
func TestKilledOwnersKillSwitchGoesWholeAtAStartThatAsksForNone(t *testing.T) {
	releasedWhole(t, ownerCaps, func(t *testing.T, owner *instance) {
		owner.signal(t, syscall.SIGKILL)
		owner.status(t)
		waitTill(t, "the end of the killed owner's tun", func() bool {
			_, err := net.InterfaceByName(daemonTUN)
			return err != nil
		})
	})
}

// A kill switch left by a stop that failed at its sourced part goes whole at the next start that asks for none, while the down set
// and the sourced protection stay
func TestCutShortStopsKillSwitchGoesWholeAtAStartThatAsksForNone(t *testing.T) {
	releasedWhole(t, sourcedKey+ownerCaps, func(t *testing.T, owner *instance) {
		lookalike(t, unix.RTM_NEWRULE, unix.NLM_F_CREATE|unix.NLM_F_EXCL)
		if code := owner.end(t); code != 1 {
			t.Fatalf("precondition: the owner whose stop another program's rule at 5399 cuts short exited %d, want 1", code)
		}
		lookalike(t, unix.RTM_DELRULE, 0)
		if !ownRule(t, 5404) || len(chainsHeld(t, sourcedChains...)) != len(sourcedChains) {
			t.Fatalf("precondition: the stop cut short left the sourced filter's chains %q and the rules %+v, want all three chains and a rule at 5404",
				chainsHeld(t, sourcedChains...), dumpRules(t))
		}
	})
}
