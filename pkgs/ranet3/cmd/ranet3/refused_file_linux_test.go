// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package main

import (
	"errors"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/kernel"
)

const (
	noneAlone = "  exit:\n    fallback: none\n"
	autoLine  = "    default: auto\n"
)

// corrections are the two ways out the refusal of a file with noneAlone names, and whether the daemon then asks for the kill switch
var corrections = []struct {
	name, exit string
	switched   bool
}{
	{"with a default", "  exit:\n" + autoLine + "    fallback: none\n", true},
	{"without fallback", "  exit: {}\n", false},
}

// refusedForItsFile fails t unless a start on f, whose file writes fallback = "none" and no default, exits 1 and names the file and why
func refusedForItsFile(t *testing.T, f *daemonFiles) {
	t.Helper()
	start := startInstance(t, "the refused start", f, "")
	if start.runs(t) {
		t.Errorf("the start on a file with fallback = \"none\" and no default runs, want it refused")
		start.end(t)
		return
	}
	if code := start.status(t); code != 1 {
		t.Errorf("the refused start exited %d, want 1", code)
	}
	if want := " config=" + f.opts.configPath + " err=" + strconv.Quote(noneNeedsDefault) + "\n"; !strings.Contains(start.said.String(), want) {
		t.Errorf("the refused start's log lacks %q", want)
	}
}

// A start refused for a written "none" without a default writes nothing on the host. Once the file is corrected in either way the same
// start runs, with the kill switch or on the host's own uplink.
func TestDaemonStartsOnceItsRefusedFileIsCorrected(t *testing.T) {
	for _, way := range corrections {
		t.Run(way.name, func(t *testing.T) {
			ownNamespace(t, func(t *testing.T) {
				f := writeDaemonFiles(t, "\n"+noneAlone)
				rules := dumpRules(t)
				refusedForItsFile(t, f)
				if got, table := dumpRules(t), listed(); !slices.Equal(got, rules) || table != "" || ownRoutes(t) != 0 {
					t.Errorf("past the refused start stand the rules %+v, %d routes and the table %q, want the rules %+v alone", got, ownRoutes(t), table, rules)
				}
				if _, err := net.InterfaceByName(daemonTUN); err == nil {
					t.Error("the refused start left its tun")
				}
				for _, path := range []string{f.opts.controlPath, f.opts.stateDir} {
					if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
						t.Errorf("past the refused start %s is there (%v)", path, err)
					}
				}
				rewrite(t, f.opts.configPath, noneAlone, way.exit)
				next := startInstance(t, "the next start", f, "")
				if !next.runs(t) {
					t.Fatalf("the start on the corrected file exited %d", next.status(t))
				}
				next.passes(t, 1)
				if chains := standingChains(t); (len(chains) != 0) != way.switched {
					t.Errorf("under the corrected file the kill switch's chains are %q, want some %t", chains, way.switched)
				}
				if code := next.end(t); code != 0 {
					t.Errorf("the daemon on the corrected file exited %d after SIGTERM, want 0", code)
				}
			})
		})
	}
}

// A start refused for its file leaves the kill switch of a killed daemon whole, also on a node taken down, where a start that built its
// node would delete it. The switch goes by hand with no daemon, or at the start on a file that chooses no exit, and a file with a
// default takes it over.
func TestStartRefusedForItsFileLeavesAKilledOwnersKillSwitch(t *testing.T) {
	refused := func(t *testing.T) (*heldSwitch, []byte) {
		t.Helper()
		s, file := killedOwner(t, ownerCaps)
		f := s.owner.files
		rewrite(t, f.opts.configPath, autoLine, "")
		for _, when := range []string{"past the refused start", "past the refused start of a node taken down"} {
			refusedForItsFile(t, f)
			s.keeps(t, when, true)
			if lock := locked(t); lock.Held {
				t.Errorf("%s the lock reads %+v, want none", when, lock)
			}
			takeDown(t, f)
		}
		if err := os.Remove(filepath.Join(f.opts.stateDir, "down")); err != nil {
			t.Fatal(err)
		}
		return s, file
	}
	t.Run("deleted by hand", func(t *testing.T) {
		ownNamespace(t, func(t *testing.T) {
			s, file := refused(t)
			sourced := chainsHeld(t, sourcedChains...)
			deleteSwitchRules(t)
			deleteSwitchChains(t)
			s.goes(t, "past the delete by hand", sourced)
			clears(t, s.owner.files, file)
		})
	})
	for _, way := range corrections {
		t.Run(way.name, func(t *testing.T) {
			ownNamespace(t, func(t *testing.T) {
				s, _ := refused(t)
				f := s.owner.files
				rewrite(t, f.opts.configPath, noneAlone, way.exit)
				next := startsNext(t, f, "")
				next.passes(t, 1)
				if way.switched {
					s.keeps(t, "under the corrected file", false)
				} else {
					// a pass is recorded ahead of its delete of the chains, so they can still stand right behind the record
					waitTill(t, "the end of the kill switch under the corrected file", func() bool {
						return len(standingChains(t))+len(switchRules(dumpRules(t))) == 0
					})
					if silent := s.end.silent(); len(silent) != 0 {
						t.Errorf("under the corrected file nothing arrives of the senders %q, want both to arrive", silent)
					}
				}
				endsNext(t, next, "")
			})
		})
	}
}

// A reload that takes the default out of a file with fallback = "none" is refused over the socket in the start's words. The exit and
// its kill switch stay, and the commands of the running daemon go on.
func TestReloadRefusedForItsFileLeavesTheDaemonItsCommands(t *testing.T) {
	ownNamespace(t, func(t *testing.T) {
		s := startOwner(t, ownerCaps)
		s.read(t)
		rewrite(t, s.owner.files.opts.configPath, autoLine, "")
		if _, err := s.owner.socket.Reload(); err == nil || !strings.Contains(err.Error(), noneNeedsDefault) {
			t.Errorf("the reload was answered with %v, want %q", err, noneNeedsDefault)
		}
		s.keeps(t, "past the refused reload", true)
		if status, err := s.owner.socket.Status(); err != nil || status.Kernel.Exit == nil || status.Kernel.Exit.Fallback == nil || status.Kernel.Exit.Fallback.State != string(kernel.FallbackHolding) {
			t.Errorf("past the refused reload the status is %+v (%v), want the kill switch holding", status.Kernel, err)
		}
		if result, err := s.owner.socket.ClearExit(); err != nil || result.Exit == nil || result.Exit.State != control.ExitApplied {
			t.Errorf("past the refused reload exit clear was answered with %+v, %v, want it applied", result, err)
		}
		if chains := standingChains(t); len(chains) != 0 {
			t.Errorf("past exit clear the kill switch's chains are %q, want none", chains)
		}
		if silent := s.end.silent(); len(silent) != 0 {
			t.Errorf("past exit clear nothing arrives of the senders %q, want both to arrive", silent)
		}
		if code := s.owner.end(t); code != 0 {
			t.Errorf("the daemon exited %d after SIGTERM, want 0", code)
		}
	})
}
