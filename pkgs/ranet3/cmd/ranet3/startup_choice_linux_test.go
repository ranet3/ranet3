// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package main

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/internal/client"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/egress"
	kernelexit "ranet3.com/pkgs/ranet3/internal/egress/kernel"
	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/schema"
)

// saveExit saves a chosen exit in f's state directory and returns a read of the record there, empty where there is none
func saveExit(t *testing.T, f *daemonFiles) (record func() string) {
	t.Helper()
	if err := os.Mkdir(f.opts.stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := exitchoice.Save(f.opts.stateDir, exitchoice.Choice{Kind: "path", Name: "far"}, time.Now()); err != nil {
		t.Fatal(err)
	}
	record = func() string {
		t.Helper()
		body, err := os.ReadFile(filepath.Join(f.opts.stateDir, "exit"))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		return string(body)
	}
	if record() == "" {
		t.Fatal("setup: no exit is saved")
	}
	return record
}

// A start on a file that writes fallback = "none" and no default is refused before it builds anything, also where a saved
// choice would name the exit, and that choice stays.
func TestDaemonRefusesAWrittenNoneWithoutADefault(t *testing.T) {
	for _, saves := range []bool{false, true} {
		t.Run("with an exit saved "+strconv.FormatBool(saves), func(t *testing.T) {
			logged := logTo(t)
			f := writeDaemonFiles(t, `
  exit:
    paths: {far: ["3fff:b:0:306::3"]}
    fallback: none
`)
			record := func() string { return "" }
			if saves {
				record = saveExit(t, f)
			}
			saved := record()
			s := unforced(production)
			s.node = func(*config.Config, string, *events.Bus) (*client.Client, error) {
				return nil, errors.New("the start built its node")
			}
			if code := exited(t, runAsync(f, s)); code != 1 {
				t.Errorf("the start exited %d, want 1", code)
			}
			if !strings.Contains(logged.String(), "err="+strconv.Quote(noneNeedsDefault)+"\n") {
				t.Errorf("the start's log lacks %q:\n%s", noneNeedsDefault, logged.String())
			}
			if got := record(); got != saved {
				t.Errorf("the start left the record %q, want %q", got, saved)
			}
		})
	}
}

// A start on a file without cap.exit that is refused or stopped while it builds never stood, so the exit saved before it is
// still there for the next start
func TestDaemonRefusedOrStoppedInItsBuildKeepsTheSavedExit(t *testing.T) {
	claimNamespace(t)
	refused := errors.New("refused for the test")
	for _, tc := range []struct {
		name string
		edit func(*testing.T, *stages)
		code int
		logs string
	}{
		{"refused at antispoof", func(_ *testing.T, s *stages) {
			s.border = func(*egress.Border, egress.BorderRuntime) (*kernelexit.BorderFilter, error) { return nil, refused }
		}, 1, refused.Error()},
		{"refused at exit", func(_ *testing.T, s *stages) {
			s.exit = func(*config.Config, *client.Client, *events.Bus) (egress.Exit, error) { return nil, refused }
		}, 1, refused.Error()},
		{"refused at kernel", func(_ *testing.T, s *stages) {
			s.kernel = func(kernel.Table, kernel.Runtime, kernel.RouteSource) (*kernel.Reconciler, error) {
				return nil, refused
			}
		}, 1, refused.Error()},
		{"stopped behind its node", func(t *testing.T, s *stages) {
			border := s.border
			s.border = func(cfg *egress.Border, rt egress.BorderRuntime) (*kernelexit.BorderFilter, error) {
				stopInTheBuild(t, syscall.SIGTERM)
				return border(cfg, rt)
			}
		}, 0, "undoes what it built"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logged := logTo(t)
			f := writeDaemon(t, exitCaps)
			record := saveExit(t, f)
			saved := record()
			var bus atomic.Pointer[events.Bus]
			s := watched(&bus)
			tc.edit(t, &s)
			if code := exited(t, runAsync(f, s)); code != tc.code {
				t.Errorf("the start exited %d, want %d", code, tc.code)
			}
			if started := recorded(&bus, "daemon.started"); started != 0 || !strings.Contains(logged.String(), tc.logs) {
				t.Fatalf("the start recorded %d starts, want none and a log holding %q:\n%s", started, tc.logs, logged.String())
			}
			if got := record(); got != saved {
				t.Errorf("the start left the record %q, want %q", got, saved)
			}
		})
	}
}

// A start on a file without cap.exit ends the saved exit once it stands: behind the first pass where a reconciler runs, and
// once admitted where none does. One whose first pass fails keeps it. The kernel refuses ::1 on the tun, which fails the pass.
func TestDaemonEndsTheSavedExitOnceItStands(t *testing.T) {
	claimNamespace(t)
	for _, tc := range []struct {
		name  string
		edit  func(*stages)
		fails bool
	}{
		{"a first pass that succeeds", func(*stages) {}, false},
		{"no reconciler", func(s *stages) {
			s.load = func(path string) (*config.Config, error) {
				cfg, err := config.Load(path)
				if err != nil {
					return nil, err
				}
				cfg.Cap.Table = nil
				return cfg, nil
			}
		}, false},
		{"a first pass that fails", func(s *stages) {
			build := s.kernel
			s.kernel = func(table kernel.Table, rt kernel.Runtime, src kernel.RouteSource) (*kernel.Reconciler, error) {
				table.Addresses = append(slices.Clone(table.Addresses), schema.MustPrefix("::1/128"))
				return build(table, rt, src)
			}
		}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logged := logTo(t)
			f := writeDaemon(t, "")
			record := saveExit(t, f)
			saved := record()
			var parts daemonParts
			s := parts.stages()
			tc.edit(&s)
			code := runAsync(f, s)
			stop := sync.OnceValue(func() int {
				signalSelf(t, syscall.SIGTERM)
				return exited(t, code)
			})
			defer stop()
			waitTill(t, "the start", func() bool { return recorded(&parts.bus, "daemon.started") != 0 })
			if routes := parts.routes.Load(); routes != nil {
				select {
				case <-routes.FirstPass():
				case <-time.After(daemonSettle):
					t.Fatalf("the first pass did not end within %s", daemonSettle)
				}
			}
			if failed := strings.Contains(logged.String(), `msg="kernel reconcile failed, retrying"`); failed != tc.fails {
				t.Fatalf("a pass failed %t, want %t:\n%s", failed, tc.fails, logged.String())
			}
			want := ""
			if tc.fails {
				want = saved
				// long past an end that does not ask how the pass went
				time.Sleep(daemonQuiet)
			} else {
				waitTill(t, "the end of the saved exit", func() bool { return record() == "" })
			}
			if got := stop(); got != 0 {
				t.Errorf("the daemon exited %d after SIGTERM", got)
			}
			if got := record(); got != want {
				t.Errorf("the start left the record %q, want %q", got, want)
			}
		})
	}
}
