// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"errors"
	"math"
	"runtime/debug"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/config"
)

func TestMemoryLimitLeaseRefusesSecondExitUntilFirstStops(t *testing.T) {
	noLimit(t)
	cfg, key, document := runtimeFixture(t)
	first := testClientOf(t, cfg, key, document)
	second := testClientOf(t, cfg, key, document)
	t.Cleanup(first.ExitStopped)
	t.Cleanup(second.ExitStopped)
	if err := first.SetExit(&budgetedExit{budget: 1 << 30}); err != nil {
		t.Fatal(err)
	}
	want := first.memory.set
	if err := second.SetExit(&budgetedExit{budget: 2 << 30}); !errors.Is(err, ErrMemoryLimitLeased) {
		t.Fatalf("second exit start returned %v, want memory lease refusal", err)
	}
	if got := debug.SetMemoryLimit(-1); got != want {
		t.Fatalf("second exit changed first exit's limit to %d, want %d", got, want)
	}
	second.ExitStopped()
	first.reweigh()
	if got := debug.SetMemoryLimit(-1); got != want {
		t.Fatalf("second stop or first reload changed the active limit to %d, want %d", got, want)
	}
	first.ExitStopped()
	if got := debug.SetMemoryLimit(-1); got != math.MaxInt64 {
		t.Fatalf("first exit stopped and left limit %d", got)
	}
}

func TestMemoryLimitLeaseKeepsFirstExitLimitedAfterSecondStops(t *testing.T) {
	noLimit(t)
	first, path, _, _ := reloadOf(t, func(*config.Config) {})
	cfg, key, document := runtimeFixture(t)
	second := testClientOf(t, cfg, key, document)
	t.Cleanup(second.ExitStopped)
	exit := &budgetedExit{budget: 1 << 30}
	if err := first.SetExit(exit); err != nil {
		t.Fatal(err)
	}
	if err := second.SetExit(&budgetedExit{budget: 2 << 30}); !errors.Is(err, ErrMemoryLimitLeased) {
		t.Fatalf("second exit start returned %v, want memory lease refusal", err)
	}
	second.ExitStopped()
	next := *first.config()
	joinedThird(t, first, &next)
	writeConfig(t, path, &next)
	if err := first.ReloadFrom(path); err != nil {
		t.Fatal(err)
	}
	if got, want := debug.SetMemoryLimit(-1), exit.MemoryLimit(first.NodeHeap()); got != want {
		t.Fatalf("first exit lost its limit after second stopped and first reloaded: got %d, want %d", got, want)
	}
	first.ExitStopped()
}

func TestMemoryLimitLeaseSamplesOnlyAfterFirstReleases(t *testing.T) {
	noLimit(t)
	cfg, key, document := runtimeFixture(t)
	first := testClientOf(t, cfg, key, document)
	t.Cleanup(first.ExitStopped)
	if err := first.SetExit(&budgetedExit{budget: 1 << 30}); err != nil {
		t.Fatal(err)
	}
	second := testClientOf(t, cfg, key, document)
	t.Cleanup(second.ExitStopped)
	if _, err := second.GivenMemoryLimit(); !errors.Is(err, ErrMemoryLimitLeased) {
		t.Fatalf("second sample returned %v, want memory lease refusal", err)
	}
	first.ExitStopped()
	if got, err := second.GivenMemoryLimit(); err != nil || got != math.MaxInt64 {
		t.Fatalf("second sample after release = %d, %v, want unlimited", got, err)
	}
	if err := second.SetExit(&budgetedExit{budget: 2 << 30}); err != nil {
		t.Fatal(err)
	}
	if got := debug.SetMemoryLimit(-1); got != second.memory.set || got == math.MaxInt64 {
		t.Fatalf("second node installed %d after first stopped, want %d", got, second.memory.set)
	}
	second.ExitStopped()
	if got := debug.SetMemoryLimit(-1); got != math.MaxInt64 {
		t.Fatalf("second node stopped and left limit %d", got)
	}
}

func TestMemoryLimitLeaseKeepsForeignLimitSetBeforeStopOrReload(t *testing.T) {
	for _, tc := range []struct {
		name    string
		reweigh bool
	}{{"stop", false}, {"reload", true}} {
		t.Run(tc.name, func(t *testing.T) {
			noLimit(t)
			cfg, key, document := runtimeFixture(t)
			first := testClientOf(t, cfg, key, document)
			t.Cleanup(first.ExitStopped)
			first.SetExit(&budgetedExit{budget: 1 << 30})
			second := testClientOf(t, cfg, key, document)
			t.Cleanup(second.ExitStopped)
			foreign := int64(768 << 20)
			debug.SetMemoryLimit(foreign)
			if tc.reweigh {
				first.reweigh()
				if got := debug.SetMemoryLimit(-1); got != foreign {
					t.Fatalf("reweigh replaced a foreign limit with %d, want %d", got, foreign)
				}
			}
			first.ExitStopped()
			if got := debug.SetMemoryLimit(-1); got != foreign {
				t.Fatalf("stop replaced a foreign limit with %d, want %d", got, foreign)
			}
			if got, err := second.GivenMemoryLimit(); err != nil || got != foreign {
				t.Fatalf("second node sampled %d, %v, want foreign limit %d", got, err, foreign)
			}
			if err := second.SetExit(&budgetedExit{budget: 32 << 20}); err != nil {
				t.Fatal(err)
			}
			if got := debug.SetMemoryLimit(-1); got != foreign {
				t.Fatalf("second node replaced a foreign limit with %d, want %d", got, foreign)
			}
		})
	}
}
