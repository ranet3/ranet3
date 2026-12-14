// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

// Package pbt configures the property test engine in one place. Check draws
// a fresh sample for each run of a property. Sample uses a fixed seed for the
// test that counts how many generated configurations pass validation. Only
// test files import this package, which keeps the engine out of the daemon.
//
// The engine is a prebuilt library that purego opens at run time, and purego
// does not build everywhere the daemon does: freebsd without cgo needs a
// compiler flag, and openbsd it does not build on at all. The property tests
// run on linux and darwin, the two platforms ranet3 supports, and this package
// and every file that imports the engine or this package carry a build
// constraint naming those two. go build and go vet over the whole tree then
// work on the others.
package pbt

import (
	"slices"
	"testing"

	"hegel.dev/go/hegel"
)

// Check runs fn as a property over generated inputs.
//
// The example database is off. A run writes nothing into the tree and replays
// nothing an earlier run left behind. Each run draws a fresh sample, so a fault
// one run misses the next may find. A failure prints a hegel.WithReplay option,
// which repeats its case when added to those below. A boundary the code
// branches on is drawn outright, through Spanning or by name, rather than left
// to the sample. Each property gets propertyCases cases, except under go test
// -short, where hegel.Test replaces the count with 10.
func Check(t *testing.T, fn func(*hegel.T)) {
	t.Helper()
	hegel.Test(t, fn,
		hegel.WithDatabase(""),
		// hegel fixes the seed by itself where it finds it runs in CI
		hegel.WithDerandomize(false),
		hegel.WithTestCases(propertyCases),
		// the speed check reads the machine's clock and not the property
		hegel.SuppressHealthCheck(hegel.TooSlow),
	)
}

// Sample runs fn with a fixed seed so a test of how often a generator draws
// a value cannot pass or fail by chance. The seed takes precedence over CI
// and HEGEL_SEED, but HEGEL_BACKEND can select a source that ignores the seed
// and HEGEL_PHASES can turn generation off. The count includes cases a
// property would throw away, so the engine's health checks are off. A test
// of the count skips under go test -short, which cuts the sample to 10 cases.
func Sample(t *testing.T, seed int64, cases int, fn func(*hegel.T)) {
	t.Helper()
	hegel.Test(t, fn,
		hegel.WithDatabase(""),
		hegel.WithSeed(seed),
		hegel.WithBackend(hegel.BackendDefault),
		hegel.WithPhases(hegel.PhaseGenerate),
		hegel.WithTestCases(cases),
		hegel.SuppressHealthCheck(hegel.FilterTooMuch, hegel.TooSlow, hegel.TestCasesTooLarge, hegel.LargeInitialTestCase),
	)
}

// Integer is every type the engine draws integers of.
type Integer interface {
	~int | ~int8 | ~int16 | ~int32 | ~int64 | ~uint | ~uint8 | ~uint16 | ~uint32 | ~uint64 | ~uintptr
}

// Spanning draws from lo to hi, with the two ends drawn outright at
// boundaryChance.
func Spanning[T Integer](lo, hi T) hegel.Generator[T] {
	return hegel.Composite(func(tc hegel.TestCase) T {
		if hegel.Draw(tc, hegel.WeightedBooleans(boundaryChance)) {
			return hegel.Draw(tc, hegel.SampledFrom([]T{lo, hi}))
		}
		return hegel.Draw(tc, hegel.Integers(lo, hi))
	})
}

// Subset draws a run of distinct elements of every, at least least and at
// most most of them, in the order drawn. A run of none is nil.
func Subset[T any](tc hegel.TestCase, every []T, least, most int) []T {
	remaining := slices.Clone(every)
	var out []T
	for range hegel.Draw(tc, Spanning(least, min(most, len(every)))) {
		at := hegel.Draw(tc, hegel.Integers(0, len(remaining)-1))
		out = append(out, remaining[at])
		remaining = slices.Delete(remaining, at, at+1)
	}
	return out
}

// List draws a list of names a configuration writes, left out at
// boundaryChance, which is nil, and otherwise a run of distinct names from
// every.
func List(tc hegel.TestCase, every []string) []string {
	if hegel.Draw(tc, hegel.WeightedBooleans(boundaryChance)) {
		return nil
	}
	return Subset(tc, every, 1, len(every))
}
