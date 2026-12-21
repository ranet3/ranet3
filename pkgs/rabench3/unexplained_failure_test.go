// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"io"
	"maps"
	"testing"
	"time"
)

const benchmarkHelpers = `package p

import "testing"

func works(b *testing.B) {
	for b.Loop() {
		Work(1)
	}
}

func fails(b *testing.B) { b.Fatal("broken") }

func failsAtHead(b *testing.B) {
	if Work(0) == 2 {
		b.Fatal("broken at the head")
	}
	works(b)
}

`

// a run of the small set runs the benchmarks above and below its cases too, and a failure of theirs is a case of its own
func TestSmallSetKeepsFailureBesideItsCases(t *testing.T) {
	for _, c := range []struct{ name, benchmark, failed string }{
		{"parent after its case", "func BenchmarkA(b *testing.B) {\n\tb.Run(\"x\", works)\n\tb.Fatal(\"broken\")\n}\n", "BenchmarkA"},
		{"benchmark named under its case", "func BenchmarkA(b *testing.B) {\n\tb.Run(\"x\", works)\n\tb.Run(\"x/y\", fails)\n}\n", "BenchmarkA/x/y"},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := buildSet(t, t.TempDir(), buildSettings{}, map[string]string{
				"go.mod":              "module example.org/fixture\n\ngo 1.27\n",
				"../wireguard/go.mod": "module " + wireguardModule + "\n\ngo 1.27\n",
				"p/p.go":              "package p\n\nfunc Work(n int) int { return n }\n",
				"p/p_test.go":         benchmarkHelpers + c.benchmark,
			})
			base, err := loadSet("base", dir, baseCommit)
			if err != nil {
				t.Fatal(err)
			}
			head, err := loadSet("head", dir, headCommit)
			if err != nil {
				t.Fatal(err)
			}
			s, err := collect(plan{set: "small", base: base, head: head, runner: newRunner(t.Context(), 1, io.Discard), samples: 3,
				sampleTime: time.Millisecond, small: []caseName{{"p", "BenchmarkA/x"}}})
			if err != nil {
				t.Fatal(err)
			}
			want := map[caseName]string{
				{"p", "BenchmarkA/x"}: "same binary, small set",
				{"p", c.failed}:       "failed with same binary, small set",
			}
			if got, v := statesOf(s), verdictOf(t, s); !maps.Equal(got, want) || v.Verdict != verdictWarning {
				t.Errorf("got %v and %s, want %v and %s", got, v.Verdict, want, verdictWarning)
			}
		})
	}
}

func TestFailuresBesideFailedSubcaseFailTheComparison(t *testing.T) {
	for _, c := range []struct {
		name, base, head string
		want             map[caseName]string
	}{
		{
			"case before the one named under it", "func BenchmarkA(b *testing.B) {\n\tb.Run(\"x\", failsAtHead)\n\tb.Run(\"x/y\", failsAtHead)\n}\n", "",
			map[caseName]string{{"p", "BenchmarkA/x"}: "failed at head, full set", {"p", "BenchmarkA/x/y"}: "failed at head, full set"},
		},
		{
			"case after the one named under it", "func BenchmarkA(b *testing.B) {\n\tb.Run(\"x/y\", failsAtHead)\n\tb.Run(\"x\", failsAtHead)\n}\n", "",
			map[caseName]string{{"p", "BenchmarkA/x"}: "failed at head, full set", {"p", "BenchmarkA/x/y"}: "failed at head, full set"},
		},
		{
			"parent after its failed case",
			"func BenchmarkA(b *testing.B) {\n\tb.Run(\"x\", fails)\n}\n",
			"func BenchmarkA(b *testing.B) {\n\tb.Run(\"x\", fails)\n\tb.Fatal(\"broken after x\")\n}\n",
			map[caseName]string{{"p", "BenchmarkA/x"}: "failed at both, full set"},
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			if c.head == "" {
				c.head = c.base
			}
			s, v := comparePackage(t, benchmarkHelpers+c.base, benchmarkHelpers+c.head, nil)
			if got := statesOf(s); !maps.Equal(got, c.want) || v.Verdict != verdictFail {
				t.Errorf("got %v and %s, want %v and %s", got, v.Verdict, c.want, verdictFail)
			}
		})
	}
}
