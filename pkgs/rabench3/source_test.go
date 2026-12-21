// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// writeTree writes files, by their path under dir, with a go.mod of a module of its own
func writeTree(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, text := range mapsUnion(map[string]string{"go.mod": "module example.org/fixture\n\ngo 1.27\n"}, files) {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// a tree's benchmarks are those of the files the release of the toolchain that built its binaries builds, by the rule
// the testing package finds them with, which reads the first letter after Benchmark whatever its encoding: a small e and a
// capital E with an acute accent, each 2 bytes in UTF-8
func TestSourceTakesTheBenchmarksItsToolchainBuilds(t *testing.T) {
	lower, upper := "Benchmark"+string(rune(0xe9)), "Benchmark"+string(rune(0xc9))
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{
		"p/p.go":          "package p\n",
		"p/old_test.go":   "//go:build !go1.99\n\npackage p\n\nimport \"testing\"\n\nfunc BenchmarkOld(b *testing.B) {}\n",
		"p/new_test.go":   "//go:build go1.99\n\npackage p\n\nimport \"testing\"\n\nfunc BenchmarkNew(b *testing.B) {}\n",
		"p/names_test.go": "package p\n\nimport \"testing\"\n\nfunc Benchmark(b *testing.B) {}\n\nfunc " + lower + "(b *testing.B) {}\n\nfunc " + upper + "(b *testing.B) {}\n",
	})
	for goVersion, want := range map[string][]string{
		"go1.27.4":            {"Benchmark", "BenchmarkOld", upper},
		"go1.98.9":            {"Benchmark", "BenchmarkOld", upper},
		"go1.99.1 X:nodwarf5": {"Benchmark", "BenchmarkNew", upper},
		"go1.99rc2":           {"Benchmark", "BenchmarkNew", upper},
	} {
		s, err := newSource(dir, "", goVersion, buildSettings{})
		if err != nil {
			t.Fatalf("%s: %v", goVersion, err)
		}
		got, err := s.benchmarks("p")
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: got %q, want %q", goVersion, got, want)
		}
	}
	for _, goVersion := range []string{"", "devel go1.28-0123456789 +x", "go2.0.0"} {
		if _, err := newSource(dir, "", goVersion, buildSettings{}); err == nil {
			t.Errorf("the toolchain %q was taken", goVersion)
		}
	}
}

// the module directive is the keyword at the start of a line, followed by a space, a tab or the end of the line, and a
// line ends at a line feed, a carriage return before it included. The directive is taken only as module and one unquoted
// path with spaces or tabs between, and any other form stops the run with an error that names the line
func TestModuleLineIsTakenInItsPlainFormAlone(t *testing.T) {
	for _, text := range []string{
		"module example.org/fixture\n\ngo 1.27\n",
		"module\texample.org/fixture\n\ngo 1.27\n",
		"module \t example.org/fixture\n\ngo 1.27\n",
		"module example.org/fixture\r\n\r\ngo 1.27\r\n",
		"module example.org/fixture\n\ngo 1.27\n\nrequire (\n\tmodule.example/dep v1.0.0\nmodule.example/other v1.0.0\n\tmodule/dep v1.0.0\n)\n",
	} {
		dir := t.TempDir()
		writeTree(t, dir, map[string]string{"go.mod": text})
		s, err := newSource(dir, "", "go1.27.4", buildSettings{})
		if err != nil {
			t.Fatalf("%q: %v", text, err)
		}
		if s.module != "example.org/fixture" {
			t.Errorf("%q read the module %q", text, s.module)
		}
	}
	refused := map[string]string{
		"module example.org/fixture \r\n\r\ngo 1.27\r\n":  strconv.Quote("module example.org/fixture "),
		"module example.org/fixture\t\r\n\r\ngo 1.27\r\n": strconv.Quote("module example.org/fixture\t"),
		// an indented directive is no directive, and the file then names no module
		"\tmodule example.org/fixture\n\ngo 1.27\n": "names no module",
	}
	for _, line := range []string{
		`module "example.org/fixture"`,
		"module `example.org/fixture`",
		"module example.org/fixture // the fixture",
		"module example.org/fixture example.org/other",
		"module example.org/fixture ",
		"\ufeffmodule example.org/fixture",
		"module (",
		"module",
	} {
		refused[line+"\n\ngo 1.27\n"] = strconv.Quote(line)
	}
	for text, want := range refused {
		dir := t.TempDir()
		writeTree(t, dir, map[string]string{"go.mod": text})
		if _, err := newSource(dir, "", "go1.27.4", buildSettings{}); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: got %v, want an error that holds %s", text, err, want)
		}
	}
}

// a file the test files embed is part of the fixture wherever it lies in the package's directory, by its contents and by
// the pattern that names it, and so is a file that a package the test files import embeds, where its own files import
// testing. A pattern with the all: prefix takes its directory whole, a hidden file included
func TestFixtureHoldsEmbeddedFiles(t *testing.T) {
	embedding := func(pattern string) string {
		return "package p\n\nimport (\n\t\"embed\"\n\t\"testing\"\n\n\t\"example.org/fixture/q\"\n)\n\n" +
			"//go:embed " + pattern + "\nvar in string\n\n//go:embed all:data\nvar data embed.FS\n\n" +
			"func BenchmarkE(b *testing.B) {\n\tfor b.Loop() {\n\t\t_ = len(in) + q.Size(b)\n\t\t_, _ = data.ReadDir(\".\")\n\t}\n}\n"
	}
	support := "package q\n\nimport (\n\t_ \"embed\"\n\t\"testing\"\n)\n\n//go:embed q.txt\nvar text string\n\n" +
		"// Size is the size of the file q embeds\nfunc Size(tb testing.TB) int {\n\ttb.Helper()\n\treturn len(text)\n}\n"
	tree := func(files map[string]string) map[string]string {
		return mapsUnion(map[string]string{
			"p/p.go":           "package p\n",
			"p/a.txt":          "one",
			"p/b.txt":          "one",
			"p/data/in.txt":    "one",
			"p/data/.hidden":   "one",
			"q/q.go":           support,
			"q/q.txt":          "one",
			"p/e_test.go":      embedding("a.txt"),
			"p/unrelated.json": "{}",
		}, files)
	}
	first := fixtureDigest(t, tree(nil))
	if again := fixtureDigest(t, tree(nil)); again != first {
		t.Error("the same tree has two fixtures")
	}
	if fixtureDigest(t, tree(map[string]string{"p/unrelated.json": "[]"})) != first {
		t.Error("a file nothing embeds changed the fixture")
	}
	for name, files := range map[string]map[string]string{
		"the embedded file changed":                  {"p/a.txt": "two"},
		"the test files embed another file":          {"p/e_test.go": embedding("b.txt")},
		"a file the support package embeds changed":  {"q/q.txt": "two"},
		"a hidden file of an all: directory changed": {"p/data/.hidden": "two"},
	} {
		if fixtureDigest(t, tree(files)) == first {
			t.Errorf("%s and the fixture is the same", name)
		}
	}
	dir := t.TempDir()
	writeTree(t, dir, tree(map[string]string{"p/e_test.go": embedding("gone.txt")}))
	s, err := newSource(dir, "", "go1.27.4", buildSettings{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.fixture("p"); err == nil {
		t.Error("an embed pattern that selects nothing made a fixture")
	}
}

// fixtureDigest is the fixture of package p in a tree of files
func fixtureDigest(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	writeTree(t, dir, files)
	s, err := newSource(dir, "", "go1.27.4", buildSettings{})
	if err != nil {
		t.Fatal(err)
	}
	digest, err := s.fixture("p")
	if err != nil {
		t.Fatal(err)
	}
	return digest
}

// hashFile is a test file of p that binds hash to the package at path and declares name
func hashFile(path, name string) string {
	return "package p\n\nimport hash \"" + path + "\"\n\nfunc " + name + "() int { return hash.Size }\n"
}

// fixtureFiles are a package p whose benchmark runs Work beside initializers, embedded files, test doubles, declarations
// of files that bind one name to two packages, and support packages: q, whose two files each hold an init function and
// which imports s, and r, which imports testing by a raw string. A unit test and a test file for darwin lie beside them
var fixtureFiles = map[string]string{
	"p/p.go": "package p\n\nimport \"io\"\n\n// Work reads n bytes of r\nfunc Work(r io.Reader, n int) int {\n\tb := make([]byte, n)\n" +
		"\tk, _ := r.Read(b)\n\treturn k\n}\n",
	"p/bench_test.go": `package p

import (
	_ "embed"
	"testing"

	"example.org/fixture/q"
	"example.org/fixture/r"
)

//go:embed a.txt
var first string

//go:embed b.txt
var second string

var size = 64

var _ = setSize(64)

func setSize(n int) int {
	size = n
	return n
}

func helper() int { return len(first) + len(second) + q.Size() + r.Size() }

type inline struct{}

func (inline) Read(b []byte) (int, error) { return 64, nil }

var sink int

func BenchmarkP(b *testing.B) {
	for b.Loop() {
		sink = Work(inline{}, size) + Work(fake{}, size) + helper() + one() + two()
	}
}
`,
	"p/fake_test.go":         "package p\n\ntype fake struct{}\n\nfunc (fake) Read(b []byte) (int, error) { return 64, nil }\n",
	"p/h1_test.go":           hashFile("crypto/sha256", "one"),
	"p/h2_test.go":           hashFile("crypto/sha512", "two"),
	"p/unit_test.go":         "package p\n\nimport \"testing\"\n\nfunc TestWork(t *testing.T) {\n\tif Work(fake{}, 1) != 64 {\n\t\tt.Fatal(\"short\")\n\t}\n}\n",
	"p/other_darwin_test.go": "package p\n\nconst darwin = 1\n",
	"p/a.txt":                "a",
	"p/b.txt":                "b",
	"p/testdata/in":          "one",
	"q/a.go": "package q\n\nimport (\n\t\"testing\"\n\n\t\"example.org/fixture/s\"\n)\n\nvar order []string\n\n" +
		"func init() { order = append(order, \"a\") }\n\n// Size is the count of init functions run and the size of s\n" +
		"func Size() int {\n\t_ = testing.Short\n\treturn len(order) + s.Size()\n}\n",
	"q/b.go": "package q\n\nfunc init() { order = append(order, \"b\") }\n",
	"s/s.go": "package s\n\nimport \"testing\"\n\n// Size is one\nfunc Size() int {\n\t_ = testing.Short\n\treturn 1\n}\n",
	"r/r.go": "package r\n\nimport `testing`\n\n// Size is one\nfunc Size() int {\n\t_ = testing.Short\n\treturn 1\n}\n",
}

// the fixture is every test file of the package that builds, whole and by name, with its testdata, the files it embeds and
// its support packages, those a support package imports too. So whatever a benchmark runs beside the code it measures
// changes it, a unit test no benchmark reaches changes it as well, and the code it measures and a test file the build
// leaves out do not
func TestFixtureIsEveryTestFileWhole(t *testing.T) {
	edit := func(file, from, to string) map[string]string {
		t.Helper()
		if !strings.Contains(fixtureFiles[file], from) {
			t.Fatalf("%s holds no %q", file, from)
		}
		return mapsUnion(fixtureFiles, map[string]string{file: strings.Replace(fixtureFiles[file], from, to, 1)})
	}
	move := func(from, to string) map[string]string {
		files := maps.Clone(fixtureFiles)
		files[to] = files[from]
		delete(files, from)
		return files
	}
	first := fixtureDigest(t, fixtureFiles)
	for name, files := range map[string]map[string]string{
		"a blank initializer changed": edit("p/bench_test.go", "var _ = setSize(64)", "var _ = setSize(128)"),
		"two embed directives swapped": edit("p/bench_test.go", "//go:embed a.txt\nvar first string\n\n//go:embed b.txt",
			"//go:embed b.txt\nvar first string\n\n//go:embed a.txt"),
		"two declarations swapped files": mapsUnion(fixtureFiles,
			map[string]string{"p/h1_test.go": hashFile("crypto/sha256", "two"), "p/h2_test.go": hashFile("crypto/sha512", "one")}),
		"a support file renamed past another":                    move("q/a.go", "q/c.go"),
		"a support package that imports testing by a raw string": edit("r/r.go", "return 1", "return 2"),
		"a package a support package imports changed":            edit("s/s.go", "return 1", "return 2"),
		"a directive added":                                      edit("p/bench_test.go", "func helper()", "//go:noinline\nfunc helper()"),
		"a test double's method beside the benchmark changed":    edit("p/bench_test.go", "return 64, nil", "return 8, nil"),
		"a test double's method in another file changed":         edit("p/fake_test.go", "return 64, nil", "return 8, nil"),
		"a unit test no benchmark reaches changed":               edit("p/unit_test.go", "short", "too short"),
		"a test file renamed in its place":                       move("p/unit_test.go", "p/units_test.go"),
		"the testdata changed":                                   edit("p/testdata/in", "one", "two"),
		"an embedded file changed":                               edit("p/a.txt", "a", "c"),
	} {
		if fixtureDigest(t, files) == first {
			t.Errorf("%s and the fixture is the same", name)
		}
	}
	for name, files := range map[string]map[string]string{
		"nothing changed":                          fixtureFiles,
		"the code the benchmark measures changed":  edit("p/p.go", "return k", "return k + 1"),
		"a comment of that code changed":           edit("p/p.go", "// Work reads", "// Work, which the benchmark measures, reads"),
		"a test file the build leaves out changed": edit("p/other_darwin_test.go", "1", "2"),
	} {
		if fixtureDigest(t, files) != first {
			t.Errorf("%s and the fixture changed", name)
		}
	}
}
