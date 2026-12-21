// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"go/version"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// source is the module tree a set of test binaries was compiled from, with the tree of wireguardModule beside it
type source struct {
	dir, wireguard string
	module         string
	// context selects the files the binaries were built from, those of linux on amd64 and of the release of their toolchain
	context build.Context
}

// moduleLine is a line of go.mod that holds the module directive: the keyword at the start of the line, followed by a
// space, a tab or the end of the line, so a path such as module.example/x in a require block is none. A byte order mark
// before the keyword is part of the line, so a first line that holds one is refused, not passed over. modulePath is the
// one form of the directive taken, which every go.mod of the tree has. Any other form is refused: a path read with its
// quotes or a comment would match none of the imports, and leave out the packages that import a changed one
var (
	moduleLine = regexp.MustCompile(`^(?:\x{FEFF})?module(?:[ \t]|$)`)
	modulePath = regexp.MustCompile(`^module[ \t]+([A-Za-z0-9._~-]+(?:/[A-Za-z0-9._~-]+)*)$`)
)

type buildSettings struct {
	cgo  bool
	tags string
}

func newSource(dir, wireguard, goVersion string, settings buildSettings) (*source, error) {
	text, err := os.ReadFile(filepath.Join(dir, "go.mod"))
	if err != nil {
		return nil, err
	}
	module := ""
	// a line ends at a line feed, with the carriage return before it, where there is one
	for line := range strings.SplitSeq(string(text), "\n") {
		line = strings.TrimSuffix(line, "\r")
		if !moduleLine.MatchString(line) {
			continue
		}
		plain := modulePath.FindStringSubmatch(line)
		if plain == nil {
			return nil, fmt.Errorf("%s/go.mod holds the module line %q, which is not module and one unquoted path", dir, line)
		}
		module = plain[1]
	}
	if module == "" {
		return nil, fmt.Errorf("%s/go.mod names no module", dir)
	}
	context := build.Default
	context.GOOS, context.GOARCH, context.CgoEnabled = "linux", "amd64", settings.cgo
	if settings.tags != "" {
		context.BuildTags = strings.Split(settings.tags, ",")
	}
	// a file's go1.N constraint holds where the toolchain that built the binaries is of release N or later, whatever the
	// driver's own toolchain is
	release, _, _ := strings.Cut(goVersion, " ")
	lang := version.Lang(release)
	minor, err := strconv.Atoi(strings.TrimPrefix(lang, "go1."))
	if err != nil || !strings.HasPrefix(lang, "go1.") {
		return nil, fmt.Errorf("the toolchain %q is no release of Go 1", goVersion)
	}
	context.ReleaseTags = nil
	for i := 1; i <= minor; i++ {
		context.ReleaseTags = append(context.ReleaseTags, "go1."+strconv.Itoa(i))
	}
	return &source{dir: dir, wireguard: wireguard, module: module, context: context}, nil
}

// treeDigest is the digest of every file under dir by its path there, and empty where there is no dir
func treeDigest(dir string) (string, error) {
	if _, err := os.Stat(dir); errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	h := sha256.New()
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		text, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		fmt.Fprintf(h, "%s %d\n", filepath.ToSlash(rel), len(text))
		h.Write(text)
		return nil
	})
	return hex.EncodeToString(h.Sum(nil)), err
}

// testdata is the digest of the files the tests of the package at pkg may read as they run
func (s *source) testdata(pkg string) (string, error) {
	return treeDigest(filepath.Join(s.dir, pkg, "testdata"))
}

// embeds are the files the //go:embed patterns of the package at pkg select, each as its pattern, its path in the module
// and its digest. A pattern selects files and directories, and a directory counts whole, its hidden files included, so a
// digest takes in more than the binary embeds and never less
func (s *source) embeds(pkg string, patterns []string) ([]string, error) {
	var parts []string
	for _, pattern := range patterns {
		matches, err := filepath.Glob(filepath.Join(s.dir, pkg, filepath.FromSlash(strings.TrimPrefix(pattern, "all:"))))
		if err != nil {
			return nil, err
		}
		if len(matches) == 0 {
			return nil, fmt.Errorf("%s: the embed pattern %q selects no file", pkg, pattern)
		}
		for _, match := range matches {
			digest, err := treeDigest(match)
			if err != nil {
				return nil, err
			}
			rel, err := filepath.Rel(s.dir, match)
			if err != nil {
				return nil, err
			}
			parts = append(parts, "embed "+pattern+" "+filepath.ToSlash(rel)+" "+digest)
		}
	}
	return parts, nil
}

// files are the Go files of the package at pkg that build for linux on amd64, its tests' too when tests is set
func (s *source) files(pkg string, tests bool) ([]string, error) {
	p, err := s.context.ImportDir(filepath.Join(s.dir, pkg), 0)
	if err != nil {
		return nil, err
	}
	names := slices.Concat(p.GoFiles, p.CgoFiles)
	if tests {
		names = slices.Concat(names, p.TestGoFiles, p.XTestGoFiles)
	}
	slices.Sort(names)
	for i, name := range names {
		names[i] = filepath.Join(s.dir, pkg, name)
	}
	return names, nil
}

// a package can declare benchmarks even when neither revision supplies its binary
func (s *source) addTestPackages(packages map[string]bool) error {
	tree := os.DirFS(s.dir)
	return fs.WalkDir(tree, ".", func(file string, d fs.DirEntry, err error) error {
		if err != nil || file == "." {
			return err
		}
		name := d.Name()
		if !d.IsDir() {
			if strings.HasSuffix(name, "_test.go") {
				packages[path.Dir(file)] = true
			}
			return nil
		}
		if name == "testdata" || name == "vendor" || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") {
			return fs.SkipDir
		}
		if _, err := fs.Stat(tree, file+"/go.mod"); err == nil {
			return fs.SkipDir
		} else if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	})
}

// packageDigests is the digest of each package directory of the module, by every file it holds, its tests and testdata included
func (s *source) packageDigests() (map[string]string, error) {
	files := map[string][]string{}
	err := filepath.WalkDir(s.dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(s.dir, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		// a file under testdata belongs to the package above it
		dir := path.Dir(rel)
		if i := strings.Index(dir+"/", "/testdata/"); i >= 0 {
			dir = dir[:i]
		} else if strings.HasPrefix(dir, "testdata/") || dir == "testdata" {
			dir = "."
		}
		files[dir] = append(files[dir], rel)
		return nil
	})
	if err != nil {
		return nil, err
	}
	digests := map[string]string{}
	for dir, names := range files {
		slices.Sort(names)
		h := sha256.New()
		for _, name := range names {
			text, err := os.ReadFile(filepath.Join(s.dir, name))
			if err != nil {
				return nil, err
			}
			fmt.Fprintf(h, "%s %d\n", name, len(text))
			h.Write(text)
		}
		digests[dir] = hex.EncodeToString(h.Sum(nil))
	}
	return digests, nil
}

// imports are the packages of the module the package at pkg imports, from its own files and its tests', and wireguardModule
// where it imports any of that module's
func (s *source) imports(pkg string) ([]string, error) {
	files, err := s.files(pkg, true)
	if err != nil {
		return nil, err
	}
	return s.moduleImports(files)
}

// moduleImports are the packages of the module that files import, and wireguardModule where they import any of that module's
func (s *source) moduleImports(files []string) ([]string, error) {
	var out []string
	for _, name := range files {
		paths, err := importPaths(name)
		if err != nil {
			return nil, err
		}
		for _, p := range paths {
			if rel, ok := strings.CutPrefix(p, s.module+"/"); ok {
				out = append(out, rel)
			} else if p == wireguardModule || strings.HasPrefix(p, wireguardModule+"/") {
				out = append(out, wireguardModule)
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

// importPaths are the paths the Go file at name imports, a raw string's too
func importPaths(name string) ([]string, error) {
	f, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.ImportsOnly)
	if err != nil {
		return nil, err
	}
	paths := make([]string, len(f.Imports))
	for i, spec := range f.Imports {
		if paths[i], err = strconv.Unquote(spec.Path.Value); err != nil {
			return nil, err
		}
	}
	return paths, nil
}

// affected are the packages among candidates that a change from base to head touches or that import a package it touches
// a package is touched when a file of its directory differs, its tests and testdata included, and wireguardModule, taken as
// one package, when any file of it does
func affected(base, head *source, candidates []string) ([]string, error) {
	before, err := base.packageDigests()
	if err != nil {
		return nil, err
	}
	after, err := head.packageDigests()
	if err != nil {
		return nil, err
	}
	wireguardBefore, err := treeDigest(base.wireguard)
	if err != nil {
		return nil, err
	}
	wireguardAfter, err := treeDigest(head.wireguard)
	if err != nil {
		return nil, err
	}
	touched := map[string]bool{wireguardModule: wireguardBefore != wireguardAfter}
	for dir, digest := range after {
		if before[dir] != digest {
			touched[dir] = true
		}
	}
	for dir := range before {
		if _, ok := after[dir]; !ok {
			touched[dir] = true
		}
	}
	var out []string
	for _, pkg := range candidates {
		hit := touched[pkg]
		if !hit {
			imports, err := head.imports(pkg)
			if err != nil {
				return nil, err
			}
			hit = slices.ContainsFunc(imports, func(p string) bool { return touched[p] })
		}
		if hit {
			out = append(out, pkg)
		}
	}
	return out, nil
}

// fixture is the digest of what the benchmarks of the package at pkg run besides the code they measure: each test file of
// the package that builds, by name in the order the compiler takes them, its testdata, the files its test files embed, and
// each package of the module whose own files import testing that its test files import, or that such a package imports,
// whole with the files it embeds. A change to any of them changes the fixture of every benchmark of the package, whether
// the benchmark reaches it or not
func (s *source) fixture(pkg string) (string, error) {
	p, err := s.context.ImportDir(filepath.Join(s.dir, pkg), 0)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	write := func(files []string) error {
		for _, name := range files {
			text, err := os.ReadFile(name)
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(s.dir, name)
			if err != nil {
				return err
			}
			fmt.Fprintf(h, "file %s %d\n", filepath.ToSlash(rel), len(text))
			h.Write(text)
		}
		return nil
	}
	// the package's test files by name and then the external test package's, which imports it
	var tests []string
	for _, name := range slices.Concat(p.TestGoFiles, p.XTestGoFiles) {
		tests = append(tests, filepath.Join(s.dir, pkg, name))
	}
	if err := write(tests); err != nil {
		return "", err
	}
	data, err := s.testdata(pkg)
	if err != nil {
		return "", err
	}
	fmt.Fprintf(h, "testdata %s\n", data)
	embedded, err := s.embeds(pkg, slices.Concat(p.TestEmbedPatterns, p.XTestEmbedPatterns))
	if err != nil {
		return "", err
	}
	for _, e := range embedded {
		fmt.Fprintf(h, "%s\n", e)
	}
	queue, err := s.moduleImports(tests)
	if err != nil {
		return "", err
	}
	seen := map[string]bool{pkg: true, wireguardModule: true}
	support := map[string][]string{}
	for len(queue) > 0 {
		dep := queue[0]
		queue = queue[1:]
		if seen[dep] {
			continue
		}
		seen[dep] = true
		files, err := s.files(dep, false)
		if err != nil {
			return "", err
		}
		testing, err := importsTesting(files)
		if err != nil {
			return "", err
		}
		if !testing {
			continue
		}
		support[dep] = files
		next, err := s.moduleImports(files)
		if err != nil {
			return "", err
		}
		queue = append(queue, next...)
	}
	for _, dep := range slices.Sorted(maps.Keys(support)) {
		dp, err := s.context.ImportDir(filepath.Join(s.dir, dep), 0)
		if err != nil {
			return "", err
		}
		embedded, err := s.embeds(dep, dp.EmbedPatterns)
		if err != nil {
			return "", err
		}
		for _, e := range embedded {
			fmt.Fprintf(h, "%s\n", e)
		}
		if err := write(support[dep]); err != nil {
			return "", err
		}
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// benchmarkFuncs are the functions of files the testing package runs as benchmarks, by the rule it finds them with
func benchmarkFuncs(files []string) ([]string, error) {
	fset := token.NewFileSet()
	var names []string
	for _, name := range files {
		f, err := parser.ParseFile(fset, name, nil, parser.SkipObjectResolution)
		if err != nil {
			return nil, err
		}
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Recv != nil || !strings.HasSuffix(name, "_test.go") {
				continue
			}
			rest, ok := strings.CutPrefix(fn.Name.Name, "Benchmark")
			if first, _ := utf8.DecodeRuneInString(rest); ok && (rest == "" || !unicode.IsLower(first)) {
				names = append(names, fn.Name.Name)
			}
		}
	}
	slices.Sort(names)
	return names, nil
}

func importsTesting(files []string) (bool, error) {
	for _, name := range files {
		paths, err := importPaths(name)
		if err != nil {
			return false, err
		}
		if slices.Contains(paths, "testing") {
			return true, nil
		}
	}
	return false, nil
}
