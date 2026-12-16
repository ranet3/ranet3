// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package vulncheck

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// wrapped is where nu breaks a long error message onto its next line.
var wrapped = regexp.MustCompile(`\n\s*\| `)

var keys = []string{"one-linux-amd64", "one-darwin-arm64", "two-linux-amd64", "two-darwin-arm64"}

// git runs in a fixture repository, whose commits stand for revisions and read no configuration of the host.
var hermetic = []string{"GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1"}

func makeDir(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
}

func write(t *testing.T, path, text string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func executable(t *testing.T, name, body string) {
	t.Helper()
	write(t, name, "#!/bin/sh\nset -eu\n"+body+"\n")
	if err := os.Chmod(name, 0700); err != nil {
		t.Fatal(err)
	}
}

func git(t *testing.T, d string, args ...string) string {
	t.Helper()
	c := exec.Command("git", append([]string{"-c", "user.name=test", "-c", "user.email=test@example.org", "-C", d + "/repo"}, args...)...)
	c.Env = append(os.Environ(), hermetic...)
	out, err := c.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func commit(t *testing.T, d string) string {
	t.Helper()
	git(t, d, "add", "--", "checks", "pkgs", "fixtures", "toolchain")
	git(t, d, "commit", "--quiet", "--allow-empty", "--message", "revision")
	return git(t, d, "rev-parse", "HEAD")
}

// The dev shell of a revision puts its toolchain directory first on PATH, so its go answers GOVERSION with version.
func toolchain(t *testing.T, d, version string) {
	t.Helper()
	executable(t, d+"/repo/toolchain/go", `if [ "$*" = "env GOVERSION" ]; then echo `+version+`; exit 0; fi
exec "$REAL_GO" "$@"`)
}

func fixture(t *testing.T, d, key, body string) {
	t.Helper()
	write(t, d+"/repo/fixtures/"+key+".json", body)
}

func status(t *testing.T, d, key string, code int) {
	t.Helper()
	write(t, d+"/repo/fixtures/"+key+".exit", fmt.Sprint(code))
}

func module(t *testing.T, d, name string) {
	t.Helper()
	makeDir(t, d+"/repo/pkgs/"+name)
	write(t, d+"/repo/pkgs/"+name+"/go.mod", "module "+name+"\n\ngo 1.27\n")
	write(t, d+"/repo/pkgs/"+name+"/main.go", "package "+name+"\n")
}

// nix develop runs its command with the tree's toolchain directory first on PATH. A tree whose fixtures/edit holds a jq
// program stands for a scan whose result, its last argument, that program rewrites.
const nixStub = `test "$1" = develop
tree=${2#path:}
tree=${tree%#raweb3}
test "$2" = "path:$tree#raweb3"
test "$3" = --accept-flake-config
test "$4" = --command
shift 4
printf 'develop %s\n' "$tree" >> "$CALLS"
PATH=$tree/toolchain:$PATH "$@"
if [ -s "$tree/fixtures/edit" ]; then
	for report; do :; done
	jq --from-file "$tree/fixtures/edit" "$report" > "$report.part"
	cat "$report.part" > "$report"
fi`

// govulncheck prints the recorded result of its module and target in the tree it scans, with the Go on PATH. Like the
// real one, it reads a module's dependencies from its vendor directory under the paths and versions go.mod requires:
// a module that requires any has a vendor/modules.txt with a header for each, and neither file names a replacement.
const scannerStub = `test "$1" = -C
module=$2
key=${module#./}-$GOOS-$GOARCH
shift 2
db=none
if [ "$1" = -db ]; then db=$2; shift 2; fi
test "$*" = "-format json ./..."
required=$(go -C "$module" mod edit -json | "$REAL_JQ" -r '.Require // [] | .[] | "# \(.Path) \(.Version)"')
if [ -n "$required" ] && [ ! -f "$module/vendor/modules.txt" ]; then
	echo "$module requires modules but has no vendor/modules.txt" >&2
	exit 3
fi
for file in "$module/go.mod" "$module/vendor/modules.txt"; do
	if grep -qs '=>' "$file"; then
		echo "$file still names a replacement" >&2
		exit 3
	fi
done
printf '%s\n' "$required" | while IFS= read -r header; do
	if [ -n "$header" ] && ! grep -qxF "$header" "$module/vendor/modules.txt"; then
		echo "$module/vendor/modules.txt lacks $header" >&2
		exit 3
	fi
done
version=$(go env GOVERSION)
printf 'scan %s %s %s %s\n' "$0" "$db" "$version" "$key" >> "$CALLS"
sed -e "s|@GO@|$version|g" -e "s|@DB@|$db|g" "../fixtures/$key.json"
exit "$(cat "../fixtures/$key.exit" 2>/dev/null || echo 0)"`

// config, sbom and header hold the messages every result carries, with the JSON tags of govulncheck's protocol.
const config = `{
  "config": {
    "protocol_version": "v1.0.0",
    "scanner_name": "govulncheck",
    "scanner_version": "v1.1.4",
    "db": "@DB@",
    "db_last_modified": "2026-03-01T00:00:00Z",
    "go_version": "@GO@",
    "scan_level": "symbol",
    "scan_mode": "source"
  }
}
`

const sbom = `{
  "SBOM": {
    "go_version": "@GO@",
    "modules": [
      {
        "path": "one"
      },
      {
        "path": "example.invalid/lib",
        "version": "v1.0.0"
      }
    ],
    "roots": [
      "one"
    ]
  }
}
`

const header = config + `{
  "progress": {
    "message": "Scanning your code and 2 packages across 1 dependent module for known vulnerabilities..."
  }
}
` + sbom + `{
  "progress": {
    "message": "Fetching vulnerabilities from the database..."
  }
}
{
  "progress": {
    "message": "Checking the code against the vulnerabilities..."
  }
}
`

func setup(t *testing.T) string {
	t.Helper()
	return prepare(t, "one", "two")
}

func prepare(t *testing.T, modules ...string) string {
	t.Helper()
	d := t.TempDir()
	for _, dir := range []string{"bin", "db/index", "db/ID", "repo/checks", "repo/fixtures", "repo/pkgs", "repo/toolchain"} {
		makeDir(t, d+"/"+dir)
	}
	for _, name := range []string{"vulncheck.nu", "common.nu"} {
		write(t, d+"/repo/checks/"+name, read(t, "../"+name))
	}
	write(t, d+"/repo/pkgs/readme.md", "packages\n")
	for _, name := range modules {
		module(t, d, name)
	}
	executable(t, d+"/bin/templ", "exit 0")
	executable(t, d+"/bin/nix", nixStub)
	executable(t, d+"/bin/govulncheck", scannerStub)
	for _, name := range []string{"govulncheck", "jq"} {
		executable(t, d+"/repo/toolchain/"+name, "echo decoy "+name+` >> "$CALLS"
exit 7`)
	}
	toolchain(t, d, "go1.27.4")
	write(t, d+"/db/index/db.json", `{"modified":"2026-03-01T00:00:00Z"}`)
	write(t, d+"/db/index/modules.json", `[{"path":"example.invalid/lib","vulns":[{"id":"GO-2026-1001","modified":"2026-03-01T00:00:00Z","fixed":"v1.2.3"}]}]`)
	write(t, d+"/db/index/vulns.json", `[{"id":"GO-2026-1001","modified":"2026-03-01T00:00:00Z"}]`)
	write(t, d+"/db/ID/GO-2026-1001.json", `{"schema_version":"1.3.1","id":"GO-2026-1001","modified":"2026-03-01T00:00:00Z","affected":[{"package":{"name":"example.invalid/lib","ecosystem":"Go"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.2.3"}]}]}]}`)
	for _, key := range keys {
		fixture(t, d, key, header)
	}
	git(t, d, "init", "--quiet")
	return d
}

// run commits the repository as it stands and scans that revision, so it takes the flags alone.
func run(t *testing.T, d string, args ...string) (int, string) {
	t.Helper()
	return runAt(t, d, commit(t, d), args...)
}

func runAt(t *testing.T, d, head string, args ...string) (int, string) {
	t.Helper()
	for _, name := range []string{"summary", "steps", "calls"} {
		write(t, d+"/"+name, "")
	}
	gobin, err := exec.LookPath("go")
	if err != nil {
		t.Fatal(err)
	}
	jqbin, err := exec.LookPath("jq")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("nu", append(append([]string{"--no-config-file", d + "/repo/checks/vulncheck.nu", "--db", d + "/db"}, args...), head)...)
	cmd.Dir = d
	cmd.Env = append(append(os.Environ(), hermetic...), "PATH="+d+"/bin:"+os.Getenv("PATH"), "RUNNER_TEMP="+d, "GITHUB_STEP_SUMMARY="+d+"/summary", "GITHUB_OUTPUT="+d+"/steps", "GOPROXY=off", "GOTOOLCHAIN=local", "GOWORK=off", "CALLS="+d+"/calls", "REAL_GO="+gobin, "REAL_JQ="+jqbin)
	out, _ := cmd.CombinedOutput()
	if cmd.ProcessState == nil {
		t.Fatalf("no exit: %s", out)
	}
	return cmd.ProcessState.ExitCode(), wrapped.ReplaceAllString(string(out), " ")
}

// digest is the sha256 of what find . -type f -exec sha256sum {} + | LC_ALL=C sort prints in dir.
func digest(t *testing.T, dir string) string {
	t.Helper()
	var lines []string
	err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || !entry.Type().IsRegular() {
			return err
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, path)
		lines = append(lines, fmt.Sprintf("%x  ./%s\n", sha256.Sum256(b), rel))
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(lines)
	return fmt.Sprintf("%x", sha256.Sum256([]byte(strings.Join(lines, ""))))
}

// advisory is the osv and finding messages of one advisory. A finding that names a function is a call, traced from
// one's main, and one that names none is a package imported or a module required.
func advisory(id, pkg, rcvr, fn, fixed string) string {
	frame := map[string]any{"module": "example.invalid/lib", "version": "v1.0.0"}
	if pkg != "" {
		frame["package"] = pkg
	}
	if rcvr != "" {
		frame["receiver"] = rcvr
	}
	trace := []any{frame}
	if fn != "" {
		frame["function"] = fn
		frame["position"] = map[string]any{"filename": "lib.go", "offset": 120, "line": 9, "column": 6}
		trace = append(trace, map[string]any{"module": "one", "package": "one", "function": "main",
			"position": map[string]any{"filename": "main.go", "offset": 41, "line": 4, "column": 12}})
	}
	item := map[string]any{"osv": id, "trace": trace}
	if fixed != "" {
		item["fixed_version"] = fixed
	}
	osv, _ := json.MarshalIndent(map[string]any{"osv": map[string]any{"schema_version": "1.3.1", "id": id, "modified": "2026-03-01T00:00:00Z", "summary": "Denial of service in example.invalid/lib"}}, "", "  ")
	finding, _ := json.MarshalIndent(map[string]any{"finding": item}, "", "  ")
	return string(osv) + "\n" + string(finding) + "\n"
}

const id = "GO-2026-1001"

var first = advisory(id, "lib", "T", "Read", "v1.2.3")

func TestSides(t *testing.T) {
	d := setup(t)
	fixture(t, d, "one-linux-amd64", header+first)
	base := commit(t, d)
	toolchain(t, d, "go1.27.5")
	fixture(t, d, "one-linux-amd64", header+first+advisory("GO-2026-1002", "lib", "", "Close", ""))
	rc, out := run(t, d, "--base", base)
	head := git(t, d, "rev-parse", "HEAD")
	summary := read(t, d+"/summary")
	for _, want := range []string{
		"- vulnerability database modified 2026-03-01T00:00:00Z, sha256 " + digest(t, d+"/db") + "\n",
		"- base `" + base + "` with go1.27.4 and govulncheck v1.1.4\n",
		"- head `" + head + "` with go1.27.5 and govulncheck v1.1.4\n",
		"- GO-2026-1001 in `./one` for linux/amd64, `lib.T.Read`, fixed in v1.2.3 (inherited)\n",
		"- GO-2026-1002 in `./one` for linux/amd64, `lib.Close`, no fixed version\n",
	} {
		if !strings.Contains(summary, want) {
			t.Errorf("summary lacks %q", want)
		}
	}
	if rc != 1 || !strings.Contains(out, "::warning::Inherited - GO-2026-1001") || t.Failed() {
		t.Fatalf("exit %d\n%s\nsummary:\n%s", rc, out, summary)
	}
	// one shell per side, each followed by the scans run in it, all with the one scanner and the one snapshot, and
	// nothing run from a revision's own toolchain but its go
	var shells, versions []string
	for _, line := range strings.Split(strings.TrimSpace(read(t, d+"/calls")), "\n") {
		f := strings.Fields(line)
		switch {
		case len(f) == 2 && f[0] == "develop":
			shells = append(shells, f[1])
			versions = append(versions, "|")
		case len(f) == 5 && f[0] == "scan" && f[1] == d+"/bin/govulncheck" && f[2] == "file://"+d+"/db":
			versions = append(versions, f[3])
		default:
			t.Errorf("unexpected call %q", line)
		}
	}
	got := strings.Join(versions, " ")
	want := "| go1.27.4 go1.27.4 go1.27.4 go1.27.4 | go1.27.5 go1.27.5 go1.27.5 go1.27.5"
	if len(shells) != 2 || shells[0] == shells[1] || got != want {
		t.Errorf("shells %v, scans %q, want %q", shells, got, want)
	}
}

func TestSnapshot(t *testing.T) {
	d := setup(t)
	write(t, d+"/db/index/db.json", `{"modified":"2026-03-02T00:00:00Z"}`)
	rc, out := run(t, d)
	if rc == 0 || !strings.Contains(out, "read a database modified 2026-03-01T00:00:00Z, not the one given") {
		t.Fatalf("exit %d: %s", rc, out)
	}
}

// A scan that read another database than the one passed fails the run, even with the same modification time.
func TestDatabase(t *testing.T) {
	d := setup(t)
	fixture(t, d, "two-darwin-arm64", strings.Replace(header, "@DB@", "https://vuln.go.dev", 1))
	rc, out := run(t, d)
	if rc == 0 || !strings.Contains(out, "./two for darwin/arm64 read the database at https://vuln.go.dev, not the one given") {
		t.Fatalf("exit %d: %s", rc, out)
	}
}

func TestVersionReset(t *testing.T) {
	d := setup(t)
	fixture(t, d, "one-linux-amd64", header+first+advisory("GO-2026-1002", "other", "", "Close", ""))
	rc, out := run(t, d)
	if rc != 1 {
		t.Fatalf("got %d: %s", rc, out)
	}
	text := read(t, d+"/summary")
	if !strings.Contains(text, "GO-2026-1002") || strings.Count(text, "v1.2.3") != 1 {
		t.Errorf("unexpected fixed versions: %s", text)
	}
}

func TestSummary(t *testing.T) {
	d := setup(t)
	fixture(t, d, "one-linux-amd64", header+first+first+advisory("GO-2026-1002", "other", "", "Close", "")+advisory("GO-2026-1003", "ignored", "", "", "v2.0.0"))
	rc, out := run(t, d)
	text := read(t, d+"/summary")
	if rc != 1 || strings.Count(text, "v1.2.3") != 1 || !strings.Contains(text, "GO-2026-1002") || strings.Contains(text, "GO-2026-1003") || !strings.Contains(text, "T.Read") || !strings.Contains(text, "linux/amd64") || !strings.Contains(text, "`./one`") || !strings.Contains(text, "no fixed version") {
		t.Errorf("exit %d, incorrect summary: %s\n%s", rc, text, out)
	}
}

func TestArtifact(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		exit       int
	}{
		{"clean", header, 0}, {"affected", header + first, 1}, {"incomplete", header + `{`, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := setup(t)
			fixture(t, d, "one-linux-amd64", tc.body)
			rc, out := run(t, d, "--advisories", "advisories")
			if rc != tc.exit {
				t.Fatalf("got %d, want %d: %s", rc, tc.exit, out)
			}
			if tc.name == "incomplete" {
				if _, err := os.Stat(d + "/advisories"); !os.IsNotExist(err) {
					t.Fatal("published advisories")
				}
				if read(t, d+"/steps") != "" {
					t.Fatal("published completion output")
				}
				return
			}
			if read(t, d+"/steps") != "complete=true\n" {
				t.Error("missing completion output")
			}
			if database := read(t, d+"/advisories/database"); database != "2026-03-01T00:00:00Z\n" {
				t.Errorf("artifact names the database %q", database)
			}
			body := read(t, d+"/advisories/advisories.md")
			if tc.exit == 0 && body != "" || tc.exit == 1 && (!strings.Contains(body, id) || !strings.Contains(body, "fixed in v1.2.3")) {
				t.Errorf("incorrect artifact %q", body)
			}
		})
	}
}

func TestNoModules(t *testing.T) {
	d := prepare(t)
	rc, out := run(t, d)
	if rc == 0 || !strings.Contains(out, "no Go module") {
		t.Fatalf("got %d %s", rc, out)
	}
}

func TestVerdict(t *testing.T) {
	d := setup(t)
	fixture(t, d, "one-linux-amd64", header+first)
	base := commit(t, d)
	for _, tc := range []struct {
		name, key, body string
		exit            int
		word            string
	}{
		{"same", "one-linux-amd64", first, 0, "warning"},
		{"fixed-version", "one-linux-amd64", advisory(id, "lib", "T", "Read", "v1.3.0"), 0, "warning"},
		{"different-id", "one-linux-amd64", advisory("GO-2026-1002", "lib", "T", "Read", ""), 1, "GO-2026-1002"},
		{"module", "two-linux-amd64", first, 1, "two"},
		{"target", "one-darwin-arm64", first, 1, "darwin/arm64"},
		{"package", "one-linux-amd64", advisory(id, "other", "T", "Read", ""), 1, "other"},
		{"receiver", "one-linux-amd64", advisory(id, "lib", "U", "Read", ""), 1, "U.Read"},
		{"function", "one-linux-amd64", advisory(id, "lib", "T", "Write", ""), 1, "T.Write"},
		{"clean", "one-linux-amd64", "", 0, ""},
		{"only-imported", "two-linux-amd64", advisory(id, "lib", "", "", ""), 0, ""},
		{"only-required", "two-linux-amd64", advisory(id, "", "", "", ""), 0, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, key := range keys {
				fixture(t, d, key, header)
			}
			fixture(t, d, tc.key, header+tc.body)
			rc, out := run(t, d, "--base", base)
			if rc != tc.exit || !strings.Contains(out, tc.word) {
				t.Fatalf("want %d and %q, got %d: %s", tc.exit, tc.word, rc, out)
			}
		})
	}
}

// Each base that cannot be checked out, scanned or compared fails the run, with a head that holds no finding.
func TestBase(t *testing.T) {
	clean := func(t *testing.T, d string) {}
	for _, tc := range []struct {
		name       string
		base, head func(t *testing.T, d string)
		word       string
	}{
		{"absent", nil, nil, "0123456789abcdef0123456789abcdef01234567"},
		{"error", func(t *testing.T, d string) { status(t, d, "two-darwin-arm64", 19) }, clean, "exited with 19"},
		{"truncated", func(t *testing.T, d string) { fixture(t, d, "one-linux-amd64", header+first+`{"progress":`) }, clean, "Unfinished JSON term"},
		{"invalid", func(t *testing.T, d string) {
			fixture(t, d, "one-linux-amd64", header+strings.Replace(first, `"function": "Read"`, `"function": 9`, 1))
		}, clean, "invalid or incomplete result"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := setup(t)
			base := "0123456789abcdef0123456789abcdef01234567"
			if tc.base != nil {
				tc.base(t, d)
				base = commit(t, d)
				for _, key := range keys {
					fixture(t, d, key, header)
					status(t, d, key, 0)
				}
				tc.head(t, d)
			}
			rc, out := run(t, d, "--base", base, "--advisories", "advisories")
			if rc == 0 || !strings.Contains(out, tc.word) {
				t.Fatalf("accepted base %s, exit %d: %s", tc.name, rc, out)
			}
			if _, err := os.Stat(d + "/advisories"); !os.IsNotExist(err) {
				t.Error("published advisories")
			}
		})
	}
}

// Which modules a side holds is read from its tree: one new at the head is compared with nothing, one removed at the
// head is named and judged no more, and one a side's scan leaves out fails the run.
func TestCoverage(t *testing.T) {
	three := func(t *testing.T, d, body string) {
		module(t, d, "three")
		fixture(t, d, "three-linux-amd64", header+body)
		fixture(t, d, "three-darwin-arm64", header)
	}
	t.Run("new-clean", func(t *testing.T) {
		d := setup(t)
		base := commit(t, d)
		three(t, d, "")
		rc, out := run(t, d, "--base", base)
		if summary := read(t, d+"/summary"); rc != 0 || !strings.Contains(summary, "- `./three` is new at head\n") || strings.Contains(summary, "removed") {
			t.Fatalf("exit %d, summary:\n%s\n%s", rc, summary, out)
		}
	})
	t.Run("new-with-call", func(t *testing.T) {
		d := setup(t)
		base := commit(t, d)
		three(t, d, first)
		rc, out := run(t, d, "--base", base)
		if summary := read(t, d+"/summary"); rc != 1 || !strings.Contains(summary, "- `./three` is new at head\n") || !strings.Contains(summary, "- GO-2026-1001 in `./three` for linux/amd64, `lib.T.Read`, fixed in v1.2.3\n") {
			t.Fatalf("exit %d, summary:\n%s\n%s", rc, summary, out)
		}
	})
	t.Run("removed", func(t *testing.T) {
		d := setup(t)
		head := commit(t, d)
		three(t, d, first)
		base := commit(t, d)
		rc, out := runAt(t, d, head, "--base", base)
		if summary := read(t, d+"/summary"); rc != 0 || !strings.Contains(summary, "- `./three` was removed at head\n") || strings.Contains(summary, "is new") {
			t.Fatalf("exit %d, summary:\n%s\n%s", rc, summary, out)
		}
	})
	// a result whose rows hold the module names a tree holds, but not each module for each target
	edits := map[string]string{
		"unscanned":         `.runs |= map(select(.module != "./two"))`,
		"duplicated-target": `.runs |= map(if .module == "./two" then .target = "linux/amd64" else . end)`,
	}
	for name, edit := range edits {
		for _, side := range []string{"head", "base"} {
			t.Run(side+"-"+name, func(t *testing.T) {
				d := setup(t)
				if side == "base" {
					write(t, d+"/repo/fixtures/edit", edit)
				}
				base := commit(t, d)
				write(t, d+"/repo/fixtures/edit", map[string]string{"head": edit, "base": ""}[side])
				rc, out := run(t, d, "--base", base)
				if rc == 0 || !strings.Contains(out, "the scan of "+side+" left out") {
					t.Fatalf("exit %d: %s", rc, out)
				}
			})
		}
	}
}

// A replaced module is scanned as the code its replacement holds, under the path and version go.mod requires, and the
// summary names each replacement with the version it is looked up as.
func TestReplacements(t *testing.T) {
	for _, v := range []string{"", " v1.2.3"} {
		d := setup(t)
		write(t, d+"/repo/pkgs/one/go.mod", "module one\n\ngo 1.27\n\nrequire (\n example.invalid/a v1.2.3\n example.invalid/b v1.2.4\n)\n\nreplace (\n example.invalid/a"+v+" => ../a\n example.invalid/b => ../b\n example.invalid/c => ../c\n)\n")
		write(t, d+"/repo/pkgs/one/main.go", "package one\nimport _ \"example.invalid/a\"\nimport _ \"example.invalid/b\"\n")
		for _, mod := range []string{"a", "b", "c"} {
			makeDir(t, d+"/repo/pkgs/"+mod)
			write(t, d+"/repo/pkgs/"+mod+"/go.mod", "module example.invalid/"+mod+"\n\ngo 1.27\n")
			write(t, d+"/repo/pkgs/"+mod+"/lib.go", "package lib\n")
			for _, target := range []string{"linux-amd64", "darwin-arm64"} {
				fixture(t, d, mod+"-"+target, header)
			}
		}
		rc, out := run(t, d)
		if v != "" {
			if rc == 0 || !strings.Contains(out, "versioned replace") || !strings.Contains(out, "example.invalid/a v1.2.3") || !strings.Contains(out, "../a") {
				t.Errorf("versioned replacement: exit %d %s", rc, out)
			}
			continue
		}
		summary := read(t, d+"/summary")
		if rc != 0 || !strings.Contains(summary, "- head: `./one` replaces `example.invalid/c` with `../c`, unused\n") {
			t.Errorf("exit %d, summary %q\n%s", rc, summary, out)
			continue
		}
		for mod, version := range map[string]string{"a": "v1.2.3", "b": "v1.2.4"} {
			want := "- head: `./one` replaces `example.invalid/" + mod + "` with `../" + mod + "`, looked up as `example.invalid/" + mod + " " + version + "`\n"
			if strings.Count(summary, want) != 1 {
				t.Errorf("summary lacks %q once: %q", want, summary)
			}
		}
	}
}

// Each result the scanner can print that does not hold a complete symbol scan in govulncheck's protocol is refused,
// and the run publishes nothing.
func TestInvalidReport(t *testing.T) {
	invalid := "invalid or incomplete result"
	imported := func(next string) string {
		return `{"osv":{"id":"GO-2026-1002"}}` + "\n" +
			`{"finding":{"osv":"GO-2026-1002","trace":[{"module":"example.invalid/lib","version":"v1.0.0","package":"lib"},` + next + `]}}` + "\n"
	}
	for _, tc := range []struct{ name, body, word string }{
		{"empty", "", invalid},
		{"truncated", header + first + `{"progress":`, "Unfinished JSON term"},
		{"no-config", first, invalid},
		{"config-only", config, invalid},
		{"lowercase-sbom", strings.Replace(header, `"SBOM"`, `"sbom"`, 1), invalid},
		{"two-sbom", header + sbom, invalid},
		{"module-level", strings.Replace(header, `"scan_level": "symbol"`, `"scan_level": "module"`, 1), invalid},
		{"package-level", strings.Replace(header, `"scan_level": "symbol"`, `"scan_level": "package"`, 1), invalid},
		{"binary-mode", strings.Replace(header, `"scan_mode": "source"`, `"scan_mode": "binary"`, 1), invalid},
		{"osv-string", header + `{"osv":"GO-2026-1002"}`, invalid},
		{"finding-string", header + `{"finding":"GO-2026-1002"}`, invalid},
		{"missing-trace", header + `{"finding":{"osv":"GO-2026-1002"}}`, invalid},
		{"empty-trace", header + `{"finding":{"osv":"GO-2026-1002","trace":[]}}`, invalid},
		{"wrong-field", header + strings.Replace(first, `"function": "Read"`, `"function": 9`, 1), invalid},
		{"no-package", header + advisory(id, "", "T", "Read", ""), invalid},
		{"null-frame", header + imported("null"), invalid},
		{"frame-without-module", header + imported(`{"package":"one","function":"main"}`), invalid},
		{"frame-field", header + imported(`{"module":"one","package":"one","function":9}`), invalid},
		{"frame-position", header + imported(`{"module":"one","package":"one","function":"main","position":"main.go:4"}`), invalid},
		{"frame-function-without-package", header + imported(`{"module":"one","function":"main"}`), invalid},
		{"frame-receiver-without-function", header + imported(`{"module":"one","package":"one","receiver":"T"}`), invalid},
		{"position-filename", header + imported(`{"module":"one","package":"one","function":"main","position":{"filename":7}}`), invalid},
		{"position-line", header + imported(`{"module":"one","package":"one","function":"main","position":{"line":"bad"}}`), invalid},
		{"position-offset", header + imported(`{"module":"one","package":"one","function":"main","position":{"offset":null}}`), invalid},
		{"position-column", header + imported(`{"module":"one","package":"one","function":"main","position":{"column":"4"}}`), invalid},
		{"position-fraction", header + imported(`{"module":"one","package":"one","function":"main","position":{"offset":41.5,"line":4,"column":12}}`), invalid},
		{"position-line-fraction", header + imported(`{"module":"one","package":"one","function":"main","position":{"line":4.5}}`), invalid},
		{"position-column-fraction", header + imported(`{"module":"one","package":"one","function":"main","position":{"column":0.5}}`), invalid},
		{"sbom-version", strings.Replace(header, `"version": "v1.0.0"`, `"version": 1`, 1), invalid},
		{"sbom-go-version", strings.Replace(header, "\"SBOM\": {\n    \"go_version\": \"@GO@\"", "\"SBOM\": {\n    \"go_version\": 7", 1), invalid},
		{"sbom-roots", strings.Replace(header, "\"roots\": [\n      \"one\"\n    ]", `"roots": false`, 1), invalid},
		{"sbom-root", strings.Replace(header, "\"roots\": [\n      \"one\"\n    ]", `"roots": [1]`, 1), invalid},
		{"sbom-object", strings.Replace(header, sbom, `{"SBOM":"modules"}`+"\n", 1), invalid},
		{"config-protocol-version", strings.Replace(header, `"protocol_version": "v1.0.0"`, `"protocol_version": 1`, 1), invalid},
		{"config-scanner-name", strings.Replace(header, `"scanner_name": "govulncheck"`, `"scanner_name": 7`, 1), invalid},
		{"progress-message", header + `{"progress":{"message":7}}`, invalid},
		{"progress-time", header + `{"progress":{"time":1767225601}}`, invalid},
		{"progress-other", header + `{"progress":"Checking"}`, invalid},
		{"unknown", header + `{"other":1}`, invalid},
		{"error", header + `{"error":"failed"}`, invalid},
		{"command", header, "exited with 19"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.body == header && tc.name != "command" {
				t.Fatal("the result is the valid header, the case changes nothing")
			}
			d := setup(t)
			fixture(t, d, "one-linux-amd64", tc.body)
			if tc.name == "command" {
				status(t, d, "one-linux-amd64", 19)
			}
			rc, out := run(t, d, "--advisories", "advisories")
			if rc == 0 || !strings.Contains(out, tc.word) {
				t.Errorf("accepted %s, exit %d: %s", tc.name, rc, out)
			}
			if _, err := os.Stat(d + "/advisories"); !os.IsNotExist(err) {
				t.Error("published incomplete result")
			}
		})
	}
}

// Each form govulncheck's protocol allows is accepted, its omitempty fields absent or present and fields it may add
// later left alone.
func TestValidReport(t *testing.T) {
	call := func(position string) string {
		return `{"osv":{"id":"GO-2026-1002"}}` + "\n" +
			`{"finding":{"osv":"GO-2026-1002","trace":[{"module":"example.invalid/lib","version":"v1.0.0","package":"lib","function":"Open","position":` + position + `},{"module":"one","package":"one","function":"main"}]}}` + "\n"
	}
	roots := "\"roots\": [\n      \"one\"\n    ]"
	for _, tc := range []struct{ name, head, body string }{
		{"progress-time", header, `{"progress":{"time":"2026-03-01T00:00:01Z"}}` + "\n"},
		{"progress-message-time", header, `{"progress":{"message":"Checking the code","time":"2026-03-01T00:00:01.5Z"}}` + "\n"},
		{"progress-empty", header, `{"progress":{}}` + "\n"},
		{"config-minimal", strings.Replace(strings.Replace(header, `"protocol_version": "v1.0.0",`, "", 1), `"scanner_name": "govulncheck",`, "", 1), ""},
		{"config-added", strings.Replace(header, `"scan_mode": "source"`, `"scan_mode": "source", "added": [1]`, 1), ""},
		{"sbom-minimal", strings.Replace(strings.Replace(header, `"go_version": "@GO@",`+"\n    \"modules\"", `"modules"`, 1), ",\n    "+roots, "", 1), ""},
		{"sbom-no-roots", strings.Replace(header, roots, `"roots": []`, 1), ""},
		{"sbom-added", strings.Replace(header, roots, roots+`, "added": {"one": 1}`, 1), ""},
		{"position-empty", header, call("{}")},
		{"position-line", header, call(`{"line":4}`)},
		{"position-full", header, call(`{"filename":"lib.go","offset":120,"line":9,"column":6}`)},
		{"position-integral", header, call(`{"offset":120.0,"line":9,"column":6}`)},
		{"position-added", header, call(`{"line":9,"added":"x"}`)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.body == "" && tc.head == header {
				t.Fatal("the result is the valid header, the case changes nothing")
			}
			d := setup(t)
			fixture(t, d, "one-linux-amd64", tc.head+tc.body)
			rc, out := run(t, d)
			want := 0
			if strings.HasPrefix(tc.name, "position") {
				want = 1
				if summary := read(t, d+"/summary"); !strings.Contains(summary, "- GO-2026-1002 in `./one` for linux/amd64, `lib.Open`, no fixed version\n") {
					t.Errorf("summary %q", summary)
				}
			}
			if rc != want {
				t.Errorf("exit %d, want %d: %s", rc, want, out)
			}
		})
	}
}
