// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package vulncheck

import (
	"os"
	"strings"
	"testing"
)

// A result govulncheck 1.11.0 wrote is read where that scanner puts each field: the database time and the scanner and
// Go versions of its config, and each call a finding traces, with its advisory and fixed version, while a finding of a
// module or a package alone is no call. The protocol version and the SBOM's modules, which the scan checks and keeps
// nothing of, refuse the result when one does not hold its type.
func TestRecordedReport(t *testing.T) {
	const recorded, modified = "testdata/ranet3-linux-amd64.json", "2026-12-16T21:59:06Z"
	stream := read(t, recorded)
	public := `"db": "https://vuln.go.dev",`
	if strings.Count(stream, public) != 1 {
		t.Fatalf("%s names no public database", recorded)
	}
	// the scanner writes back the database it was given, which the stub writes in place of @DB@
	stream = strings.Replace(stream, public, `"db": "@DB@",`, 1)
	invalid := "invalid or incomplete result"
	calls := [][2]string{
		{"GO-2026-7039", "mime/multipart.*Reader.ReadForm"},
		{"GO-2026-7049", "net/http.*Client.Do"},
		{"GO-2026-7049", "net/http.*Client.Get"},
	}
	for _, tc := range []struct{ name, from, to, database, word string }{
		{name: "recorded", database: modified},
		{name: "database", database: "2026-12-17T00:00:00Z", word: "./one for linux/amd64 read a database modified " + modified + ", not the one given"},
		{name: "protocol-version", from: `"protocol_version": "v1.0.0"`, to: `"protocol_version": 1`, database: modified, word: invalid},
		{name: "sbom-module", from: `"path": "ranet3.com/pkgs/ranet3"`, to: `"path": ""`, database: modified, word: invalid},
		{name: "sbom-version", from: `"version": "v1.6.0"`, to: `"version": 1.6`, database: modified, word: invalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := stream
			if tc.from != "" {
				if n := strings.Count(stream, tc.from); n != 1 {
					t.Fatalf("the result holds %q %d times", tc.from, n)
				}
				body = strings.Replace(stream, tc.from, tc.to, 1)
			}
			d := prepare(t, "one")
			// the dev shell's go answers another version, so the one the summary names can come only from the result
			toolchain(t, d, "go1.27.0")
			write(t, d+"/db/index/db.json", `{"modified":"`+tc.database+`"}`)
			for _, key := range []string{"one-linux-amd64", "one-darwin-arm64"} {
				fixture(t, d, key, body)
			}
			rc, out := run(t, d, "--advisories", "advisories")
			if tc.word != "" {
				if rc == 0 || !strings.Contains(out, tc.word) {
					t.Fatalf("exit %d, without %q: %s", rc, tc.word, out)
				}
				if _, err := os.Stat(d + "/advisories"); !os.IsNotExist(err) {
					t.Fatal("published a refused result")
				}
				return
			}
			if rc != 1 {
				t.Fatalf("exit %d: %s", rc, out)
			}
			head := git(t, d, "rev-parse", "HEAD")
			if summary := read(t, d+"/summary"); !strings.Contains(summary, "- head `"+head+"` with go1.27.4 and govulncheck 1.11.0\n") {
				t.Errorf("summary %q", summary)
			}
			var want strings.Builder
			for _, target := range []string{"linux/amd64", "darwin/arm64"} {
				for _, call := range calls {
					want.WriteString("- " + call[0] + " in `./one` for " + target + ", `" + call[1] + "`, fixed in v1.27.5\n")
				}
			}
			if got := read(t, d+"/advisories/advisories.md"); got != want.String() {
				t.Errorf("advisories %q, want %q", got, want.String())
			}
		})
	}
}
