// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package vulncheck

import (
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// The Report job's step that writes the tracking issue, cut from the workflow as its runner sees it.
func reportStep(t *testing.T) string {
	t.Helper()
	_, block, ok := strings.Cut(read(t, "../../.github/workflows/vulncheck.yaml"), "      - name: Update tracking issue\n")
	if !ok {
		t.Fatal("no step updates the tracking issue")
	}
	_, script, ok := strings.Cut(block, "        run: |\n")
	if !ok {
		t.Fatal("the step that updates the tracking issue runs no script")
	}
	var lines []string
	for _, line := range strings.Split(script, "\n") {
		if len(line) > 0 && !strings.HasPrefix(line, "          ") {
			break
		}
		lines = append(lines, strings.TrimPrefix(line, "          "))
	}
	return strings.Join(lines, "\n")
}

// gh answers the issue list with $ISSUES, master's head with $MASTER, the comparison of the scanned commit with
// master with $ON, and any other comparison with $STATUS, where fail fails the call. It records each write and the
// body it sends, and creates issue 9. It refuses, in the file refusals, a call the real API would answer otherwise
// than the step expects: an issue list that leaves out closed issues or pages, a body not sent as the contents of
// body.md, a comparison or ref read for more than its one field, a new issue outside the issues path, titled other
// than the lookup finds it or whose number is not read, any gh command but api, and any call the step has no reason
// to make.
const ghStub = `args=$*
refuse() {
	printf 'gh refused %s: %s\n' "$1" "$args" >> refusals
	printf 'gh refused %s: %s\n' "$1" "$args" >&2
	exit 64
}
test "$1" = api || refuse 'a gh command other than api'
has() {
	case " $args " in *" $1 "*) return 0;; esac
	return 1
}
record() {
	previous= body=
	for argument; do
		case $argument in
		body=*) test "$previous" = -F && test "$argument" = body=@body.md || refuse 'a body not sent as the file body.md'; body=body.md;;
		esac
		previous=$argument
	done
	printf '%s\n' "$args" >> calls
	if test -n "$body"; then cat "$body" >> bodies; fi
}
case " $* " in
 *' -X POST '*)
	path= title=
	for argument; do
		case $argument in
		repos/*) path=$argument;;
		title=*) title=$argument;;
		esac
	done
	test "$path" = repos/sample/project/issues || refuse 'a new issue outside the issues path'
	test "$title" = 'title=Vulncheck on master' || refuse 'a new issue the lookup cannot find by its title'
	has '--jq .number' || refuse 'a new issue whose number is not read'
	record "$@"
	echo 9;;
 *' -X PATCH '*) record "$@";;
 *' repos/sample/project/git/ref/heads/master '*)
	has '--jq .object.sha' || refuse 'a ref read for more than its commit'
	test "$MASTER" != fail
	printf '%s\n' "$MASTER";;
 *" repos/sample/project/compare/$GITHUB_SHA..."*)
	has '--jq .status' || refuse 'a comparison read for more than its status'
	printf '%s\n' "$args" >> compares
	test "$ON" != fail
	printf '%s\n' "$ON";;
 *' repos/sample/project/compare/'*)
	has '--jq .status' || refuse 'a comparison read for more than its status'
	printf '%s\n' "$args" >> compares
	test "$STATUS" != fail
	printf '%s\n' "$STATUS";;
 *' repos/sample/project/issues?'*)
	query=${args#*repos/sample/project/issues\?}
	query=${query%% *}
	case "&$query&" in *'&state=all&'*) ;; *) refuse 'an issue list without closed issues';; esac
	case "&$query&" in *'&per_page=100&'*) ;; *) refuse 'an issue list in pages under 100';; esac
	has --paginate && has --slurp || refuse 'an issue list not read whole'
	printf '[[%s]]\n' "$ISSUES";;
 *) refuse 'a call the step does not make';;
esac`

// A report writes the tracking issue only when its commit and database are not older than those the issue's marker
// records, and every body it writes, the first report's too, starts with its own marker.
func TestIssue(t *testing.T) {
	script := reportStep(t)
	const scanned, recorded, master = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "cccccccccccccccccccccccccccccccccccccccc"
	const held = "2026-03-01T00:00:00Z"
	marker := func(commit, database string) string {
		return "<!-- vulncheck commit=" + commit + " database=" + database + " -->"
	}
	line := "- GO-2026-1001 in `./one` for linux/amd64, `lib.T.Read`, fixed in v1.2.3\n"
	ours := func(state, body string) string {
		b, err := json.Marshal(map[string]any{"number": 8, "state": state, "title": "Vulncheck on master", "body": body, "user": map[string]string{"login": "github-actions[bot]", "type": "Bot"}})
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	for _, tc := range []struct {
		name, state, body  string
		clean              bool
		database           string
		status, on, master string
		issues             string
		want               string
		notice, fails      bool
		message            string
	}{
		{name: "create", want: "POST"},
		{name: "clean-first", clean: true, want: "POST PATCH"},
		{name: "update", state: "open", want: "PATCH"},
		{name: "reopen", state: "closed", want: "PATCH"},
		{name: "close", state: "open", clean: true, want: "PATCH"},
		{name: "closed-clean", state: "closed", clean: true, want: "PATCH"},
		{name: "no-marker", state: "open", body: line, status: "fail", want: "PATCH"},
		{name: "marker-not-first", state: "open", body: "Notes\n" + marker(recorded, held) + "\n", status: "fail", want: "PATCH"},
		{name: "marker-crlf", state: "open", body: marker(recorded, held) + "\r\n" + line, want: "PATCH"},
		{name: "marker-edited", state: "open", body: marker(recorded[1:], held) + "\n", fails: true},
		{name: "marker-loose-date", state: "open", body: marker(recorded, "2026-03-01") + "\n", fails: true},
		{name: "marker-bad-date", state: "open", body: marker(recorded, "2026-13-45T00:00:00Z") + "\n", fails: true},
		{name: "marker-trailing", state: "open", body: marker(recorded, held) + " by hand\n", fails: true},
		{name: "readback", database: "yesterday", fails: true},
		{name: "identical-newer", state: "open", status: "identical", database: "2026-03-02T00:00:00Z", want: "PATCH"},
		{name: "identical-same", state: "open", status: "identical", want: "PATCH"},
		{name: "identical-older", state: "open", status: "identical", database: "2026-02-28T23:59:59.5Z", notice: true},
		{name: "behind", state: "open", status: "behind", notice: true},
		{name: "behind-clean", state: "open", clean: true, status: "behind", notice: true},
		{name: "diverged-on-master", state: "open", status: "diverged", on: "ahead", want: "PATCH"},
		{name: "diverged-at-head", state: "open", status: "diverged", on: "identical", want: "PATCH"},
		{name: "diverged-off-master", state: "open", status: "diverged", on: "diverged", notice: true},
		{name: "diverged-behind-master", state: "open", status: "diverged", on: "behind", notice: true},
		{name: "diverged-unknown", state: "open", status: "diverged", on: "unrelated", fails: true},
		{name: "diverged-ref-fails", state: "open", status: "diverged", master: "fail", on: "ahead", fails: true},
		{name: "diverged-compare-fails", state: "open", status: "diverged", on: "fail", fails: true},
		{name: "compare-fails", state: "open", status: "fail", fails: true, message: "::error::issue 8 records commit " + recorded + " on line 1 of its body, "},
		{name: "compare-unknown", state: "open", status: "unrelated", fails: true},
		{name: "other-bot", want: "POST", issues: `{"number":5,"state":"open","title":"Vulncheck on master","body":"","user":{"login":"helper[bot]","type":"Bot"}}`},
		{name: "other-title", want: "POST", issues: `{"number":5,"state":"open","title":"Vulncheck on main","body":"","user":{"login":"github-actions[bot]","type":"Bot"}}`},
		{name: "pull-request", want: "POST", issues: `{"number":5,"state":"open","title":"Vulncheck on master","body":"","user":{"login":"github-actions[bot]","type":"Bot"},"pull_request":{}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := t.TempDir()
			makeDir(t, d+"/bin")
			makeDir(t, d+"/results")
			advisories := line
			if tc.clean {
				advisories = ""
			}
			database, status, on, head, issues := tc.database, tc.status, tc.on, tc.master, tc.issues
			if database == "" {
				database = held
			}
			if status == "" {
				status = "ahead"
			}
			if head == "" {
				head = master
			}
			body := tc.body
			if tc.state != "" {
				if body == "" {
					body = marker(recorded, held) + "\n" + line
				}
				issues = ours(tc.state, body)
			}
			write(t, d+"/results/advisories.md", advisories)
			write(t, d+"/results/database", database+"\n")
			for _, name := range []string{"calls", "bodies", "compares", "refusals"} {
				write(t, d+"/"+name, "")
			}
			write(t, d+"/report.sh", script)
			executable(t, d+"/bin/gh", ghStub)
			c := exec.Command("bash", "-euo", "pipefail", "report.sh")
			c.Dir = d
			c.Env = append(os.Environ(), "PATH="+d+"/bin:"+os.Getenv("PATH"), "ISSUES="+issues, "MASTER="+head, "STATUS="+status, "ON="+on, "GITHUB_REPOSITORY=sample/project", "GITHUB_SHA="+scanned)
			out, err := c.CombinedOutput()
			calls, bodies, compares := read(t, d+"/calls"), read(t, d+"/bodies"), read(t, d+"/compares")
			if refusals := read(t, d+"/refusals"); refusals != "" {
				t.Fatalf("the step called gh as the API would not answer it: %s", refusals)
			}
			if strings.Contains(string(out), "<!--") || strings.Contains(string(out), "GO-2026") {
				t.Errorf("the step printed the issue's body: %s", out)
			}
			if !strings.Contains(string(out), tc.message) {
				t.Errorf("no %q: %s", tc.message, out)
			}
			if tc.fails {
				if err == nil || calls != "" {
					t.Fatalf("error %v, writes %q: %s", err, calls, out)
				}
				return
			}
			if err != nil {
				t.Fatalf("%v: %s", err, out)
			}
			ordered := tc.state != "" && strings.HasPrefix(body, marker(recorded, held))
			if found := strings.Contains(compares, "repos/sample/project/compare/"+recorded+"..."+scanned+" "); found != ordered {
				t.Errorf("compared with the issue's marker %v, want %v: %q", found, ordered, compares)
			}
			if onMaster := strings.Contains(compares, "repos/sample/project/compare/"+scanned+"..."+master+" "); onMaster != (tc.status == "diverged") {
				t.Errorf("compared with master's head %v: %q", onMaster, compares)
			}
			if tc.notice != strings.Contains(string(out), "::notice::") {
				t.Errorf("notice %v: %s", tc.notice, out)
			}
			var methods []string
			for _, call := range strings.Split(strings.TrimSpace(calls), "\n") {
				if _, method, ok := strings.Cut(call, "-X "); ok {
					methods = append(methods, strings.Fields(method)[0])
				}
			}
			if got := strings.Join(methods, " "); got != tc.want {
				t.Fatalf("wrote %q, want %q: %s", got, tc.want, calls)
			}
			if tc.want == "" {
				return
			}
			if strings.Contains(calls, "/issues/5") {
				t.Errorf("wrote another issue: %s", calls)
			}
			if tc.state != "" && !strings.Contains(calls, "issues/8 ") || tc.want == "POST PATCH" && !strings.Contains(calls, "issues/9 ") {
				t.Errorf("wrong issue: %s", calls)
			}
			if !strings.HasPrefix(bodies, marker(scanned, database)+"\n") || strings.Count(bodies, "<!-- vulncheck") != 1 {
				t.Errorf("body without its one marker first: %q", bodies)
			}
			last := calls[strings.LastIndex(strings.TrimSpace(calls), "\n")+1:]
			if tc.clean && (!strings.Contains(last, "state=closed") || !strings.Contains(bodies, "No reachable advisory at "+scanned+".\n") || strings.Contains(bodies, "GO-2026")) {
				t.Errorf("not closed with a clean body: %s %q", calls, bodies)
			}
			if !tc.clean && (!strings.Contains(bodies, line) || tc.want == "PATCH" && !strings.Contains(calls, "state=open")) {
				t.Errorf("not opened with the report: %s %q", calls, bodies)
			}
		})
	}
}
