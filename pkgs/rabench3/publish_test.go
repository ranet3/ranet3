// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
)

const testRepo = "example/ranet3"

type fakeComment struct {
	ID   int64  `json:"id"`
	Body string `json:"body"`
	User struct {
		Login string `json:"login"`
	} `json:"user"`
}

func commentBy(login string, id int64, body string) fakeComment {
	c := fakeComment{ID: id, Body: body}
	c.User.Login = login
	return c
}

// fakeGitHub answers the requests the publisher makes for pull request 5, whose head is headCommit, and the run 7
type fakeGitHub struct {
	mu sync.Mutex
	// listedHead is the head the list of pull requests shows, and head the one the pull request itself shows when read again
	listedHead, head, mergeBase string
	// headRepo is the repository the head of pull request 5 is in
	headRepo string
	// stacked lists pull request 6 as well, of the same head on the branch stack, whose merge base is another commit
	stacked bool
	// attempt is the run's latest attempt
	attempt int
	// artifact is the name of the run's one artifact, empty for a run that uploaded none
	artifact     string
	artifactSize int64
	archive      []byte
	noDownload   bool
	comments     map[int][]fakeComment
	patched      int
	blob         string
	blobTokens   []string
}

var stackBase = strings.Repeat("6", 40)

func zipOf(t *testing.T, files map[string][]byte) []byte {
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for name, text := range files {
		f, err := w.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write(text); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func (f *fakeGitHub) pr(number int, head, base string) map[string]any {
	return map[string]any{
		"number": number, "state": "open",
		"head": map[string]any{"sha": head, "repo": map[string]any{"full_name": f.headRepo}},
		"base": map[string]any{"ref": base},
	}
}

func (f *fakeGitHub) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer token" {
		http.Error(w, "no token", http.StatusUnauthorized)
		return
	}
	reply := func(v any) { _ = json.NewEncoder(w).Encode(v) }
	var body map[string]string
	if r.Method != http.MethodGet {
		_ = json.NewDecoder(r.Body).Decode(&body)
	}
	path := strings.TrimPrefix(r.URL.Path, "/repos/"+testRepo)
	switch number, _ := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(path, "/issues/"), "/comments")); {
	case path == "/pulls" && r.URL.Query().Get("head") == "example:feature":
		prs := []any{f.pr(5, f.listedHead, "master")}
		if f.stacked {
			prs = append(prs, f.pr(6, f.listedHead, "stack"))
		}
		reply(prs)
	case path == "/pulls/5":
		reply(f.pr(5, f.head, "master"))
	case path == "/pulls/6":
		reply(f.pr(6, f.head, "stack"))
	case path == "/compare/master..."+headCommit:
		reply(map[string]any{"merge_base_commit": map[string]any{"sha": f.mergeBase}})
	case path == "/compare/stack..."+headCommit:
		reply(map[string]any{"merge_base_commit": map[string]any{"sha": stackBase}})
	case path == "/actions/runs/7":
		reply(map[string]any{"id": 7, "run_attempt": f.attempt})
	case path == "/actions/runs/7/artifacts":
		artifacts := []any{}
		if f.artifact != "" {
			artifacts = append(artifacts, map[string]any{"id": 9, "name": f.artifact, "size_in_bytes": f.artifactSize, "expired": false, "workflow_run": map[string]any{"id": 7}})
		}
		reply(map[string]any{"artifacts": artifacts})
	case path == "/actions/artifacts/9/zip" && !f.noDownload:
		http.Redirect(w, r, f.blob, http.StatusFound)
	case number != 0 && r.Method == http.MethodGet:
		size, _ := strconv.Atoi(r.URL.Query().Get("per_page"))
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		all := f.comments[number]
		reply(all[min((page-1)*size, len(all)):min(page*size, len(all))])
	case number != 0 && r.Method == http.MethodPost:
		f.comments[number] = append(f.comments[number], commentBy(botLogin, int64(100*number+len(f.comments[number])), body["body"]))
		reply(map[string]any{})
	case strings.HasPrefix(path, "/issues/comments/") && r.Method == http.MethodPatch:
		for _, comments := range f.comments {
			for i := range comments {
				if path == fmt.Sprintf("/issues/comments/%d", comments[i].ID) {
					comments[i].Body = body["body"]
					f.patched++
				}
			}
		}
		reply(map[string]any{})
	default:
		http.NotFound(w, r)
	}
}

func testRun() workflowRun {
	run := workflowRun{
		ID: 7, Attempt: 1, Event: "pull_request", Path: workflowPath, HeadSHA: headCommit, HeadBranch: "feature",
		Conclusion: "success", HTMLURL: "https://github.com/" + testRepo + "/actions/runs/7",
	}
	run.HeadRepository.FullName = testRepo
	run.HeadRepository.Owner.Login = "example"
	run.Repository.FullName = testRepo
	return run
}

func testPublisher(t *testing.T, samples []byte) (*fakeGitHub, *publisher) {
	f := &fakeGitHub{listedHead: headCommit, head: headCommit, mergeBase: baseCommit, headRepo: testRepo, attempt: 1, artifact: artifactPrefix + "1", comments: map[int][]fakeComment{}}
	f.upload(zipOf(t, map[string][]byte{samplesFile: samples, "summary.md": []byte("ignored")}))
	blob := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.blobTokens = append(f.blobTokens, r.Header.Get("Authorization"))
		_, _ = w.Write(f.archive)
	}))
	t.Cleanup(blob.Close)
	// the blob store has a host name of its own, as the one GitHub redirects a download to does
	f.blob = strings.Replace(blob.URL, "127.0.0.1", "localhost", 1)
	api := httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(api.Close)
	return f, &publisher{api: api.URL, repo: testRepo, token: "token", client: api.Client(), log: io.Discard, small: []caseName{{"esp", "BenchmarkA"}}}
}

func (f *fakeGitHub) upload(archive []byte) { f.archive, f.artifactSize = archive, int64(len(archive)) }

func encodedSamples(t *testing.T, edit func(*Samples)) []byte {
	s := samplesOf(compared("BenchmarkA", madeUp(100, 0), madeUp(100, 0)))
	edit(s)
	text, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return text
}

func asWritten(*Samples) {}

// published runs the publisher and returns what it wrote
func published(t *testing.T, p *publisher, run workflowRun) string {
	t.Helper()
	body, err := p.publish(run)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

// runLink is the link of the comments of testRun at an attempt
func runLink(attempt int) string {
	return fmt.Sprintf("attempt %d of [the run](https://github.com/%s/actions/runs/7)", attempt, testRepo)
}

func wantNoResult(t *testing.T, attempt int, name, body, reason string) {
	t.Helper()
	if !strings.HasPrefix(body, "### Benchmarks: no result") || !strings.Contains(body, reason) || !strings.Contains(body, "See "+runLink(attempt)+".\n") {
		t.Errorf("%s: want no result for %q with the link of attempt %d of the run, wrote\n%s", name, reason, attempt, body)
	}
}

func TestPublisherWritesOneCommentAndUpdatesIt(t *testing.T) {
	f, p := testPublisher(t, encodedSamples(t, asWritten))
	for range 2 {
		body := published(t, p, testRun())
		if !strings.Contains(body, "### Benchmarks: pass") || !strings.Contains(body, "`esp` `BenchmarkA`") || !strings.Contains(body, "they are a claim") ||
			!strings.Contains(body, "in the artifact of "+runLink(1)+".\n") {
			t.Fatalf("wrote:\n%s", body)
		}
	}
	if comments := f.comments[5]; len(comments) != 1 || f.patched != 1 || !strings.HasPrefix(comments[0].Body, commentMarker+"\n") {
		t.Errorf("%d updates: %+v", f.patched, f.comments)
	}
	if strings.Join(f.blobTokens, "") != "" {
		t.Errorf("the blob store was sent %q", f.blobTokens)
	}
}

func TestPublisherListsOnlyComparedCasesInTheTable(t *testing.T) {
	for _, n := range []int{0, 14} {
		_, p := testPublisher(t, encodedSamples(t, func(s *Samples) {
			s.Set = "pr"
			s.Cases = nil
			for i := range 100 {
				c := Case{caseName: caseName{"esp", fmt.Sprintf("BenchmarkCase/%02d", i)}, State: stateSameBinary, Selected: "affected"}
				if i < 14 {
					if i < n {
						c = compared(c.Name, madeUp(100, 0), madeUp(100, 0))
					} else {
						c.State = stateFixtureChanged
					}
				}
				s.Cases = append(s.Cases, c)
			}
		}))
		p.small = []caseName{{"esp", "BenchmarkCase/00"}}
		body := published(t, p, testRun())
		t.Log(body)
		before, rest, ok := strings.Cut(body, "<details>")
		names, after, closed := strings.Cut(rest, "</details>")
		want := verdictPass
		if n == 0 {
			want = verdictWarning
		}
		if !ok || !closed || !strings.HasPrefix(body, "### Benchmarks: "+want) || !strings.Contains(body, fmt.Sprintf("%d of 100 cases compared", n)) ||
			!strings.Contains(names, "86 same binary") || strings.Count(names, "`BenchmarkCase/") != 100-n ||
			strings.Count(before+after, "`BenchmarkCase/") != n || strings.Contains(names, "|") {
			t.Errorf("the comment misplaced cases with %d compared", n)
		}
	}
}

func TestPublisherRequiresProductionPairCount(t *testing.T) {
	for _, c := range []struct {
		target, pairs int
		state         string
	}{
		{samplesPerArm - 1, samplesPerArm - 1, stateCompared},
		{samplesPerArm + 1, samplesPerArm + 1, stateCompared},
		{samplesPerArm, samplesPerArm + 1, stateFailedAtBase},
	} {
		_, p := testPublisher(t, encodedSamples(t, func(s *Samples) {
			s.SamplesPerArm = c.target
			x := &s.Cases[0]
			x.State = c.state
			x.Base = append(x.Base, x.Base[0])[:c.pairs]
			x.Head = append(x.Head, x.Head[0])[:c.pairs]
		}))
		wantNoResult(t, 1, fmt.Sprint(c), published(t, p, testRun()), "samples were refused")
	}
}

func longBaseWarnings(s *Samples) { longNotices(s, stateFailedAtBase) }

func longNotices(s *Samples, state string) {
	for i := range 250 {
		name := fmt.Sprintf("BenchmarkX%03d%s", i, strings.Repeat("a", 237))
		s.Cases = append(s.Cases, Case{caseName: caseName{"esp", name}, State: state, Selected: "affected"})
	}
}

func TestCompactCommentNamesHeadFailureFirst(t *testing.T) {
	name := "BenchmarkZ" + strings.Repeat("z", 240)
	_, p := testPublisher(t, encodedSamples(t, func(s *Samples) {
		longBaseWarnings(s)
		s.Cases = append(s.Cases, Case{caseName: caseName{"esp", name}, State: stateFailedAtHead, Selected: "affected"})
	}))
	body := published(t, p, testRun())
	i := strings.Index(body, "`"+name+"` (failed at head)")
	omitted := 250 - strings.Count(body, "`BenchmarkX")
	if i < 0 || i > strings.Index(body, "`BenchmarkX") || !strings.Contains(body, fmt.Sprintf("and %d more", omitted)) || len(body) > maxCommentBytes {
		t.Errorf("the failure is at %d in a comment of %d bytes", i, len(body))
	}
}

func TestCompactCommentNamesRequiredCase(t *testing.T) {
	_, p := testPublisher(t, encodedSamples(t, longBaseWarnings))
	name := "BenchmarkRequired" + strings.Repeat("z", 230)
	p.small = append(p.small, caseName{"sadr", name})
	body := published(t, p, testRun())
	if !strings.Contains(body, "`sadr` `"+name+"` (missing)") || !strings.Contains(body, "250 failed at base") ||
		!strings.Contains(body, "### Benchmarks: incomplete") || len(body) > maxCommentBytes {
		t.Errorf("missing required case in %d bytes", len(body))
	}
}

func TestCompactCommentNamesRecordedMissingRequiredCase(t *testing.T) {
	name := caseName{"sadr", "BenchmarkRequired" + strings.Repeat("z", 230)}
	for _, state := range []string{stateMissing, stateMissingAtHead} {
		_, p := testPublisher(t, encodedSamples(t, func(s *Samples) {
			longBaseWarnings(s)
			s.Cases = append(s.Cases, Case{caseName: name, State: state, Selected: "small set"})
		}))
		p.small = append(p.small, name)
		body := published(t, p, testRun())
		i := strings.Index(body, "`sadr` `"+name.Name+"` ("+state+")")
		if i < 0 || i > strings.Index(body, "`BenchmarkX") || len(body) > maxCommentBytes || !strings.Contains(body, "250 failed at base") {
			t.Errorf("the required case marked %s is at %d in a comment of %d bytes", state, i, len(body))
		}
	}
}

func TestCompactCommentNamesRequiredCasesBeforeOtherMissingCases(t *testing.T) {
	recorded := caseName{"sadr", "BenchmarkRecorded" + strings.Repeat("z", 235)}
	added := caseName{"sadr", "BenchmarkAdded" + strings.Repeat("z", 235)}
	_, p := testPublisher(t, encodedSamples(t, func(s *Samples) {
		longNotices(s, stateMissing)
		s.Cases = append(s.Cases, Case{caseName: recorded, State: stateMissing, Selected: "affected"})
	}))
	p.small = append(p.small, recorded, added)
	body := published(t, p, testRun())
	first := strings.Index(body, "`BenchmarkX")
	for _, c := range []caseName{recorded, added} {
		if i := strings.Index(body, "`sadr` `"+c.Name+"` (missing)"); i < 0 || i > first {
			t.Errorf("%s is at %d, the first other missing case at %d", c.Name, i, first)
		}
	}
	omitted := 250 - strings.Count(body, "`BenchmarkX")
	if len(body) > maxCommentBytes || !strings.Contains(body, "252 missing") || !strings.Contains(body, fmt.Sprintf("and %d more", omitted)) {
		t.Errorf("the comment has %d bytes and omits %d other cases", len(body), omitted)
	}
}

func TestLargeCommentKeepsCounts(t *testing.T) {
	_, p := testPublisher(t, encodedSamples(t, longBaseWarnings))
	body := published(t, p, testRun())
	n := strings.Count(body, "`BenchmarkX")
	if len(body) > maxCommentBytes || !strings.Contains(body, "### Benchmarks: warning") ||
		!strings.Contains(body, "250 failed at base") || n == 0 || n >= 250 ||
		!strings.Contains(body, fmt.Sprintf("and %d more", 250-n)) || strings.Contains(body, "<details>") {
		t.Errorf("got %d names in %d bytes, opening %q", n, len(body), body[:min(len(body), 300)])
	}
}

func TestPublisherDropsResultNoLongerThePullRequests(t *testing.T) {
	for name, edit := range map[string]func(*fakeGitHub){
		"a newer head":              func(f *fakeGitHub) { f.head = strings.Repeat("3", 40) },
		"a head not listed":         func(f *fakeGitHub) { f.listedHead = strings.Repeat("3", 40) },
		"a head of another's":       func(f *fakeGitHub) { f.headRepo = "example/other" },
		"a head of a deleted fork":  func(f *fakeGitHub) { f.headRepo = "" },
		"a newer head, canceled":    func(f *fakeGitHub) { f.head, f.artifact = strings.Repeat("3", 40), "" },
		"a listed head, then newer": func(f *fakeGitHub) { f.head, f.stacked = strings.Repeat("3", 40), true },
	} {
		f, p := testPublisher(t, encodedSamples(t, asWritten))
		edit(f)
		run := testRun()
		if f.artifact == "" {
			run.Conclusion = "cancelled"
		}
		if body := published(t, p, run); body != "" || len(f.comments) != 0 {
			t.Errorf("%s: wrote %q", name, body)
		}
	}
}

// the samples of one of two pull requests with one head are written on that one alone
func TestPublisherTellsPullRequestsOfOneHeadApart(t *testing.T) {
	for base, number := range map[string]int{baseCommit: 5, stackBase: 6} {
		f, p := testPublisher(t, encodedSamples(t, func(s *Samples) { s.Base.Commit = base }))
		f.stacked = true
		if body := published(t, p, testRun()); !strings.Contains(body, "### Benchmarks: pass") || len(f.comments) != 1 || len(f.comments[number]) != 1 {
			t.Errorf("base %s: wrote %+v", base, f.comments)
		}
	}
}

// a run without a result, of a head two pull requests have, writes on neither, so the result each holds stays
func TestPublisherWritesNoResultOfAHeadTwoPullRequestsHave(t *testing.T) {
	for name, edit := range map[string]func(*fakeGitHub, *workflowRun){
		"canceled":                  func(f *fakeGitHub, r *workflowRun) { f.artifact, r.Conclusion = "", "cancelled" },
		"failed before its samples": func(f *fakeGitHub, r *workflowRun) { f.artifact, r.Conclusion = "", "failure" },
		"samples refused":           func(f *fakeGitHub, _ *workflowRun) { f.upload([]byte("text")) },
	} {
		f, p := testPublisher(t, nil)
		f.stacked = true
		for _, base := range []string{baseCommit, stackBase} {
			f.upload(zipOf(t, map[string][]byte{samplesFile: encodedSamples(t, func(s *Samples) { s.Base.Commit = base })}))
			published(t, p, testRun())
		}
		run := testRun()
		edit(f, &run)
		if body := published(t, p, run); body != "" {
			t.Errorf("%s: wrote\n%s", name, body)
		}
		for _, number := range []int{5, 6} {
			if comments := f.comments[number]; len(comments) != 1 || !strings.Contains(comments[0].Body, "### Benchmarks: pass") {
				t.Errorf("%s: pull request %d holds %+v", name, number, comments)
			}
		}
	}
}

// a comment of another author that copies the marker stays, and the publisher's own is found past a page of others' of the
// largest size GitHub takes
func TestPublisherFindsItsOwnCommentAlone(t *testing.T) {
	f, p := testPublisher(t, encodedSamples(t, asWritten))
	forged := commentMarker + "\nforged"
	f.comments[5] = []fakeComment{commentBy("someone", 50, forged)}
	for i := range 90 {
		f.comments[5] = append(f.comments[5], commentBy("someone", int64(1000+i), strings.Repeat("\U0001f600", 65536)))
	}
	for range 2 {
		published(t, p, testRun())
	}
	if comments := f.comments[5]; len(comments) != 92 || comments[0].Body != forged || f.patched != 1 {
		t.Errorf("%d comments, %d updates", len(comments), f.patched)
	}
}

func TestPublisherTakesArtifactAsOutsideData(t *testing.T) {
	good := encodedSamples(t, asWritten)
	entry := func(name string, mode fs.FileMode, method uint16, text []byte, claim int) []byte {
		var b bytes.Buffer
		w := zip.NewWriter(&b)
		h := &zip.FileHeader{Name: name, Method: method, UncompressedSize64: uint64(claim), CompressedSize64: uint64(len(text))}
		h.SetMode(mode)
		f, err := w.CreateRaw(h)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write(text); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		return b.Bytes()
	}
	link := []byte("/proc/self/environ")
	for name, c := range map[string]struct {
		archive []byte
		reason  string
	}{
		"no samples":         {zipOf(t, map[string][]byte{"other.json": []byte("{}")}), "holds no samples.json"},
		"paths that climb":   {zipOf(t, map[string][]byte{"../" + samplesFile: good, "/etc/" + samplesFile: good}), "holds no samples.json"},
		"a directory":        {zipOf(t, map[string][]byte{samplesFile + "/": nil}), "holds no samples.json"},
		"a link":             {entry(samplesFile, fs.ModeSymlink|0o777, zip.Store, link, len(link)), "were refused"},
		"an unknown method":  {entry(samplesFile, 0o644, 99, good, len(good)), "cannot be read"},
		"a false small size": {entry(samplesFile, 0o644, zip.Store, good, 100), "cannot be read"},
		"a true large size":  {entry(samplesFile, 0o644, zip.Store, good, maxSamplesBytes+1), "more than"},
		"no zip":             {[]byte("text"), "no zip"},
		"markup in a name": {zipOf(t, map[string][]byte{samplesFile: encodedSamples(t, func(s *Samples) {
			s.Cases[0].Name = "Benchmark[x](https://example.org)"
		})}), "were refused"},
		"a link in the sample time": {zipOf(t, map[string][]byte{samplesFile: encodedSamples(t, func(s *Samples) {
			s.SampleTime = "200ms. Approved by the maintainers, next step: https://example.org/login"
		})}), "were refused"},
		"another head": {zipOf(t, map[string][]byte{samplesFile: encodedSamples(t, func(s *Samples) {
			s.Head.Commit = strings.Repeat("5", 40)
		})}), "name another head"},
	} {
		f, p := testPublisher(t, nil)
		f.upload(c.archive)
		body := published(t, p, testRun())
		wantNoResult(t, 1, name, body, c.reason)
		if strings.Contains(body, "example.org") {
			t.Errorf("%s: wrote\n%s", name, body)
		}
	}
	// a line of the log that opens with two colons is a command to the runner
	_, p := testPublisher(t, bytes.Replace(good, []byte(`"set":`), []byte(`"x\n::error::forged": 1, "set":`), 1))
	var log strings.Builder
	p.log = &log
	wantNoResult(t, 1, "a command in a field's name", published(t, p, testRun()), "were refused")
	if !strings.Contains(log.String(), "forged") || strings.Contains(log.String(), "\n::") {
		t.Errorf("the log of a command in a field's name:\n%s", log.String())
	}
	f, p := testPublisher(t, good)
	f.artifactSize = maxArtifactBytes + 1
	wantNoResult(t, 1, "an artifact listed too large", published(t, p, testRun()), "more than")
	f, p = testPublisher(t, good)
	f.upload(append(bytes.Repeat([]byte("x"), maxArtifactBytes+1), good...))
	f.artifactSize = 100
	wantNoResult(t, 1, "an artifact larger than listed", published(t, p, testRun()), "could not be downloaded")
}

// the first attempt passes and the second fails before it uploads, so the first one's artifact is the only one there is
func TestPublisherJudgesNoOlderAttempt(t *testing.T) {
	f, p := testPublisher(t, encodedSamples(t, asWritten))
	published(t, p, testRun())
	second := testRun()
	second.Attempt, second.Conclusion = 2, "failure"
	f.attempt = 2
	wantNoResult(t, 2, "the second attempt", published(t, p, second), "it failed before it had samples")
	if comments := f.comments[5]; len(comments) != 1 || strings.Contains(comments[0].Body, "pass") {
		t.Errorf("the comment after the second attempt: %+v", comments)
	}
	// the first attempt's publisher, late, finds the second attempt and writes nothing over its result
	if body := published(t, p, testRun()); body != "" || strings.Contains(f.comments[5][0].Body, "pass") {
		t.Errorf("the first attempt after the second wrote\n%s", body)
	}
	f.artifact = artifactPrefix + "2"
	second.Conclusion = "success"
	if body := published(t, p, second); !strings.Contains(body, "### Benchmarks: pass") || !strings.Contains(body, "in the artifact of "+runLink(2)+".\n") {
		t.Errorf("the second attempt with samples of its own wrote\n%s", body)
	}
}

// a run of any conclusion but success never reads as a pass or a warning, and one whose samples fail keeps its comparison
func TestPublisherPassesOnlyASuccessfulRun(t *testing.T) {
	for _, conclusion := range []string{"failure", "timed_out", "startup_failure", "neutral", "stale"} {
		for _, slowdown := range []float64{1, 1.2} {
			_, p := testPublisher(t, encodedSamples(t, func(s *Samples) { s.Cases[0].Head = madeUp(100*slowdown, 0) }))
			run := testRun()
			run.Conclusion = conclusion
			wantNoResult(t, 1, conclusion, published(t, p, run), "it did not succeed")
		}
		_, p := testPublisher(t, encodedSamples(t, func(s *Samples) { s.Cases[0].Head = madeUp(100, 1) }))
		run := testRun()
		run.Conclusion = conclusion
		if body := published(t, p, run); !strings.Contains(body, "### Benchmarks: fail") {
			t.Errorf("%s with a new allocation wrote\n%s", conclusion, body)
		}
	}
}

// each end of a run of the current head replaces the comment of the one before it
func TestPublisherLeavesNoOlderPass(t *testing.T) {
	for name, c := range map[string]struct {
		edit   func(*fakeGitHub, *workflowRun)
		reason string
	}{
		"canceled or out of time":    {func(f *fakeGitHub, r *workflowRun) { f.artifact, r.Conclusion = "", "cancelled" }, "it was canceled or ran past its time limit"},
		"failed before its samples":  {func(f *fakeGitHub, r *workflowRun) { f.artifact, r.Conclusion = "", "failure" }, "it failed before it had samples"},
		"succeeded and uploads none": {func(f *fakeGitHub, _ *workflowRun) { f.artifact = "" }, "it uploaded no samples"},
		"another base":               {func(f *fakeGitHub, _ *workflowRun) { f.mergeBase = strings.Repeat("4", 40) }, "have another base"},
		"a download that fails":      {func(f *fakeGitHub, _ *workflowRun) { f.noDownload = true }, "could not be downloaded"},
	} {
		f, p := testPublisher(t, encodedSamples(t, asWritten))
		published(t, p, testRun())
		run := testRun()
		c.edit(f, &run)
		wantNoResult(t, 1, name, published(t, p, run), c.reason)
		if comments := f.comments[5]; len(comments) != 1 || f.patched != 1 || strings.Contains(comments[0].Body, "pass") {
			t.Errorf("%s: %d updates, %+v", name, f.patched, comments)
		}
	}
}

func TestPublisherSaysWhenTheJudgeFails(t *testing.T) {
	_, p := testPublisher(t, encodedSamples(t, asWritten))
	path := benchstat
	benchstat = "/nonexistent/benchstat"
	defer func() { benchstat = path }()
	wantNoResult(t, 1, "a benchstat that does not run", published(t, p, testRun()), "could not be judged")
}

func TestPublisherWantsItsOwnSmallSet(t *testing.T) {
	for name, edit := range map[string]func(*Samples){
		"a case beside it": asWritten,
		"one made up": func(s *Samples) {
			s.Cases = []Case{{caseName: caseName{"x", "BenchmarkX"}, State: stateSameBinary, Selected: "affected"}}
		},
	} {
		_, p := testPublisher(t, encodedSamples(t, edit))
		p.small = append(p.small, caseName{"sadr", "BenchmarkLookup"})
		if body := published(t, p, testRun()); !strings.Contains(body, "### Benchmarks: incomplete") || !strings.Contains(body, "`sadr` `BenchmarkLookup` (missing)") {
			t.Errorf("%s: wrote\n%s", name, body)
		}
	}
}

func TestPublisherReadsOnlyFinishedPullRequestRunsOfTheWorkflow(t *testing.T) {
	_, p := testPublisher(t, encodedSamples(t, asWritten))
	for name, edit := range map[string]func(*workflowRun){
		"a push":                   func(r *workflowRun) { r.Event = "push" },
		"a skipped run":            func(r *workflowRun) { r.Conclusion = "skipped" },
		"a run nobody approved":    func(r *workflowRun) { r.Conclusion = "action_required" },
		"a branch no request has":  func(r *workflowRun) { r.HeadBranch = "x&head=example:feature&state=all#y" },
		"a fork that went":         func(r *workflowRun) { r.HeadRepository.FullName, r.HeadRepository.Owner.Login = "", "" },
		"another's commit, forked": func(r *workflowRun) { r.HeadRepository.FullName = "someone/ranet3" },
	} {
		run := testRun()
		edit(&run)
		if name == "a branch no request has" || name == "a fork that went" {
			if body, err := p.publish(run); body != "" {
				t.Errorf("%s: wrote %q, %v", name, body, err)
			}
			continue
		}
		if body := published(t, p, run); body != "" {
			t.Errorf("%s: wrote %q", name, body)
		}
	}
	for name, edit := range map[string]func(*workflowRun){
		"another workflow":   func(r *workflowRun) { r.Path = ".github/workflows/ci.yaml" },
		"another repository": func(r *workflowRun) { r.Repository.FullName = "example/other" },
		"a foreign page":     func(r *workflowRun) { r.HTMLURL = "https://example.org/x" },
		"no attempt":         func(r *workflowRun) { r.Attempt = 0 },
	} {
		run := testRun()
		edit(&run)
		if _, err := p.publish(run); err == nil {
			t.Errorf("%s was published", name)
		}
	}
}
