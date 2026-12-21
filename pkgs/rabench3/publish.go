// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// publisher writes the comparison of a finished run on the pull request it belongs to
// it runs none of the pull request's code and takes the run's artifact as outside data: the samples are decoded strictly and judged again,
// the revisions are checked against the pull request as GitHub holds it just before the comment is written, and only text it renders is written
type publisher struct {
	api, repo, token string
	client           *http.Client
	log              io.Writer
	// small are the cases every comparison holds
	small []caseName
}

// workflowRun is the part of a workflow_run event the publisher reads
type workflowRun struct {
	ID             int64  `json:"id"`
	Attempt        int    `json:"run_attempt"`
	Event          string `json:"event"`
	Path           string `json:"path"`
	HeadSHA        string `json:"head_sha"`
	HeadBranch     string `json:"head_branch"`
	Conclusion     string `json:"conclusion"`
	HTMLURL        string `json:"html_url"`
	HeadRepository struct {
		FullName string `json:"full_name"`
		Owner    struct {
			Login string `json:"login"`
		} `json:"owner"`
	} `json:"head_repository"`
	Repository struct {
		FullName string `json:"full_name"`
	} `json:"repository"`
}

type pullRequest struct {
	Number int    `json:"number"`
	State  string `json:"state"`
	Head   struct {
		SHA  string `json:"sha"`
		Repo struct {
			FullName string `json:"full_name"`
		} `json:"repo"`
	} `json:"head"`
	Base struct {
		Ref string `json:"ref"`
	} `json:"base"`
}

// publish writes the comparison of run on each open pull request whose head it ran, and returns the text it wrote, empty for none
// the workflow runs the publishers of one head branch one at a time, in the order they were queued, which need not be the
// order their runs ended
func (p *publisher) publish(run workflowRun) (string, error) {
	switch {
	case run.Repository.FullName != p.repo:
		return "", fmt.Errorf("the run is of %q, not of %q", run.Repository.FullName, p.repo)
	case run.Path != workflowPath:
		return "", fmt.Errorf("the run is of %q, not of %s", run.Path, workflowPath)
	case run.Event != "pull_request":
		fmt.Fprintf(p.log, "the run was started by %q, which has no pull request\n", run.Event)
		return "", nil
	case run.Conclusion == "skipped" || run.Conclusion == "action_required":
		fmt.Fprintf(p.log, "the run ended %s, so it ran nothing\n", run.Conclusion)
		return "", nil
	case run.Attempt < 1:
		return "", fmt.Errorf("the run's attempt is %d", run.Attempt)
	case !commitText.MatchString(run.HeadSHA):
		return "", fmt.Errorf("the run's head %q is not 40 hexadecimal digits", run.HeadSHA)
	case !strings.HasPrefix(run.HTMLURL, "https://github.com/"+p.repo+"/actions/runs/"):
		return "", fmt.Errorf("the run's page %q is not one of %s", run.HTMLURL, p.repo)
	}
	prs, err := p.pullRequests(run)
	if err != nil {
		return "", err
	}
	if len(prs) == 0 {
		fmt.Fprintf(p.log, "no open pull request has the head %s\n", run.HeadSHA)
		return "", nil
	}
	body, samples, why := "", (*Samples)(nil), "it was canceled or ran past its time limit"
	if run.Conclusion != "cancelled" {
		samples, body, why = p.comparison(run)
	}
	if why != "" {
		// a run without a result says nothing of whose it was, so where more than one pull request has its head it writes on
		// none, rather than over the result of one whose own run went well
		if len(prs) > 1 {
			fmt.Fprintf(p.log, "the run has no result, and %d open pull requests have its head, so none is written\n", len(prs))
			return "", nil
		}
		body = renderNoResult(run.HeadSHA, why, run.HTMLURL, run.Attempt)
	}
	// an attempt of the run after this one writes its own result, which this one's must not replace
	var current struct {
		Attempt int `json:"run_attempt"`
	}
	if err := p.get(fmt.Sprintf("/repos/%s/actions/runs/%d", p.repo, run.ID), &current); err != nil {
		return "", err
	}
	if current.Attempt > run.Attempt {
		fmt.Fprintf(p.log, "the run is at its attempt %d now, past this one's %d, so the result is dropped\n", current.Attempt, run.Attempt)
		return "", nil
	}
	written := ""
	for _, pr := range prs {
		// the pull request as it stands now, so a result of a head it no longer has is dropped
		var now pullRequest
		if err := p.get(fmt.Sprintf("/repos/%s/pulls/%d", p.repo, pr.Number), &now); err != nil {
			return "", err
		}
		if now.State != "open" || now.Head.SHA != run.HeadSHA {
			fmt.Fprintf(p.log, "pull request %d is %s at %s now, not at the run's head, so the result is dropped\n", pr.Number, now.State, now.Head.SHA)
			continue
		}
		text := body
		if why == "" {
			base, err := p.mergeBase(now.Base.Ref, now.Head.SHA)
			if err != nil {
				return "", err
			}
			if base != samples.Base.Commit {
				fmt.Fprintf(p.log, "pull request %d is based on %s now, the samples on %s\n", pr.Number, base, samples.Base.Commit)
				// the samples belong to another pull request of the same head, whose own run writes on this one
				if len(prs) > 1 {
					continue
				}
				text = renderNoResult(run.HeadSHA, "its samples have another base than the pull request", run.HTMLURL, run.Attempt)
			}
		}
		if err := p.upsert(pr.Number, commentMarker+"\n"+text); err != nil {
			return "", err
		}
		fmt.Fprintf(p.log, "wrote the comparison on pull request %d\n", pr.Number)
		written = text
	}
	return written, nil
}

// comparison is the run's samples and their comparison, judged here, or why the run has none
func (p *publisher) comparison(run workflowRun) (*Samples, string, string) {
	text, why := p.artifact(run)
	if why != "" {
		return nil, "", why
	}
	samples, err := decodeSamples(text)
	if err != nil {
		fmt.Fprintf(p.log, "the samples were refused: %v\n", err)
		return nil, "", "its samples were refused"
	}
	if samples.Head.Commit != run.HeadSHA {
		return nil, "", "its samples name another head"
	}
	verdict, err := judge(context.Background(), samples)
	if err != nil {
		fmt.Fprintf(p.log, "the samples could not be judged: %v\n", err)
		return nil, "", "its samples could not be judged"
	}
	if run.Conclusion != "success" && exitCode(verdict.Verdict) == 0 {
		return nil, "", "it did not succeed, and its samples do not say why"
	}
	verdict.require(p.small)
	for _, compact := range []bool{false, true} {
		if body := render(samples, verdict, run.HTMLURL, run.Attempt, compact); len(body) <= maxCommentBytes {
			return samples, body, ""
		}
	}
	return nil, "", "its comparison is too long for a comment, and the run's summary holds it"
}

// pullRequests are the open pull requests whose head is the run's
// the event names no pull request for a run of a fork's branch, so they are found by the head branch and checked by the commit
func (p *publisher) pullRequests(run workflowRun) ([]pullRequest, error) {
	var prs []pullRequest
	query := url.Values{"state": {"open"}, "head": {run.HeadRepository.Owner.Login + ":" + run.HeadBranch}, "per_page": {"100"}}
	if err := p.get("/repos/"+p.repo+"/pulls?"+query.Encode(), &prs); err != nil {
		return nil, err
	}
	var out []pullRequest
	for _, pr := range prs {
		if pr.Head.SHA == run.HeadSHA && pr.Head.Repo.FullName == run.HeadRepository.FullName {
			out = append(out, pr)
		}
	}
	return out, nil
}

// artifact is the samples file of the artifact the run's attempt uploaded, or why there is none
func (p *publisher) artifact(run workflowRun) ([]byte, string) {
	var list struct {
		Artifacts []struct {
			ID          int64  `json:"id"`
			Name        string `json:"name"`
			Size        int64  `json:"size_in_bytes"`
			Expired     bool   `json:"expired"`
			WorkflowRun struct {
				ID int64 `json:"id"`
			} `json:"workflow_run"`
		} `json:"artifacts"`
	}
	name := artifactPrefix + strconv.Itoa(run.Attempt)
	query := url.Values{"name": {name}, "per_page": {"100"}}
	if err := p.get(fmt.Sprintf("/repos/%s/actions/runs/%d/artifacts?%s", p.repo, run.ID, query.Encode()), &list); err != nil {
		fmt.Fprintf(p.log, "the artifacts could not be listed: %v\n", err)
		return nil, "its artifacts could not be listed"
	}
	var id int64
	for _, a := range list.Artifacts {
		if a.Name != name || a.WorkflowRun.ID != run.ID || a.Expired {
			continue
		}
		if a.Size > maxArtifactBytes {
			return nil, fmt.Sprintf("its artifact holds %d bytes, more than %d", a.Size, maxArtifactBytes)
		}
		id = a.ID
	}
	switch {
	case id == 0 && run.Conclusion == "success":
		return nil, "it uploaded no samples"
	case id == 0:
		return nil, "it failed and left no samples"
	}
	archive, err := p.request(http.MethodGet, fmt.Sprintf("/repos/%s/actions/artifacts/%d/zip", p.repo, id), nil, maxArtifactBytes)
	if err != nil {
		fmt.Fprintf(p.log, "the artifact could not be downloaded: %v\n", err)
		return nil, "its artifact could not be downloaded"
	}
	reader, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		return nil, "its artifact is no zip archive"
	}
	for _, f := range reader.File {
		if f.Name != samplesFile {
			continue
		}
		if f.UncompressedSize64 > maxSamplesBytes {
			return nil, fmt.Sprintf("its samples hold %d bytes, more than %d", f.UncompressedSize64, maxSamplesBytes)
		}
		rc, err := f.Open()
		if err != nil {
			return nil, "its samples cannot be read"
		}
		defer rc.Close()
		text, err := io.ReadAll(io.LimitReader(rc, maxSamplesBytes+1))
		if err != nil || len(text) > maxSamplesBytes {
			return nil, "its samples cannot be read"
		}
		return text, ""
	}
	return nil, "its artifact holds no " + samplesFile
}

// mergeBase is the commit the pull request's head branches from its base branch at, as GitHub finds it now
func (p *publisher) mergeBase(baseRef, head string) (string, error) {
	var compare struct {
		MergeBase struct {
			SHA string `json:"sha"`
		} `json:"merge_base_commit"`
	}
	ref := strings.ReplaceAll(url.PathEscape(baseRef), "%2F", "/")
	if err := p.get(fmt.Sprintf("/repos/%s/compare/%s...%s", p.repo, ref, head), &compare); err != nil {
		return "", err
	}
	if !commitText.MatchString(compare.MergeBase.SHA) {
		return "", fmt.Errorf("GitHub named the merge base %q", compare.MergeBase.SHA)
	}
	return compare.MergeBase.SHA, nil
}

// upsert writes body over the publisher's comment on the pull request, or adds the comment where there is none
// only a comment of the workflow's own token that opens with the marker is taken, so another's comment that copies the marker is left alone
func (p *publisher) upsert(number int, body string) error {
	payload, err := json.Marshal(map[string]string{"body": body})
	if err != nil {
		return err
	}
	for page := 1; ; page++ {
		var comments []struct {
			ID   int64  `json:"id"`
			Body string `json:"body"`
			User struct {
				Login string `json:"login"`
			} `json:"user"`
		}
		if err := p.get(fmt.Sprintf("/repos/%s/issues/%d/comments?per_page=%d&page=%d", p.repo, number, commentsPerPage, page), &comments); err != nil {
			return err
		}
		for _, c := range comments {
			if c.User.Login == botLogin && strings.HasPrefix(c.Body, commentMarker) {
				_, err := p.request(http.MethodPatch, fmt.Sprintf("/repos/%s/issues/comments/%d", p.repo, c.ID), payload, 1<<20)
				return err
			}
		}
		if len(comments) < commentsPerPage {
			break
		}
	}
	_, err = p.request(http.MethodPost, fmt.Sprintf("/repos/%s/issues/%d/comments", p.repo, number), payload, 1<<20)
	return err
}

func (p *publisher) get(path string, into any) error {
	text, err := p.request(http.MethodGet, path, nil, maxAnswerBytes)
	if err != nil {
		return err
	}
	return json.Unmarshal(text, into)
}

// request sends one request to the API and returns the body of a 2xx answer of at most limit bytes
// the client follows a redirect, and drops the token on one to another host, as the artifact's download is
func (p *publisher) request(method, path string, body []byte, limit int64) ([]byte, error) {
	req, err := http.NewRequest(method, p.api+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Authorization", "Bearer "+p.token)
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "ranet3-benchmark")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	text, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(text)) > limit {
		return nil, fmt.Errorf("%s %s: the answer holds more than %d bytes", method, path, limit)
	}
	if resp.StatusCode/100 != 2 {
		return nil, errors.New(method + " " + path + ": " + resp.Status)
	}
	return text, nil
}
