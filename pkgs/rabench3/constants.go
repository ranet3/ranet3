// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import "time"

const (
	// samplesPerArm is how many samples each revision gives a case, run in alternation
	samplesPerArm = 10
	// sampleTime is the time the base's calibration run asks of a case, whose iteration count then holds for every sample of both revisions
	sampleTime = 200 * time.Millisecond
	// probeTimeout bounds one run of a package's binary over every case it is asked for, once each
	probeTimeout = 15 * time.Minute
	// sampleTimeout bounds one sample, the case's setup included
	sampleTimeout = 5 * time.Minute
	// outputDelay bounds the wait for a binary's output once it has ended or been stopped, which a process it started and
	// left running holds open
	outputDelay = 5 * time.Second
	// maxOutputBytes bounds what one run may print, and a run past it is refused
	maxOutputBytes = 16 << 20
	// failureLines and failureBytes bound the end of a failed run's output that its error quotes, so the log says why it failed
	failureLines = 12
	failureBytes = 4096

	// familyAlpha is the chance, over every case of one comparison, that a revision against itself reads as slower
	// each case is tested at familyAlpha divided by the cases compared
	familyAlpha = 0.05
	// minSlowdown is the least slowdown of a case's median time that is warned of. One revision's code laid out apart
	// moves some cases by about as much, so a warning near it may be the layout alone
	minSlowdown = 0.05
	// deltaRounding is far above the error a change's float64 arithmetic leaves, from benchstat's medians in seconds to
	// their ratio, and far below a digit the comment prints, so a change of exactly minSlowdown warns
	deltaRounding = 1e-12

	// binaryName is the file name of each package's test binary under the tests directory of a set
	binaryName  = "benchmarks.test"
	samplesFile = "samples.json"
	verdictFile = "verdict.json"
	summaryFile = "summary.md"
	// wireguardModule is the module ranet3 takes from the copy beside it, whose source a set holds under wireguardDir
	wireguardModule = "ranet3.com/pkgs/wireguard"
	wireguardDir    = "wireguard"

	// artifactPrefix and the attempt of the run are the name the workflow uploads samplesFile under, so a run attempted
	// again is never judged by the samples of an attempt before it
	artifactPrefix = "benchmark-samples-"
	// maxArtifactBytes bounds the archive the publisher downloads, and maxSamplesBytes the samples it reads out of it
	maxArtifactBytes = 8 << 20
	maxSamplesBytes  = 16 << 20
	maxCases         = 2000
	maxSamples       = 100
	maxNameBytes     = 256
	// maxUnits bounds the units of one sample
	maxUnits = 64
	// maxCommentBytes stays under the 65536 characters GitHub takes in a comment
	maxCommentBytes = 60000
	// the notice, row and package lists leave room for the counts, rules and link
	compactListBytes = maxCommentBytes / 5
	// commentsPerPage comments of the largest size, escaped, stay under the maxAnswerBytes the publisher reads of one answer
	commentsPerPage = 20
	maxAnswerBytes  = 16 << 20
	// commentMarker opens the one comment the publisher keeps on a pull request
	commentMarker = "<!-- ranet3 benchmark comparison -->"
	// workflowPath is the workflow whose runs the publisher reads
	workflowPath = ".github/workflows/benchmark.yaml"
	// botLogin is the author of the comments the workflow token writes
	botLogin = "github-actions[bot]"
	// apiTimeout bounds each request of the publisher to GitHub
	apiTimeout = 30 * time.Second
)
