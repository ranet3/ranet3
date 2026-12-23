// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"time"

	"ranet3.com/pkgs/ranet3/control"
)

const (
	// defaultConfig is the file the daemon reads when --config names none, the conventional place for a host's own
	defaultConfig = "/etc/ranet3/config.toml"
	// defaultLogLevel is the daemon's --log-level when none is given, which says what changed without each packet
	defaultLogLevel = "info"
	// followFor is how long debug events -f follows by default, a look rather than a watch
	followFor = 30 * time.Second
	// waitTimeout is how long debug wait waits by default, as long as a session takes to come up on a slow link
	waitTimeout = 10 * time.Second
	// firstPassWait bounds the wait for the first pass before dialing with fallback = "none" or cap.table.sourced
	firstPassWait = control.PassWait
	// authPoll is how often the start looks again for a key or trust document it waits for
	authPoll = 250 * time.Millisecond
	// completionTimeout bounds a completion that asks the daemon, so a shell does not stall on one that is gone
	completionTimeout = time.Second
	// suggestionDistance is the most edits a mistyped command may be from a real one and still have it suggested, as cobra allows the root
	suggestionDistance = 2
	// waitTimedOut is debug wait's status when no event came within --timeout, as grep's when nothing matched
	waitTimedOut exitCode = 1
	// waitUnwatched is its status when it could not watch for the event or lost it, as grep's on an error
	waitUnwatched exitCode = 2
	// writeMissed is a write's status when its answer lists an entry it did not reach, as a rekey lists a session that did not rekey
	writeMissed exitCode = 1
	// journalRecordBytes is the size of a record in a publisher's journal, which holds a state byte, a big-endian height and a payload digest
	journalRecordBytes = 1 + 8 + 32
)

const signedOutputMode = 0600
