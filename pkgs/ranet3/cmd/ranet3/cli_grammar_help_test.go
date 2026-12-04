// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"strings"
	"testing"
)

func TestHelpRejectsExtraWords(t *testing.T) {
	for _, args := range [][]string{
		{"help", "status", "bogus"},
		{"debug", "help", "bogus"},
	} {
		stdout, stderr, err := cliGrammarProcess(t, args...)
		if err == nil || !strings.Contains(stderr, "bogus") || stdout != "" {
			t.Errorf("%q printed stdout %q and stderr %q, exited with %v, want a usage refusal", args, stdout, stderr, err)
		}
	}
	stdout, stderr, err := cliGrammarProcess(t, "help", "debug", "wait")
	if err != nil || stderr != "" || !strings.Contains(stdout, "wait <kind>") {
		t.Errorf("nested help printed stdout %q and stderr %q, exited with %v", stdout, stderr, err)
	}
}
