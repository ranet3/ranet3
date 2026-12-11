// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestCLIGrammarChild(t *testing.T) {
	encoded := os.Getenv("RANET3_TEST_CLI_ARGS")
	if encoded == "" {
		return
	}
	var args []string
	if err := json.Unmarshal([]byte(encoded), &args); err != nil {
		t.Fatal(err)
	}
	os.Args = append([]string{"ranet3"}, args...)
	main()
}

func cliGrammarProcess(t *testing.T, args ...string) (string, string, error) {
	t.Helper()
	encoded, err := json.Marshal(args)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestCLIGrammarChild$")
	cmd.Env = append(os.Environ(), "RANET3_TEST_CLI_ARGS="+string(encoded))
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err = cmd.Run()
	return stdout.String(), stderr.String(), err
}

func TestRootRejectsPositionalArguments(t *testing.T) {
	stdout, stderr, err := cliGrammarProcess(t, "--", "bogus")
	if err == nil || !strings.Contains(stderr, "bogus") || stdout != "" {
		t.Errorf("root printed stdout %q and stderr %q, exited with %v, want a usage refusal", stdout, stderr, err)
	}
}
