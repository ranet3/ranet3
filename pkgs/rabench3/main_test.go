// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"fmt"
	"os"
	"os/exec"
	"testing"
)

// the tests take benchstat from PATH, where the package's check puts the pinned one
func TestMain(m *testing.M) {
	path, err := exec.LookPath("benchstat")
	if err != nil {
		fmt.Fprintln(os.Stderr, "the tests need the pinned benchstat on PATH:", err)
		os.Exit(1)
	}
	benchstat, benchstatVersion = path, "test"
	code := m.Run()
	if fixtureSets.root != "" {
		if err := os.RemoveAll(fixtureSets.root); err != nil {
			fmt.Fprintln(os.Stderr, err)
			code = 1
		}
	}
	os.Exit(code)
}
