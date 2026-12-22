// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package userspace

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
)

// runGuestCheck runs before loopback setup in Main's fenced child. The command
// inherits the checked origin marker, but not its own command marker, so the
// test binary it starts runs in the namespace the command gives it without
// starting another check. The command leaves this one as it is, or Main fails.
func runGuestCheck() (int, bool) {
	command, present := os.LookupEnv("USERSPACE_EXIT_VM")
	if !present {
		return 0, false
	}
	if os.Getuid() != 0 {
		fmt.Fprintln(os.Stderr, "userspace exit vm command needs root inside the test fence")
		return 1, true
	}
	if err := os.Unsetenv("USERSPACE_EXIT_VM"); err != nil {
		fmt.Fprintf(os.Stderr, "clear userspace exit vm command: %v\n", err)
		return 1, true
	}
	var argv []string
	if err := json.Unmarshal([]byte(command), &argv); err != nil || len(argv) == 0 || argv[0] == "" {
		fmt.Fprintln(os.Stderr, "userspace exit vm command must be a nonempty argument list")
		return 1, true
	}
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		if exit, ok := err.(*exec.ExitError); ok && exit.Exited() {
			return exit.ExitCode(), true
		}
		fmt.Fprintf(os.Stderr, "userspace exit vm command: %v\n", err)
		return 1, true
	}
	return 0, true
}
