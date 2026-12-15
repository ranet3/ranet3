// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"os"
	"syscall"
)

var stopSignals = []os.Signal{os.Interrupt, syscall.SIGTERM, syscall.SIGUSR2}

// defaultStateDir is where the daemon keeps what outlives it when --state-dir names none, the conventional place on linux for a service's state
const defaultStateDir = "/var/lib/ranet3"
