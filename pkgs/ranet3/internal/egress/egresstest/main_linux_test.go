// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package egresstest

import (
	"testing"

	"ranet3.com/pkgs/ranet3/internal/netnstest"
)

func TestMain(m *testing.M) { netnstest.Main(m) }
