# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: FSL-1.1-ALv2

# the tests compile a module of their own into test binaries, so the check builds with the go its package does, and run
# them through the pinned benchstat on PATH
{
  lib,
  rabench3,
  go-tools,
  goperf,
  writableTmpDirAsHomeHook,
}:

lib.mkPackageCheck {
  package = rabench3;
  name = "test";
  tools = [
    go-tools
    goperf
    writableTmpDirAsHomeHook
  ];
  command = "go vet ./... && staticcheck ./... && go test -race ./...";
}
