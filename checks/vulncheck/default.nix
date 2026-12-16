# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: FSL-1.1-ALv2

# the vet, staticcheck and tests of the advisory scan's and the tracking issue's tests, offline, with a stub scanner,
# a stub nix and a stub gh, each command on a line of its own so that a failing one fails the build
{
  gitMinimal,
  go,
  go-tools,
  jq,
  nushell,
  runCommand,
  writableTmpDirAsHomeHook,
}:

runCommand "ranet3-vulncheck"
  {
    nativeBuildInputs = [
      gitMinimal
      go
      go-tools
      jq
      nushell
      writableTmpDirAsHomeHook
    ];
  }
  ''
    mkdir -p checks .github/workflows
    cp ${../common.nu} checks/common.nu
    cp ${../vulncheck.nu} checks/vulncheck.nu
    cp -r ${./.} checks/vulncheck
    cp ${../../.github/workflows/vulncheck.yaml} .github/workflows/vulncheck.yaml
    chmod -R u+w checks .github
    cd checks/vulncheck
    export GOPROXY=off GOTOOLCHAIN=local
    go vet ./...
    staticcheck ./...
    go test -count=1 ./...
    touch "$out"
  ''
