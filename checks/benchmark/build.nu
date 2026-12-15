#!/usr/bin/env nu
# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: FSL-1.1-ALv2

# build.nu <base> <head>: the test binaries of both commits and the driver, as out-links base, head and driver in the
# current directory, the root of a checkout that holds both commits. Each comes from the cache where it is there.
#
# The base's binaries are built by the head's pkgs/ranet3-benchmarks from the base's ranet3, so both commits are built
# alike, and the derivation is the base's own wherever the file did not change. A build that fails ends the script with
# nix's own status, and its log goes out as nix writes it.
def main [base?: string, head?: string] {
  if ($base | is-empty) {
    error make {msg: 'base commit'}
  }
  if ($head | is-empty) {
    error make {msg: 'head commit'}
  }
  let repo = $"git+file://($env.PWD)"
  let system = 'x86_64-linux'
  ^nix build --print-build-logs --out-link head $"($repo)?rev=($head)#legacyPackages.($system).ranet3-benchmarks"
  let expr = $"
    let
      base = builtins.getFlake \"($repo)?rev=($base)\";
      head = builtins.getFlake \"($repo)?rev=($head)\";
    in
    base.inputs.nixpkgs.legacyPackages.($system).callPackage \(head + \"/pkgs/ranet3-benchmarks\"\) {
      inherit \(base.legacyPackages.($system)\) ranet3 wireguard;
    }
  "
  ^nix build --print-build-logs --out-link base --expr $expr
  ^nix build --print-build-logs --out-link driver $"($repo)?rev=($head)#legacyPackages.($system).rabench3"
}
