# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: FSL-1.1-ALv2

# the driver that compares the benchmarks of two revisions, with the benchstat of the locked nixpkgs built in
{
  lib,
  buildGoLatestModule,
  goperf,
}:

buildGoLatestModule {
  pname = "rabench3";
  version = "0-unstable";

  src =
    with lib.fileset;
    toSource {
      root = ./.;
      fileset = unions [
        (fileFilter (file: file.hasExt "go") ./.)
        ./go.mod
      ];
    };

  vendorHash = null;

  ldflags = [
    "-s"
    "-X main.benchstat=${lib.getExe' goperf "benchstat"}"
    "-X main.benchstatVersion=${goperf.version}"
  ];

  # the tests run as a flake check, never inside the package build
  doCheck = false;

  meta = {
    mainProgram = "rabench3";
    license = lib.licenses.fsl11Asl20;
  };
}
