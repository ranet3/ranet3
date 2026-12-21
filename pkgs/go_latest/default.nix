# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: FSL-1.1-ALv2

# the newest release of Go, which nixpkgs can carry later, built as nixpkgs builds its go_latest
{
  lib,
  pkgsPrev,
  buildPackages,
  fetchurl,
  writeShellApplication,
  coreutils,
  curl,
  git,
  gnused,
  jq,
  nix,
}:

let
  version = "1.27.5";
  hash = "sha256-cri6xmlmaxpycG8HA7q/iTbzFhg6/UzcR5rbKlmzR3k=";

  # each Go builds with one of the few minor releases before it, and nixpkgs' own bootstrap can be older than that
  goBootstrap = buildPackages.go;
in
pkgsPrev.go_latest.overrideAttrs (prev: {
  inherit version;

  src = fetchurl {
    url = "https://go.dev/dl/go${version}.src.tar.gz";
    inherit hash;
  };

  env = prev.env // {
    GOROOT_BOOTSTRAP = "${goBootstrap}/share/go";
  };
  disallowedReferences = [ goBootstrap ];

  passthru = prev.passthru // {
    inherit goBootstrap;
    updateScript = writeShellApplication {
      name = "go-latest-updater";
      text = lib.readFile ./update.sh;
      runtimeInputs = [
        coreutils
        curl
        git
        gnused
        jq
        nix
      ];
    };
  };
})
