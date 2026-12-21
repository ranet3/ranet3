# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: FSL-1.1-ALv2

{ inputs, lib, ... }:

{
  flake.overlays.default =
    pkgsFinal: pkgsPrev:
    lib.importPackagesTree {
      dir = ../../pkgs;

      currentFinal = pkgsFinal;
      currentPrev = pkgsPrev;

      inheritedArgs = {
        inherit
          inputs
          lib
          pkgsFinal
          pkgsPrev
          ;
        # an argument, so the set's own go, which libcap and through it qemu and the test VMs build with, stays nixpkgs'
        go = pkgsFinal.go_latest;
      };
    }
    // {
      # nixpkgs builds with the release its go_latest names rather than with go_latest, so an overlay's never reaches it
      buildGoLatestModule = pkgsPrev.buildGoLatestModule.override {
        go = pkgsFinal.buildPackages.go_latest;
      };
    };
}
