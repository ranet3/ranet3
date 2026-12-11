# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: FSL-1.1-ALv2

{ inputs, lib, ... }:

{
  perSystem =
    { pkgs, system, ... }:
    let
      # a revision in the daemon would make each check a new build at every commit, so the checks take one without it,
      # and a result holds at every commit that changes nothing its check builds
      ranet3 = pkgs.ranet3.override { revision = null; };
      self = inputs.self // {
        legacyPackages = inputs.self.legacyPackages // {
          ${system} = inputs.self.legacyPackages.${system} // {
            inherit ranet3;
          };
        };
        nixosModules = inputs.self.nixosModules // {
          ranet3 = {
            imports = [ inputs.self.nixosModules.ranet3 ];
            networking.ranet3.package = lib.mkDefault ranet3;
          };
        };
      };
      tree = lib.importPackagesTree {
        dir = ../../checks;
        currentFinal = pkgs;
        currentPrev = { };
        inheritedArgs = {
          inherit lib ranet3;
          inputs = inputs // {
            inherit self;
          };
          pkgsFinal = pkgs;
          checksFinal = tree;
          go = pkgs.go_latest;
        };
      };
      found = lib.localPackagesFrom {
        dir = ../../checks;
        scope = tree;
      };
    in
    {
      checks = lib.filterAttrs (_: lib.meta.availableOn pkgs.stdenv.hostPlatform) (
        lib.flattenAttrs (removeAttrs found [ "profile" ])
      );
      legacyPackages.profile = found.profile;
    };
}
