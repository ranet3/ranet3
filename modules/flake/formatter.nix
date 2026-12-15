# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: FSL-1.1-ALv2

{
  perSystem =
    { lib, pkgs, ... }:
    {
      formatter = pkgs.writeShellScriptBin "formatter" ''
        set -eoux pipefail
        shopt -s globstar
        # staticcheck and templ fmt run the go on PATH
        export PATH="${lib.makeBinPath [ pkgs.go_latest ]}:$PATH"

        root="$(${lib.getExe pkgs.git} rev-parse --show-toplevel)"
        pushd "$root" > /dev/null

        # the notices command generates third_party.md, and deno drops --ignore when the glob shares its call with a file or directory
        ${lib.getExe pkgs.deno} fmt --ignore=pkgs/ranet3/internal/notices/third_party.md '**/*.md'
        ${lib.getExe pkgs.deno} fmt pkgs/ranet3/examples/*.json pkgs/raweb3
        ${lib.getExe pkgs.nixfmt-tree} .

        pushd pkgs/ranet3 > /dev/null
        ${lib.getExe pkgs.go_latest} fmt ./...
        ${lib.getExe pkgs.go_latest} vet ./...
        ${lib.getExe' pkgs.go-tools "staticcheck"} ./...
        ${lib.getExe' pkgs.gomod2nix "gomod2nix"}
        ${lib.getExe pkgs.go_latest} run ./internal/cmd/notices
        popd > /dev/null

        pushd pkgs/wireguard > /dev/null
        ${lib.getExe' pkgs.gomod2nix "gomod2nix"}
        popd > /dev/null

        pushd pkgs/rabench3 > /dev/null
        ${lib.getExe pkgs.go_latest} fmt ./...
        ${lib.getExe pkgs.go_latest} vet ./...
        ${lib.getExe' pkgs.go-tools "staticcheck"} ./...
        popd > /dev/null

        pushd pkgs/raweb3 > /dev/null
        ${lib.getExe pkgs.templ} fmt .
        ${lib.getExe pkgs.go_latest} fmt ./...
        ${lib.getExe' pkgs.gomod2nix "gomod2nix"}
        popd > /dev/null

        ${lib.getExe pkgs.taplo} format **/*.toml

        popd
      '';
    };
}
