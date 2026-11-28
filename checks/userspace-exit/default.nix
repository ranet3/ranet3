# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: FSL-1.1-ALv2

{
  coreutils,
  iproute2,
  nftables,
  python3,
  ranet3,
  testers,
  util-linux,
  writableTmpDirAsHomeHook,
  writeText,
}:

let
  tests = ranet3.overrideAttrs (prev: {
    pname = "ranet3-userspace-exit-tests";
    nativeBuildInputs = prev.nativeBuildInputs ++ [ writableTmpDirAsHomeHook ];
    buildPhase = ''
      go test -c -o userspace-tests ./internal/egress/userspace/
    '';
    installPhase = ''
      install -Dm755 userspace-tests "$out/bin/userspace-tests"
    '';
  });
  guest = writeText "userspace-exit-guest.py" (builtins.readFile ./guest.py);
in
testers.runNixOSTest {
  name = "ranet3-userspace-exit";
  meta.platforms = [ "x86_64-linux" ];
  globalTimeout = 1800;

  nodes.machine = {
    environment.systemPackages = [
      coreutils
      iproute2
      nftables
      python3
      util-linux
    ];
    # both families must fill their source shares without exhausting the process-wide flow budget
    virtualisation.memorySize = 12288;
    virtualisation.cores = 4;
    networking.useDHCP = false;
    boot.kernelModules = [
      "tun"
      "veth"
      "nf_tables"
      "nft_reject_inet"
      "nf_reject_ipv4"
      "nf_reject_ipv6"
    ];
  };

  testScript =
    builtins.readFile ../start-bound/start.py
    + ''
      guest = "${guest}"
      binary = "${tests}/bin/userspace-tests"
      source = "${ranet3.src}/internal/egress/userspace"
    ''
    + builtins.readFile ./test.py;
}
