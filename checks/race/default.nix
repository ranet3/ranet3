# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: FSL-1.1-ALv2

# The root tests under the race detector, as often as asked. The go-test check
# has the race detector and no privileges, so the root tests skip there, and the
# netlink check has the privileges and no race detector.
#
# A build of this check runs every suite once. Its driver runs outside of a
# build, so each start of it runs the tests, whatever a store or a cache holds:
#
#   nix build .#checks.x86_64-linux.race.driver -o driver
#   mkdir out
#   RACE_SUITE=exit RACE_COUNT=5 driver/bin/nixos-test-driver -o out
#
# race.here runs a suite as root on the machine itself, for one without /dev/kvm.
{
  lib,
  e2fsprogs,
  gnugrep,
  iproute2,
  kmod,
  nftables,
  procps,
  python3,
  ranet3,
  runCommand,
  stdenv,
  testers,
  util-linux,
  wireguard,
  writableTmpDirAsHomeHook,
  writeShellApplication,
}:

let
  # each test binary by its name, with the directory of the package it tests in its module
  binaries = {
    ranet3 = {
      client-tests = "internal/client";
      control-tests = "control";
      daemon-tests = "cmd/ranet3";
      egress-tests = "internal/egress/kernel";
      ike-tests = "ike";
      netlink-tests = "internal/kernel";
      netnstest-tests = "internal/netnstest";
      netstack-tests = "internal/netstack";
      nftables-tests = "internal/nftables";
      socket-tests = "internal/netlink";
      suite-tests = "internal/egress/egresstest";
      transport-tests = "transport";
      underlay-tests = "internal/underlay";
    };
    wireguard.tun-tests = "tun";
  };

  # the packages with root tests that no binary here is of, each with the reason. The plan fails on any other one
  excepted."internal/egress/userspace" =
    "the userspace-exit check runs a selection of its root tests, without the race detector";

  # every goroutine of a node of these opens sockets and tuns, so the whole process runs in a namespace of its own
  claims = "^TestNode(GoingDown|RestartedWhileDown)|^TestSession(MovedUnderTheFloorHandsItsFragmentingOver|LowersItsBudgetAtTheRefusalOfItsOwnData)|^TestDialerTheHostHasNoRouteForDialsAtOnceWhenWoken$";

  # the runs of each suite, a job each, in the order they run there. A run takes the tests its pattern matches, or those
  # of the files its globs name, or without either the tests of its binary no other run takes. A glob may name files that
  # only some branches have. unshare names the namespaces of its own the whole process runs in
  suites = {
    # the choice of an exit, the tun and a reload
    exit = [
      {
        binary = "client-tests";
        files = [
          "antispoof*"
          "border*"
          "carve*"
          "classes*"
          "egress*"
          "entry*"
          "exit*"
          "mesh_hold*"
          "reborder*"
          "reload*"
          "rules*"
          "sourced*"
          "startup*"
          "table_writer*"
          "tun_*"
          "updown*"
          "waiting_tun*"
        ];
      }
      { binary = "netstack-tests"; }
    ];
    kill-switch = [
      {
        binary = "client-tests";
        files = [ "killswitch*" ];
      }
    ];
    # discovery and direct sessions, with what they stand on
    direct = [
      {
        binary = "client-tests";
        files = [
          "dial*"
          "direct*"
          "discovery*"
          "loopback*"
          "session*"
          "transit*"
        ];
      }
      { binary = "transport-tests"; }
    ];
    client = [
      { binary = "client-tests"; }
      {
        binary = "client-tests";
        tests = claims;
        unshare = [ "-n" ];
      }
      # a resolver test binds its own resolv.conf over the machine's
      {
        binary = "client-tests";
        tests = "^TestEndpointQueryFollowsTheOverlayInForceAcrossReloads$";
        unshare = [ "-mn" ];
      }
    ];
    # the daemon as a process, its control socket, its key exchange and the sockets it opens
    daemon = [
      {
        binary = "daemon-tests";
        unshare = [ "-n" ];
      }
      { binary = "control-tests"; }
      { binary = "ike-tests"; }
      { binary = "socket-tests"; }
      { binary = "netnstest-tests"; }
      { binary = "underlay-tests"; }
      {
        binary = "underlay-tests";
        tests = "^TestResolver";
        unshare = [ "-mn" ];
      }
      {
        binary = "tun-tests";
        unshare = [ "-n" ];
      }
    ];
    kernel = [
      { binary = "netlink-tests"; }
      { binary = "nftables-tests"; }
    ];
    egress = [
      { binary = "egress-tests"; }
      { binary = "suite-tests"; }
    ];
  };

  # the tests that pass in no run, each with the reason, by binary. A skip of any other test fails its suite, and so does
  # a pass of one of these
  crash = "a lab's crash helper, which runs in the process its lab starts and kills, and skips anywhere else";
  root = "root reads and writes a directory whatever its mode, so what the test needs refused succeeds";
  named = {
    egress-tests.TestBorderCrashHelper = crash;
    client-tests = {
      TestEntryLabCrashHelper = crash;
      TestExitLabCrashHelper = crash;
      TestKillSwitchLabCrashHelper = crash;
      TestPQFloorRefusedUnderFIPSv1 = "it runs only under GOFIPS140=v1.0.0, a build this check does not use";
      TestRestartBeforeAPowerLossTakesNoSeqnoBack = root;
      TestSaveFailsWhereTheStateDirectoryWillNotSync = root;
      TestStartThatCannotSaveStaysAtTheLimitTheFileHolds = root;
      TestUpDownViewDoesNotTreatAnUnreadableFlagAsAbsent = root;
    };
    control-tests = {
      TestExitCommandsNeedTheSocketsModeAndNothingElse = "root opens a socket whatever its mode, so the connection the test needs refused succeeds";
      TestListenGivesSocketAndDirectoriesTheEffectiveGroup = "it needs a group besides the effective one, and the VM's root is in none. Where the root of a machine is in one, race.here fails over its pass";
    };
  };

  # a root test that would load a module skips where it is not loaded
  modules = [
    "tun"
    "veth"
    "bridge"
    "ip_gre"
    "wireguard"
    "nf_flow_table_inet"
    "nft_connlimit"
    "nf_conntrack_netlink"
  ];

  # the binaries of a module, each built with the race detector or the build fails, by their name
  build =
    package: pname: directories:
    let
      built = package.overrideAttrs (prev: {
        inherit pname;
        nativeBuildInputs = prev.nativeBuildInputs ++ [ writableTmpDirAsHomeHook ];
        buildPhase = ''
          runHook preBuild
          go build -o test2json cmd/test2json
        ''
        + lib.concatMapAttrsStringSep "\n" (name: directory: ''
          go test -race -c -o ${name} ./${directory}/
          go version -m ${name} | grep -E '[[:space:]]-race=true$'
        '') directories
        + "runHook postBuild";
        installPhase = ''
          install -Dm755 -t "$out/bin" test2json ${lib.escapeShellArgs (lib.attrNames directories)}
        '';
      });
    in
    {
      tools = "${built}/bin";
      binaries = lib.mapAttrs (name: directory: {
        path = "${built}/bin/${name}";
        directory = "${package.src}/${directory}";
        package = directory;
      }) directories;
    };
  own = build ranet3 "ranet3-race-tests" binaries.ranet3;
  library = "libhegel-${ranet3.GOOS}-${ranet3.GOARCH}${stdenv.hostPlatform.extensions.sharedLibrary}";
  hegel = runCommand "ranet3-race-libhegel" { } ''
    install -Dm755 -t "$out" ${ranet3.vendorEnv}/hegel.dev/go/hegel/internal/libhegel/libs/${library}
  '';

  # what every run reads, so none starts where the table does not hold
  plan =
    runCommand "ranet3-race-plan"
      {
        nativeBuildInputs = [ python3 ];
        table = builtins.toJSON {
          inherit
            excepted
            modules
            named
            suites
            ;
          inherit (own) tools;
          # where the plan looks for packages with root tests
          sources = [
            "${ranet3.src}"
            "${wireguard.src}"
          ];
          binaries =
            lib.attrsets.unionOfDisjoint own.binaries
              (build wireguard "wireguard-race-tests" binaries.wireguard).binaries;
          environment.HEGEL_LIBHEGEL_PATH = "${hegel}/${library}";
          # of one run of a binary, in minutes. The longest takes 16, so in 5 passes one run a pass may hang beside it, and
          # all of them still end before race.yaml's limit
          timeout = 35;
        };
        passAsFile = [ "table" ];
      }
      ''
        python3 ${./run.py} plan "$tablePath" ${../../.github/workflows/race.yaml} "$out"
      '';
in
testers.runNixOSTest {
  name = "ranet3-race";
  # the runners of the other systems have no KVM
  meta.platforms = [ "x86_64-linux" ];
  # below the 6 hours GitHub gives a job
  globalTimeout = 20400;

  passthru = {
    inherit plan;
    here = writeShellApplication {
      name = "ranet3-race-here";
      runtimeInputs = [
        e2fsprogs
        gnugrep
        iproute2
        kmod
        nftables
        procps
        python3
        util-linux
      ];
      # the modules and the setting stay after it, so this is for a machine that goes away
      text = ''
        modprobe -a ${lib.escapeShellArgs modules}
        sysctl -w net.core.fb_tunnels_only_for_init_net=2
        exec python3 ${./run.py} run ${plan} "$@"
      '';
    };
  };

  nodes.machine = {
    environment.systemPackages = [
      e2fsprogs
      iproute2
      nftables
      python3
    ];
    # a runner of 16 GiB and 4 CPUs carries both. One process runs a whole suite, and the race detector keeps several
    # times what the tests hold
    virtualisation.memorySize = 12288;
    virtualisation.cores = 4;
    virtualisation.diskSize = 8192;
    # nothing but the tests writes the machine's links and routes, and no name it looks up waits for a nameserver
    networking.useDHCP = false;
    boot.kernelModules = modules;
    # ip_gre adds its fallback devices to every namespace otherwise, where the labs read each link
    boot.kernel.sysctl."net.core.fb_tunnels_only_for_init_net" = 2;
    # a run that takes all memory ends as a failed run with its events, where a panic would take them along, and so would
    # the end of the driver's shell, whose unit systemd stops with the process the kernel kills in it
    boot.kernel.sysctl."vm.panic_on_oom" = 0;
    systemd.services.backdoor.serviceConfig.OOMPolicy = "continue";
  };

  testScript =
    builtins.readFile ../start-bound/start.py
    + ''
      plan = "${plan}"
      run = "${./run.py}"
    ''
    + builtins.readFile ./test.py;
}
