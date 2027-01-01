# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: FSL-1.1-ALv2

{
  inputs,
  lib,
  pkgs,
  runCommand,
  stdenv,
  writeShellScript,
  writeShellScriptBin,
  writeText,
}:

let
  settings = {
    node = "example/gateway";
    auth = {
      keys = [ "/var/lib/ranet3/key.pem" ];
      trust = "/var/lib/ranet3/trust.json";
    };
    link = {
      port = 13000;
      endpoints = [
        {
          serial = "0";
          family = "ip4";
        }
      ];
    };
    dial.all = true;
  };

  # a launchd key nix-darwin declares, unset by default
  launchdKey =
    type:
    lib.mkOption {
      type = lib.types.nullOr type;
      default = null;
    };
  # the nix-darwin options the darwin module reads and writes, so the module is evaluated without nix-darwin. The job's
  # serviceConfig declares Label, which the module reads, and the keys the module sets, and no others, each with the type
  # nix-darwin ff0e21a4 declares in modules/launchd/launchd.nix, Label at line 11, UserName 39, GroupName 48, KeepAlive 166,
  # RunAtLoad 242, ExitTimeOut 294, StandardOutPath 389 and StandardErrorPath 397, and Label's default from
  # modules/launchd/default.nix:89
  darwinOptions = {
    options = {
      assertions = lib.mkOption {
        type = lib.types.listOf lib.types.attrs;
        default = [ ];
      };
      environment.etc = lib.mkOption {
        type = lib.types.attrsOf (
          lib.types.submodule { options.source = lib.mkOption { type = lib.types.path; }; }
        );
        default = { };
      };
      environment.systemPackages = lib.mkOption {
        type = lib.types.listOf lib.types.package;
        default = [ ];
      };
      launchd.daemons = lib.mkOption {
        type = lib.types.attrsOf (
          lib.types.submodule (
            { name, ... }:
            {
              options.script = lib.mkOption { type = lib.types.lines; };
              options.serviceConfig = lib.mkOption {
                type = lib.types.submodule {
                  options = {
                    Label = lib.mkOption {
                      type = lib.types.str;
                      default = "org.nixos.${name}";
                    };
                    UserName = launchdKey lib.types.str;
                    GroupName = launchdKey lib.types.str;
                    KeepAlive = launchdKey (
                      lib.types.either lib.types.bool (
                        lib.types.submodule {
                          options = lib.mapAttrs (_: launchdKey) {
                            SuccessfulExit = lib.types.bool;
                            NetworkState = lib.types.bool;
                            PathState = lib.types.attrsOf lib.types.bool;
                            OtherJobEnabled = lib.types.attrsOf lib.types.bool;
                            Crashed = lib.types.bool;
                            AfterInitialDemand = lib.types.bool;
                          };
                        }
                      )
                    );
                    RunAtLoad = launchdKey lib.types.bool;
                    ExitTimeOut = launchdKey lib.types.int;
                    StandardOutPath = launchdKey lib.types.path;
                    StandardErrorPath = launchdKey lib.types.path;
                  };
                };
                default = { };
              };
            }
          )
        );
        default = { };
      };
      system.activationScripts = lib.mkOption {
        type = lib.types.attrsOf (
          lib.types.submodule {
            options.text = lib.mkOption {
              type = lib.types.lines;
              default = "";
            };
          }
        );
        default = { };
      };
    };
    config._module.args.pkgs = pkgs;
  };
  # the daemon's reload, which records its call, refuses while RANET3_REFUSED is yes, and otherwise runs the file the
  # activation linked
  daemon = writeShellScriptBin "ranet3" ''
    echo "ranet3 $*" >> "$RANET3_ROOT/calls"
    [ "$RANET3_REFUSED" = no ] || exit 3
    readlink -e "$RANET3_ROOT/etc/ranet3/config.toml" > "$RANET3_ROOT/running"
  '';
  daemonNext = writeShellScriptBin "ranet3" ''
    exit 0
  '';
  firewallOld = darwin { networking.ranet3.openFirewall = true; };
  firewallNext = darwin {
    networking.ranet3.openFirewall = true;
    networking.ranet3.package = daemonNext;
  };
  firewallCtl = writeShellScriptBin "socketfilterfw" ''
    case "$1" in
      --listapps)
        if [ "''${RANET3_LIST_FAIL:-no}" = yes ]; then
          head -n 1 "$RANET3_ROOT/apps"
          exit 7
        fi
        if [ "''${RANET3_LIST_MALFORMED:-no}" = yes ]; then
          printf 'firewall entries unavailable\n'
          exit 0
        fi
        if [ "''${RANET3_LIST_INDENTED:-no}" = yes ]; then
          printf 'ALF: total number of apps = 0\n  bogus\n'
          exit 0
        fi
        if [ "''${RANET3_LIST_EMPTY:-no}" = yes ]; then
          printf 'ALF: total number of apps = 0\n\n'
          exit 0
        fi
        awk '{ apps[NR] = $0 } END {
          print "ALF: total number of apps = " NR
          for (i = 1; i <= NR; i++) {
            print i " : " apps[i]
            if (ENVIRON["RANET3_LIST_NO_STATUS"] != "yes")
              print "             (Allow incoming connections)"
          }
        }' "$RANET3_ROOT/apps"
        ;;
      --add)
        echo "$2" >> "$RANET3_ROOT/apps"
        echo "add $2" >> "$RANET3_ROOT/firewall-calls"
        ;;
      --unblockapp)
        echo "unblock $2" >> "$RANET3_ROOT/firewall-calls"
        ;;
      --remove)
        grep -Fxv "$2" "$RANET3_ROOT/apps" > "$RANET3_ROOT/remaining" || [ "$?" = 1 ]
        mv "$RANET3_ROOT/remaining" "$RANET3_ROOT/apps"
        echo "remove $2" >> "$RANET3_ROOT/firewall-calls"
        ;;
    esac
  '';
  firewallActivation =
    config:
    writeShellScript "activate-firewall" (
      lib.replaceStrings
        [
          "/usr/libexec/ApplicationFirewall/socketfilterfw"
          "/var/db/ranet3-firewall-apps.lock"
          "/var/db/ranet3-firewall-apps"
        ]
        [ (lib.getExe firewallCtl) ''"$RANET3_ROOT/lock"'' ''"$RANET3_ROOT/owned"'' ]
        config.system.activationScripts.extraActivation.text
    );
  foreignApp = "${builtins.storeDir}/00000000000000000000000000000000-other/bin/other";
  priorApp = "${builtins.storeDir}/11111111111111111111111111111111-ranet3/bin/ranet3";
  # launchd, which answers a print of the module's job in the system domain alone, the job loaded while RANET3_LOADED is
  # yes, and records any other question as unasked
  launchctl = writeShellScriptBin "launchctl" ''
    if [ "$*" != "print system/org.nixos.ranet3" ]; then
      echo "unasked launchctl $*" >> "$RANET3_ROOT/calls"
      exit 64
    fi
    [ "$RANET3_LOADED" = yes ]
  '';
  # a darwin host running the module beside the modules before it and extra after it
  darwinWith =
    before: extra:
    (lib.evalModules {
      modules = before ++ [
        inputs.self.darwinModules.ranet3
        darwinOptions
        {
          networking.ranet3 = {
            enable = true;
            package = lib.mkDefault daemon;
            inherit settings;
          };
        }
        extra
      ];
    }).config;
  darwin = darwinWith [ ];
  darwinDefault = darwin { };
  darwinMoved = darwin { networking.ranet3.extraArgs = [ "--control=/var/run/ranet3/moved.sock" ]; };
  darwinYaml = darwin {
    networking.ranet3.configFile = writeText "ranet3.yaml" "node: example/gateway\n";
  };
  # a tool that installs secrets at mkAfter in the step the reload runs in, as sops-nix does
  secrets = {
    system.activationScripts.postActivation.text = lib.mkAfter "secrets installed";
  };
  failed =
    config:
    lib.concatMapStringsSep "\n" (a: a.message) (lib.filter (a: !a.assertion) config.assertions);
  # the module's own among them, since a NixOS host of this check fails others, as for its file systems
  ownFailed =
    config:
    failed {
      assertions = lib.filter (
        a: !a.assertion && lib.hasPrefix "networking.ranet3" a.message
      ) config.assertions;
    };
  # the module's own warnings on a NixOS host whose firewall checks the reverse path so, with caps beside this node's
  strictWarned =
    check: caps: node:
    lib.concatStringsSep "\n" (
      lib.filter (lib.hasPrefix "networking.ranet3")
        (host false {
          imports = [ (exitNode caps node) ];
          networking.firewall.checkReversePath = check;
        }).warnings
    );
  ownFlows = (lib.last exitBlocks).cap;
  # a captured steer entry beside no cap.exit
  capturedFlows = (steers { } { to = "198.51.100.0/24"; }).networking.ranet3.settings.cap;
  # the daemon's refusal of a file that writes the kill switch and no exit
  noneNeedsDefault = builtins.head (
    builtins.head (
      goLines "internal/config/exit_file.go" "return errors\\.New\\(`(config: cap\\.exit fallback .*)`\\)"
    )
  );
  # text with each %s of it filled by the next of values
  filled =
    text: values:
    lib.concatStrings (lib.zipListsWith (a: b: a + b) (lib.splitString "%s" text) (values ++ [ "" ]));
  # the daemon's refusal of cap.exit on a node that is an exit for this reason, whose block holds what an exit is refused
  exitRefused =
    reason: what:
    filled
      (builtins.head (
        builtins.head (
          goLines "internal/config/exit_file.go" "return fmt\\.Errorf\\(`(config: this node is an exit .*)`, because, what\\)"
        )
      ))
      [
        reason
        what
      ];
  # its refusal on macOS of a block an exit takes on Linux
  macRefused =
    reason:
    filled (builtins.head (
      builtins.head (
        goLines "internal/client/config.go" "return fmt\\.Errorf\\(\"(config: this node is an exit .*)\", because\\)"
      )
    )) [ reason ];
  # the nodes and the blocks TestExitNodesLoadAsListed has the daemon load, each node with every block and without
  exitNodes = lib.importJSON ../../pkgs/ranet3/internal/config/testdata/exit-nodes.json;
  exitBlocks = lib.importJSON ../../pkgs/ranet3/internal/config/testdata/exit-blocks.json;
  exitNode = caps: node: {
    networking.ranet3.settings = {
      inherit (node) overlay;
      cap = node.cap // caps;
    };
  };
  withExit = exitNode { exit = { }; };
  # each node with the first block, and a leaf and an exit with each other one
  exitCases =
    map (node: {
      inherit node;
      block = lib.head exitBlocks;
    }) exitNodes
    ++ lib.concatMap (
      block:
      map (node: { inherit node block; }) [
        (lib.head exitNodes)
        anExit
      ]
    ) (lib.tail exitBlocks);
  # each of them that a module answers otherwise than the lists, which mark the exits the daemon alone refuses as left
  exitNodesWrong =
    mac: hostOf:
    lib.concatMapStrings (
      { node, block }:
      let
        got = ownFailed (hostOf (exitNode block.cap node));
        refusal =
          if block.refused != "" then
            exitRefused node.exit block.refused
          else if mac then
            macRefused node.exit
          else
            "";
        want = lib.optionalString (
          node.exit != "" && !(node.left or false) && refusal != ""
        ) "networking.ranet3.settings gives a file the daemon refuses: ${refusal}";
      in
      lib.optionalString (
        got != want
      ) "${node.name} with ${block.name} fails with '${got}', want '${want}'\n"
    ) exitCases
    + lib.concatMapStrings (
      node:
      let
        without = ownFailed (hostOf (exitNode { } node));
      in
      lib.optionalString (without != "") "${node.name} fails without cap.exit with '${without}'\n"
    ) exitNodes;
  anExit = lib.findFirst (node: node.exit != "" && !(node.left or false)) null exitNodes;
  exits = exit: { networking.ranet3.settings.cap = { inherit exit; }; };
  noneAlone = exits { fallback = "none"; };
  # each host whose file the daemon takes, or whose file the module cannot read
  exitsTaken = [
    (exits { })
    (exits { fallback = "uplink"; })
    (exits {
      default = "auto";
      fallback = "none";
    })
    {
      imports = [ noneAlone ];
      networking.ranet3.configFile = writeText "ranet3.toml" "node = \"example/gateway\"\n";
    }
    {
      imports = [ (withExit anExit) ];
      networking.ranet3.configFile = writeText "ranet3.toml" "node = \"example/gateway\"\n";
    }
    (exitNode { } anExit)
  ];
  # a node with caps and one captured steer entry
  steers = caps: entry: {
    networking.ranet3.settings.cap = caps // {
      segment.steer = [
        (
          entry
          // {
            via = [ "3fff:b:0:206::1" ];
            capture = true;
          }
        )
      ];
    };
  };
  # what a module says of a file the daemon refuses by the text pattern finds in file, with values in it
  refusedAs =
    file: pattern: values:
    "networking.ranet3.settings gives a file the daemon refuses: "
    + filled (builtins.head (builtins.head (goLines file "return fmt\\.Errorf\\(\"${pattern}"))) values;
  # each captured steer entry that a module answers otherwise than the daemon, as far as the file alone shows its answer
  capturedWrong =
    mac: hostOf:
    let
      from = "192.0.2.2/32";
      to = "198.51.100.0/24";
    in
    lib.concatMapStrings
      (
        {
          caps ? {
            table = { };
          },
          entry,
          want ? "",
        }:
        let
          got = ownFailed (hostOf (steers caps entry));
        in
        lib.optionalString (
          got != want
        ) "the entry ${builtins.toJSON entry} fails with '${got}', want '${want}'\n"
      )
      [
        { entry = { inherit to; }; }
        {
          entry = { inherit from to; };
          want = lib.optionalString mac (
            refusedAs "internal/kernel/captured_darwin.go"
              "(kernel: cap\\.segment steer from .*)\", entry\\.From, entry\\.To\\)"
              [
                from
                to
              ]
          );
        }
        {
          caps = {
            table = { };
            egress.advertise = [ "0.0.0.0/0" ];
          };
          entry = { inherit to; };
          want = lib.optionalString mac (
            refusedAs "internal/client/capture.go"
              "(config: this node is an exit .*)\", because, captured\\[0\\]\\.To\\)"
              [
                "cap.egress advertises 0.0.0.0/0"
                to
              ]
          );
        }
        {
          entry = { inherit from; };
          want =
            refusedAs "internal/config/config.go"
              "(config: cap\\.segment steer from %s has capture and no to,.*)\", from\\)"
              [ from ];
        }
        {
          caps = { };
          entry = { inherit to; };
          want =
            refusedAs "internal/config/config.go"
              "(config: cap\\.segment steer to %s has capture and cap\\.table is absent.*)\", to\\)"
              [ to ];
        }
      ];
  etcNames = config: lib.concatStringsSep " " (lib.attrNames config.environment.etc);
  # the module's steps of an activation of the system $1 in nix-darwin's order, with nix-darwin's etc and launchd steps
  # between them as nix-darwin runs them, and the files it installs under $RANET3_ROOT in place of /
  activation =
    config:
    let
      step =
        name:
        lib.replaceStrings [ " /Library/" ] [ " \"$RANET3_ROOT\"/Library/" ]
          (config.system.activationScripts.${name} or { text = ""; }).text;
    in
    writeShellScript "activate" ''
      set -e
      systemConfig=$1
      ${step "preActivation"}
      mkdir -p "$RANET3_ROOT/etc/ranet3" "$RANET3_ROOT/Library/LaunchDaemons"
      ln -sfn "$systemConfig/etc/ranet3/config.toml" "$RANET3_ROOT/etc/ranet3/config.toml"
      plist=Library/LaunchDaemons/org.nixos.ranet3.plist
      if ! cmp -s "$systemConfig/$plist" "$RANET3_ROOT/$plist"; then
        cp -f "$systemConfig/$plist" "$RANET3_ROOT/$plist"
        echo "launchd loads the job" >> "$RANET3_ROOT/calls"
        readlink -e "$RANET3_ROOT/etc/ranet3/config.toml" > "$RANET3_ROOT/running"
      fi
      ${step "postActivation"}
    '';

  # a NixOS host running the module, with networkd on or off and what extra sets
  host =
    networkd: extra:
    (inputs.nixpkgs.lib.nixosSystem {
      modules = [
        inputs.self.nixosModules.ranet3
        {
          nixpkgs.hostPlatform = stdenv.hostPlatform.system;
          system.stateVersion = lib.trivial.release;
          systemd.network.enable = networkd;
          networking.ranet3 = {
            enable = true;
            inherit settings;
          };
        }
        extra
      ];
    }).config;
  # the networkd settings for foreign rules and routes a host ends with, which the build compares
  foreign =
    config:
    builtins.toJSON (
      lib.filterAttrs (
        name: _: lib.hasPrefix "ManageForeign" name
      ) config.systemd.network.config.networkConfig
    );
  withNetworkd = host true { };
  discoveryPort = builtins.head (
    builtins.head (
      lib.filter (match: match != null) (
        map (line: builtins.match ".*DiscoveryPort[[:space:]]*=[[:space:]]*([0-9]+)" line) (
          lib.splitString "\n" (builtins.readFile ../../pkgs/ranet3/internal/lan/constants.go)
        )
      )
    )
  );
  # the lines of a Go file of the daemon that pattern matches whole, each the list of its groups
  goLines =
    file: pattern:
    lib.filter (match: match != null) (
      map (line: builtins.match "[[:space:]]*${pattern}" line) (
        lib.splitString "\n" (builtins.readFile (../../pkgs/ranet3 + "/${file}"))
      )
    );
  # the seconds of the first Go constant pattern matches, its group the count of time.Second it is, empty for one, and
  # the evaluation fails where no line matches
  goSeconds =
    file: pattern:
    let
      count = builtins.head (builtins.head (goLines file pattern));
    in
    if count == "" then 1 else lib.toInt count;
  clientConstants = "internal/client/constants.go";
  # the longest a shutdown waits on its sessions and egress, in seconds: the Delete's grace, the wait past it for a lost
  # request's next send, 4 s at most, and the margin for its answer, then egress's wait for the handshakes under way,
  # counted behind the closes though it begins beside them, which leaves the rest of the stop timeout to a verb under way,
  # a canceled dial, the loops and the routes
  stopWorst =
    goSeconds clientConstants "deleteGrace = ([0-9]*)[ *]*time\\.Second"
    + goSeconds clientConstants "deleteWaitCap = ([0-9]*)[ *]*time\\.Second \\+ deleteAnswerMargin"
    + goSeconds clientConstants "deleteAnswerMargin = ([0-9]*)[ *]*time\\.Second"
    + goSeconds "internal/egress/userspace/constants.go" "pendingHandshakeWait = ([0-9]*)[ *]*time\\.Second";
  firewall =
    discover:
    (host false {
      networking.ranet3.openFirewall = true;
      networking.ranet3.settings.link.discover = discover;
    }).networking.firewall.allowedUDPPorts;
in
runCommand "ranet3-modules"
  {
    nativeBuildInputs = [ launchctl ];
    darwinScript = darwinDefault.launchd.daemons.ranet3.script;
    firewallOldScript = firewallActivation firewallOld;
    firewallNextScript = firewallActivation firewallNext;
    firewallOldApp = lib.getExe daemon;
    firewallNextApp = lib.getExe daemonNext;
    inherit foreignApp priorApp;
    # the job's serviceConfig rendered with toPlist as nix-darwin's launchd module renders it (modules/launchd/default.nix:12),
    # which reads each value
    darwinPlist = lib.generators.toPlist {
      escape = true;
    } darwinDefault.launchd.daemons.ranet3.serviceConfig;
    darwinYamlScript = darwinYaml.launchd.daemons.ranet3.script;
    darwinEtc = etcNames darwinDefault;
    darwinYamlEtc = etcNames darwinYaml;
    darwinEtcSource = toString darwinDefault.environment.etc."ranet3/config.toml".source;
    darwinConfigFile = toString darwinDefault.networking.ranet3.configFile;
    darwinFailed = failed darwinDefault;
    inherit noneNeedsDefault;
    darwinNoneFailed = ownFailed (darwin noneAlone);
    darwinExitsFailed = lib.concatMapStrings (extra: ownFailed (darwin extra)) exitsTaken;
    darwinExitNodesWrong = exitNodesWrong true darwin;
    nixosExitNodesWrong = exitNodesWrong false (host false);
    darwinCapturedWrong = capturedWrong true darwin;
    nixosStrict = strictWarned "strict" ownFlows anExit;
    nixosStrictTrue = strictWarned true ownFlows anExit;
    nixosStrictCaptured = strictWarned "strict" capturedFlows anExit;
    nixosStrictSilent =
      strictWarned "loose" ownFlows anExit
      + strictWarned "strict" { } anExit
      + strictWarned "strict" ownFlows (lib.head exitNodes)
      + strictWarned "strict" capturedFlows (lib.head exitNodes);
    nixosNoneFailed = ownFailed (host false noneAlone);
    nixosExitsFailed = lib.concatMapStrings (extra: ownFailed (host false extra)) exitsTaken;
    nixosCapturedWrong = capturedWrong false (host false);
    darwinOffFailed = failed (darwin {
      networking.ranet3.extraArgs = [
        "--control"
        ""
      ];
    });
    darwinSelfFailed = failed (darwin {
      networking.ranet3.configFile = "/etc/ranet3/config.toml";
    });
    secretsAfter = (darwin secrets).system.activationScripts.postActivation.text;
    secretsFirst = (darwinWith [ secrets ] { }).system.activationScripts.postActivation.text;
    secretsImportedAfter =
      (darwin { imports = [ secrets ]; }).system.activationScripts.postActivation.text;
    networkdOn = foreign withNetworkd;
    networkdOverridden = foreign (
      host true {
        systemd.network.config.networkConfig.ManageForeignRoutingPolicyRules = true;
      }
    );
    networkdOff = foreign (host false { });
    networkdConf = withNetworkd.environment.etc."systemd/networkd.conf".text;
    nixosStop = builtins.head (
      builtins.match "([0-9]+)s" withNetworkd.systemd.services.ranet3.serviceConfig.TimeoutStopSec
    );
    darwinStop = darwinDefault.launchd.daemons.ranet3.serviceConfig.ExitTimeOut;
    inherit stopWorst;
    firewallOff = builtins.toJSON (firewall false);
    firewallOn = builtins.toJSON (firewall true);
    inherit discoveryPort;
    meta.platforms = lib.platforms.linux;
  }
  ''
    failed=0
    # same <case> <got> <want>
    same() {
      if [ "$2" != "$3" ]; then
        echo "$1 is '$2', want '$3'" >&2
        failed=1
      fi
    }
    # holds <case> <text> <part>
    holds() {
      if ! grep -q -F -e "$3" <<< "$2"; then
        echo "$1 reads '$2', want it to hold '$3'" >&2
        failed=1
      fi
    }
    # covers <case> <stop timeout> <worst>: a stop timeout longer than a shutdown's longest wait on its sessions and egress
    covers() {
      if [ "$2" -le "$3" ]; then
        echo "$1 is $2 s, want more than the $3 s a shutdown can wait on its sessions and egress" >&2
        failed=1
      fi
    }
    covers "the NixOS unit's TimeoutStopSec" "$nixosStop" "$stopWorst"
    covers "the darwin job's ExitTimeOut" "$darwinStop" "$stopWorst"
    holds "the darwin job's script" "$darwinScript" " daemon --config /etc/ranet3/config.toml "
    holds "the darwin job's script for a YAML file" "$darwinYamlScript" " daemon --config /etc/ranet3/config.yaml "
    holds "the darwin job's serviceConfig rendered as a plist" "$darwinPlist" "<string>org.nixos.ranet3</string>"
    same "the darwin etc entries" "$darwinEtc" "ranet3/config.toml"
    same "the darwin etc entries for a YAML file" "$darwinYamlEtc" "ranet3/config.yaml"
    same "the darwin etc entry's source" "$darwinEtcSource" "$darwinConfigFile"
    same "the darwin assertions that fail" "$darwinFailed" ""
    holds "the darwin assertions that fail with the kill switch and no exit" "$darwinNoneFailed" "$noneNeedsDefault"
    same "the darwin assertions that fail with a file the daemon takes or the module cannot read" "$darwinExitsFailed" ""
    same "the nodes the darwin assertions answer otherwise than the daemon's list" "$darwinExitNodesWrong" ""
    same "the captured entries the darwin assertions answer otherwise than the daemon" "$darwinCapturedWrong" ""
    same "the nodes the NixOS assertions answer otherwise than the daemon's list" "$nixosExitNodesWrong" ""
    holds "the NixOS warnings of an exit under a strict check" "$nixosStrict" "checkReversePath is strict"
    holds "the NixOS warnings of an exit under a check that is true" "$nixosStrictTrue" "checkReversePath is strict"
    holds "the NixOS warnings of an exit with a captured entry alone under a strict check" "$nixosStrictCaptured" "checkReversePath is strict"
    same "the NixOS warnings of an exit under a loose check, of one without cap.exit and of a leaf" "$nixosStrictSilent" ""
    holds "the NixOS assertions that fail with the kill switch and no exit" "$nixosNoneFailed" "$noneNeedsDefault"
    same "the NixOS assertions that fail with a file the daemon takes or the module cannot read" "$nixosExitsFailed" ""
    same "the captured entries the NixOS assertions answer otherwise than the daemon" "$nixosCapturedWrong" ""
    holds "the darwin assertions that fail with the socket off" "$darwinOffFailed" "turns the control socket off"
    holds "the darwin assertions that fail with the file at the link" "$darwinSelfFailed" "the link would point at itself"
    # last <case> <postActivation text>: the reload after the secrets
    last() {
      secrets=$(grep -n -x 'secrets installed' <<< "$2" | cut -d: -f1)
      step=$(grep -n 'ranet3-activation-reload reload ' <<< "$2" | cut -d: -f1)
      if [ -z "$secrets" ] || [ -z "$step" ] || [ "$step" -le "$secrets" ]; then
        echo "$1: the reload is line '$step' of postActivation and the secrets line '$secrets', want the reload after:" >&2
        echo "$2" >&2
        failed=1
      fi
    }
    last "the secrets module listed after" "$secretsAfter"
    last "the secrets module listed first" "$secretsFirst"
    last "the secrets module imported by a module listed after" "$secretsImportedAfter"

    for file in config-a config-b plist-a plist-b; do
      echo "$file" > "$file"
    done
    # system <dir> <config file> <plist file>: a system's links as nix-darwin builds them
    system() {
      mkdir -p "$1/etc/ranet3" "$1/Library/LaunchDaemons"
      ln -s "$PWD/$2" "$1/etc/ranet3/config.toml"
      ln -s "$PWD/$3" "$1/Library/LaunchDaemons/org.nixos.ranet3.plist"
    }
    system A config-a plist-a
    system B config-b plist-a
    system C config-b plist-b
    export RANET3_ROOT=$PWD/root
    # root <system or empty>: a host where that system's activation ran, its job running the file it linked
    root() {
      rm -rf root
      mkdir -p root/etc/ranet3 root/Library/LaunchDaemons
      touch root/calls root/running
      if [ -n "$1" ]; then
        ln -s "$PWD/$1/etc/ranet3/config.toml" root/etc/ranet3/config.toml
        cp "$1/Library/LaunchDaemons/org.nixos.ranet3.plist" root/Library/LaunchDaemons/
        readlink -e root/etc/ranet3/config.toml > root/running
      fi
    }
    # activate <case> <activation> <system> <loaded> <refused> <status> <reloads> <running>: an activation of the system on
    # the root, the job loaded or not and the daemon refusing a reload or not, against its status, the reloads the root has
    # seen and the file the daemon runs
    activate() {
      status=0
      RANET3_LOADED=$4 RANET3_REFUSED=$5 "$2" "$PWD/$3" || status=$?
      reloads=$(grep -c '^ranet3 reload' root/calls || true)
      unasked=$(grep -c '^unasked' root/calls || true)
      running=$(basename "$(cat root/running)")
      if [ "$status" != "$6" ] || [ "$reloads" != "$7" ] || [ "$running" != "$8" ] || [ "$unasked" != 0 ]; then
        echo "$1: the activation exited $status after $reloads reloads with the daemon running $running, want $6 after $7 running $8:" >&2
        cat root/calls >&2
        failed=1
      fi
    }
    root A
    activate "the files unchanged" ${activation darwinDefault} A yes no 0 1 config-a
    root A
    activate "the config changed with the job kept" ${activation darwinDefault} B yes no 0 1 config-b
    root A
    activate "a reload the daemon refuses" ${activation darwinDefault} B yes yes 3 1 config-a
    root A
    activate "the job not loaded" ${activation darwinDefault} B no no 0 0 config-a
    root A
    activate "the job's plist changed" ${activation darwinDefault} C yes no 0 0 config-b
    root ""
    activate "the job installed first" ${activation darwinDefault} B yes no 0 0 config-b
    root A
    activate "a refused reload" ${activation darwinDefault} B yes yes 3 1 config-a
    readlink -e root/etc/ranet3/config.toml > root/running
    same "the job restarted after a refused reload" "$(basename "$(cat root/running)")" config-b
    activate "the rollback after the refusal and the restart" ${activation darwinDefault} A yes no 0 2 config-a
    root A
    activate "the control socket moved" ${activation darwinMoved} B yes no 0 1 config-b
    holds "the reload with the control socket moved" "$(cat root/calls)" "ranet3 reload --control /var/run/ranet3/moved.sock"

    mkdir firewall-empty
    export RANET3_ROOT=$PWD/firewall-empty
    : > "$RANET3_ROOT/apps"
    RANET3_LIST_EMPTY=yes "$firewallOldScript"
    same "empty firewall listing allows activation" "$(cat "$RANET3_ROOT/apps")" "$firewallOldApp"
    same "empty firewall listing records custody" "$(cat "$RANET3_ROOT/owned")" "$firewallOldApp"

    mkdir firewall-root
    export RANET3_ROOT=$PWD/firewall-root
    printf '%s\n%s\n' "$foreignApp" "$priorApp" > "$RANET3_ROOT/apps"
    touch "$RANET3_ROOT/firewall-calls"
    printf '%s\n%s\n%s\n' "$foreignApp" "$priorApp" "$firewallOldApp" > "$RANET3_ROOT/apps"
    if "$firewallOldScript"; then
      echo "the pre-existing unowned firewall entry was adopted" >&2
      failed=1
    fi
    same "a pre-existing unowned entry has no writes" "$(cat "$RANET3_ROOT/firewall-calls")" ""
    printf '%s\n%s\n' "$foreignApp" "$priorApp" > "$RANET3_ROOT/apps"
    "$firewallOldScript"
    same "first firewall activation keeps the unrelated entries, including the unowned prior store path" "$(cat "$RANET3_ROOT/apps")" "$(printf '%s\n%s\n%s' "$foreignApp" "$priorApp" "$firewallOldApp")"
    same "first firewall custody" "$(cat "$RANET3_ROOT/owned")" "$firewallOldApp"
    "$firewallNextScript"
    same "next firewall activation replaces only its own entry, not the unowned prior store path" "$(cat "$RANET3_ROOT/apps")" "$(printf '%s\n%s\n%s' "$foreignApp" "$priorApp" "$firewallNextApp")"
    same "next firewall custody" "$(cat "$RANET3_ROOT/owned")" "$firewallNextApp"
    same "firewall removal targets" "$(grep '^remove ' "$RANET3_ROOT/firewall-calls")" "remove $firewallOldApp"
    cp "$RANET3_ROOT/firewall-calls" "$RANET3_ROOT/before-failure"
    if RANET3_LIST_FAIL=yes "$firewallOldScript"; then
      echo "the partial firewall listing let activation continue" >&2
      failed=1
    fi
    same "a partial firewall listing has no writes" "$(cat "$RANET3_ROOT/firewall-calls")" "$(cat "$RANET3_ROOT/before-failure")"
    same "a partial firewall listing keeps custody" "$(cat "$RANET3_ROOT/owned")" "$firewallNextApp"
    same "a partial firewall listing keeps all entries" "$(cat "$RANET3_ROOT/apps")" "$(printf '%s\n%s\n%s' "$foreignApp" "$priorApp" "$firewallNextApp")"

    if RANET3_LIST_MALFORMED=yes "$firewallOldScript"; then
      echo "the malformed successful firewall listing let activation continue" >&2
      failed=1
    fi
    same "a malformed successful listing has no writes" "$(cat "$RANET3_ROOT/firewall-calls")" "$(cat "$RANET3_ROOT/before-failure")"
    same "a malformed successful listing keeps custody" "$(cat "$RANET3_ROOT/owned")" "$firewallNextApp"
    same "a malformed successful listing keeps all entries" "$(cat "$RANET3_ROOT/apps")" "$(printf '%s\n%s\n%s' "$foreignApp" "$priorApp" "$firewallNextApp")"

    if RANET3_LIST_INDENTED=yes "$firewallOldScript"; then
      echo "the indented malformed firewall listing let activation continue" >&2
      failed=1
    fi
    same "an indented malformed listing has no writes" "$(cat "$RANET3_ROOT/firewall-calls")" "$(cat "$RANET3_ROOT/before-failure")"
    same "an indented malformed listing keeps custody" "$(cat "$RANET3_ROOT/owned")" "$firewallNextApp"
    same "an indented malformed listing keeps all entries" "$(cat "$RANET3_ROOT/apps")" "$(printf '%s\n%s\n%s' "$foreignApp" "$priorApp" "$firewallNextApp")"

    if RANET3_LIST_NO_STATUS=yes "$firewallOldScript"; then
      echo "the status-free firewall listing let activation continue" >&2
      failed=1
    fi
    same "a status-free listing has no writes" "$(cat "$RANET3_ROOT/firewall-calls")" "$(cat "$RANET3_ROOT/before-failure")"
    same "a status-free listing keeps custody" "$(cat "$RANET3_ROOT/owned")" "$firewallNextApp"
    same "a status-free listing keeps all entries" "$(cat "$RANET3_ROOT/apps")" "$(printf '%s\n%s\n%s' "$foreignApp" "$priorApp" "$firewallNextApp")"

    # networkd <case> <settings> <want>
    networkd() {
      if [ "$2" != "$3" ]; then
        echo "$1: networkd's foreign settings are $2, want $3" >&2
        failed=1
      fi
    }
    networkd "a host with networkd" "$networkdOn" '{"ManageForeignRoutingPolicyRules":false}'
    networkd "a host that sets the rules true" "$networkdOverridden" '{"ManageForeignRoutingPolicyRules":true}'
    networkd "a host without networkd" "$networkdOff" '{}'
    same "discovery firewall off" "$firewallOff" '[13000]'
    same "discovery firewall port" "$firewallOn" "[13000,$discoveryPort]"
    if ! grep -q -x 'ManageForeignRoutingPolicyRules=false' <<< "$networkdConf"; then
      echo "networkd.conf of a host with networkd reads:" >&2
      echo "$networkdConf" >&2
      failed=1
    fi
    [ "$failed" = 0 ]
    touch "$out"
  ''
