# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: FSL-1.1-ALv2

{ inputs, ... }:

{
  config,
  lib,
  options,
  utils,
  ...
}:

let
  cfg = config.networking.ranet3;
  ranet3 = lib.getExe cfg.package;
  inherit (config.networking) firewall;
  # the daemon names its tun ranet3 unless link.tun says otherwise
  # ranet* also covers a ranet%d template and a ranet0 that a hand-written configFile names
  tunNames = [
    "ranet*"
  ]
  ++ lib.optional (generated && cfg.settings.link ? tun) cfg.settings.link.tun;
  # creating the tun, and the routes, rules and addresses cap.table owns.
  # cap.egress, the kill switch and the antispoof filter, whose entry chain is
  # there with or without overlay, additionally write their chains in one
  # nftables table, which is why the set is not narrower than this
  capabilities = [
    "CAP_NET_ADMIN"
  ]
  ++ lib.optional (generated && cfg.settings.link.port < 1024) "CAP_NET_BIND_SERVICE";
  inherit (import ../common/daemon.nix { inherit lib cfg options; })
    generated
    exitDefault
    exitRefused
    captureRefused
    exitOwnFlows
    etcName
    configPath
    controlSocket
    reload
    ;
in
{
  key = toString ./ranet3.nix;

  imports = [ (lib.modules.importApply ../common/options.nix { inherit inputs; }) ];

  config = lib.mkIf cfg.enable {
    assertions = [
      exitDefault
      exitRefused
      captureRefused
      {
        assertion = cfg.openFirewall -> generated;
        message = "networking.ranet3.openFirewall reads the port from settings, which a configFile set by hand replaces.";
      }
      {
        assertion = toString cfg.configFile != configPath;
        message = "networking.ranet3.configFile names ${configPath}, the path the module installs it at, so the link would point at itself.";
      }
      {
        assertion = controlSocket == "" -> config.systemd.services.ranet3.reloadTriggers == [ ];
        message = "networking.ranet3.extraArgs turns the control socket off, which ranet3 reload asks the daemon through, while a change to the config file still reloads the service.";
      }
    ];

    # the firewall's strict check looks the way back up with no protocol and no port, which the rules that carry an exit's own
    # connections select by, so it finds the uplink and drops the answer. The host may hold an exception, so this is no assertion.
    warnings =
      lib.optional
        (
          exitOwnFlows
          && firewall.enable
          && (firewall.checkReversePath == true || firewall.checkReversePath == "strict")
        )
        "networking.ranet3.settings gives cap.exit or a cap.segment steer entry with capture to a node that is an exit, and networking.firewall.checkReversePath is strict, which drops every answer to a connection this host opens over a path: set it to \"loose\", or accept what arrives on the tun in networking.firewall.extraReversePathFilterRules.";

    users.groups.${cfg.group} = { };

    environment.systemPackages = [ cfg.package ];

    networking.dhcpcd.denyInterfaces = tunNames;
    networking.networkmanager.unmanaged = map (name: "interface-name:${name}") tunNames;

    # networkd removes every policy rule it did not add, the reconciler's among them, whenever it configures a link, on a
    # resume and on its own restart, which nixpkgs' wg-quick module stops for its rules the same way
    systemd.network.config = lib.mkIf config.systemd.network.enable {
      networkConfig.ManageForeignRoutingPolicyRules = lib.mkDefault false;
    };

    networking.firewall.allowedUDPPorts = lib.mkIf cfg.openFirewall (
      [ cfg.settings.link.port ] ++ lib.optionals (cfg.settings.link.discover or false) [ 49472 ]
    );

    environment.etc.${etcName}.source = cfg.configFile;

    systemd.services.ranet3 = {
      description = "ranet3 mesh daemon";
      wantedBy = [ "multi-user.target" ];
      wants = [ "network-online.target" ];
      after = [ "network-online.target" ];
      reloadTriggers = [ cfg.configFile ];
      # one restart once a switch is done rather than a stop before it, so a
      # node switched over its own mesh is not cut off while the switch runs
      stopIfChanged = false;

      serviceConfig = {
        ExecStart = utils.escapeSystemdExecArgs (
          [
            ranet3
            "daemon"
            "--config"
            configPath
            "--log-level"
            cfg.logLevel
            "--state-dir"
            "/var/lib/ranet3"
          ]
          ++ cfg.extraArgs
        );
        # the trust document is rewritten every time a node joins the mesh,
        # and a restart to pick that up would drop every SA this node is
        # carrying. The socket verb rather than SIGHUP, so a reload the
        # daemon refuses fails here instead of only reaching the log
        ExecReload = utils.escapeSystemdExecArgs reload;
        Restart = "on-failure";
        # a delay of 5 seconds keeps a failing daemon under systemd's limit of 5 starts in 10 seconds
        RestartSec = "5s";
        # shutdown closes every session with a grace period and withdraws the
        # routes it installed, and a kill partway through leaves them behind.
        # A session whose Delete waits behind a lost request takes a stop or a
        # down, and no other close, up to 2 + 5 seconds, and a stop that had to
        # wait for a verb 2 alone. A dial it cancels takes up to 2 more. A
        # reload under way, or a confirmed one that resumes, adds 5 for each
        # request it still makes to the antispoof filter. The stop also waits
        # for the reconciler's pass under way and its last withdrawal, which
        # nothing bounds, and then for the exit's and the filter's, which wait
        # up to 10 for each answer of nftables. These can outlast the 30
        # seconds.
        TimeoutStopSec = "30s";
        # control.DefaultSocket is /var/run/ranet3/control.sock, which
        # linux resolves to /run, so this is the directory it is bound in
        RuntimeDirectory = "ranet3";
        RuntimeDirectoryMode = "0750";
        StateDirectory = "ranet3";
        StateDirectoryMode = "0700";
        Group = cfg.group;
        AmbientCapabilities = capabilities;
        CapabilityBoundingSet = capabilities;
      }
      // lib.optionalAttrs (cfg.logFile != null) {
        StandardOutput = "append:${cfg.logFile}";
        StandardError = "append:${cfg.logFile}";
      };
    };
  };
}
