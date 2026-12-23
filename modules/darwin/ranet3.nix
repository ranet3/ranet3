# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: FSL-1.1-ALv2

{ inputs, ... }:

{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.networking.ranet3;
  ranet3 = lib.getExe cfg.package;
  # without the lock of the firewall step, which a process it left behind would hold on
  socketfilterfw = "/usr/libexec/ApplicationFirewall/socketfilterfw 9>&-";
  inherit (import ../common/daemon.nix { inherit lib cfg; })
    etcName
    configPath
    controlSocket
    reload
    ;
  activationReload = pkgs.callPackage ../common/activation-reload.nix { };
  label = config.launchd.daemons.ranet3.serviceConfig.Label;
  # the name nix-darwin gives the job's plist
  plist = "${label}.plist";
in
{
  key = toString ./ranet3.nix;

  imports = [ (lib.modules.importApply ../common/options.nix { inherit inputs; }) ];

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = toString cfg.configFile != configPath;
        message = "networking.ranet3.configFile names ${configPath}, the path the module installs it at, so the link would point at itself.";
      }
      {
        assertion = controlSocket != "";
        message = "networking.ranet3.extraArgs turns the control socket off, which the activation's ranet3 reload asks the daemon through.";
      }
    ];

    environment.systemPackages = [ cfg.package ];

    environment.etc.${etcName}.source = cfg.configFile;

    launchd.daemons.ranet3 = {
      # creating a utun and writing the route table both need root, and the
      # group leaves the control socket usable without it. The daemon
      # creates /var/run/ranet3 itself, in that group and at a mode the
      # group can enter, which is why nothing here makes the directory.
      script = ''
        exec ${
          lib.escapeShellArgs (
            [
              ranet3
              "daemon"
              "--config"
              configPath
              "--log-level"
              cfg.logLevel
            ]
            ++ cfg.extraArgs
          )
        }
      '';
      serviceConfig = {
        RunAtLoad = true;
        KeepAlive = true;
        StandardOutPath = cfg.logFile;
        StandardErrorPath = cfg.logFile;
        GroupName = cfg.group;
        UserName = "root";
        # shutdown closes every session with a grace period and withdraws the
        # routes it installed. launchd sends SIGTERM and then SIGKILL after
        # this, so a machine that takes longer ends its sessions without
        # telling the peers, which time them out. A session whose Delete waits
        # behind a lost request takes a stop or a down, and no other close, up
        # to 2 + 5 seconds, and a stop that had to wait for a verb 2 alone. A
        # dial it cancels takes up to 2 more. A reload under way adds 5 for each
        # request it makes to the antispoof filter. The rest is the loops' and
        # the routes'.
        ExitTimeOut = 30;
      };
    };

    # The launchd step loads the job anew wherever its plist differs from the copy installed before, which it then replaces,
    # so the two are compared ahead of it. The reload below runs only where that step left the job as it was.
    system.activationScripts.preActivation.text = ''
      ranet3_job_kept=$(${lib.getExe activationReload} kept "$systemConfig"/${
        lib.escapeShellArgs [
          "Library/LaunchDaemons/${plist}"
          "/Library/LaunchDaemons/${plist}"
        ]
      })
    '';

    # Past mkAfter, so a key or trust document that a tool such as sops-nix or agenix installs in this step at mkAfter is
    # there before the reload. A reload the daemon refuses ends the activation before nix-darwin links /run/current-system.
    system.activationScripts.postActivation.text = lib.mkOrder 2000 ''
      ${lib.getExe activationReload} reload "$ranet3_job_kept" ${
        lib.escapeShellArgs ([ label ] ++ reload)
      }
    '';

    system.activationScripts.extraActivation.text = lib.mkIf cfg.openFirewall ''
      ranet3_record=/var/db/ranet3-firewall-apps
      ranet3_app=${lib.escapeShellArg ranet3}
      # the kernel ends the lock with the process that holds it, so a killed activation leaves the file and no lock. The
      # file is never removed, since 2 activations could then each lock a file of their own
      ranet3_lock=/var/db/ranet3-firewall.lock
      if ! (umask 077 && : >> "$ranet3_lock") || ! exec 9>> "$ranet3_lock"; then
        echo "ranet3: cannot open the firewall lock $ranet3_lock, remove what is there and activate again" >&2
        exit 1
      fi
      ranet3_status=0
      ${lib.getExe pkgs.flock} --nonblock 9 || ranet3_status=$?
      if [ "$ranet3_status" = 1 ]; then
        echo "ranet3: another activation holds the firewall lock $ranet3_lock, activate again once it has ended" >&2
        exit 1
      elif [ "$ranet3_status" != 0 ]; then
        echo "ranet3: could not take the firewall lock $ranet3_lock, flock ended with $ranet3_status" >&2
        exit 1
      fi
      if [ -e "$ranet3_record" ] || [ -L "$ranet3_record" ]; then
        if [ ! -f "$ranet3_record" ] || [ -L "$ranet3_record" ] || [ ! -O "$ranet3_record" ] || [ "$(stat -c '%a' "$ranet3_record" 2>/dev/null || stat -f '%Lp' "$ranet3_record")" != 600 ]; then
          echo "ranet3: firewall custody record is not a private regular root-owned file" >&2
          exit 1
        fi
        while IFS= read -r ranet3_entry || [ -n "$ranet3_entry" ]; do
          if ! printf '%s\n' "$ranet3_entry" | grep -Eq '^${builtins.storeDir}/[^/ ]+/bin/${baseNameOf ranet3}$'; then
            echo "ranet3: invalid firewall custody entry" >&2
            exit 1
          fi
        done < "$ranet3_record"
      fi
      if ! ranet3_listing=$(${socketfilterfw} --listapps); then
        echo "ranet3: could not list the firewall entries" >&2
        exit 1
      fi
      # native ALF grammar needs confirmation, while empty listings remain valid after trailing blank lines are stripped
      if ! printf '%s\n' "$ranet3_listing" | awk '
        /^ALF: total number of apps = [0-9]+$/ {
          if (NR != 1) exit 1
          seen = 1
          total = $NF
          next
        }
        /^[0-9]+ : \// {
          if (!seen || (listed && !status) || $1 != ++listed) exit 1
          status = 0
          next
        }
        /^[[:space:]]+\((Allow|Block) incoming connections\)$/ {
          if (!listed || status) exit 1
          status = 1
          next
        }
        { exit 1 }
        END { if (!seen || listed != total || (listed && !status)) exit 1 }
      '; then
        echo "ranet3: could not parse the firewall entries" >&2
        exit 1
      fi
      ranet3_entries=$(printf '%s\n' "$ranet3_listing" | sed -n 's|^[0-9][0-9]* : \(${builtins.storeDir}/[^/ ]*/bin/${baseNameOf ranet3}\)[[:space:]]*$|\1|p')
      # matched without a pipe, whose writer fails once grep leaves at the match, and the activation runs with pipefail
      if grep -Fxq "$ranet3_app" <<< "$ranet3_entries"; then
        if [ ! -f "$ranet3_record" ] || ! grep -Fxq "$ranet3_app" "$ranet3_record"; then
          echo "ranet3: the firewall entry already exists without custody" >&2
          exit 1
        fi
      else
        # recorded first, so an activation that ends between the two leaves no entry it would refuse as another's. The
        # umask ends with the subshell, since later steps make directories under /etc with the activation's own
        if ! grep -Fxqs "$ranet3_app" "$ranet3_record"; then
          (umask 077 && printf '%s\n' "$ranet3_app" >> "$ranet3_record") || exit 1
        fi
        ${socketfilterfw} --add "$ranet3_app" || exit 1
      fi
      ${socketfilterfw} --unblockapp "$ranet3_app" || exit 1
      while IFS= read -r ranet3_entry; do
        if [ "$ranet3_entry" != "$ranet3_app" ] && grep -Fxq "$ranet3_entry" <<< "$ranet3_entries"; then
          ${socketfilterfw} --remove "$ranet3_entry" || exit 1
        fi
      done < "$ranet3_record"
      ranet3_next=$(mktemp "''${ranet3_record}.XXXXXX") || exit 1
      printf '%s\n' "$ranet3_app" > "$ranet3_next" || exit 1
      mv -f "$ranet3_next" "$ranet3_record"
      # closed here, since a process a later step leaves behind would hold the lock on
      exec 9>&-
    '';
  };
}
