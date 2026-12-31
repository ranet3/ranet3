# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: FSL-1.1-ALv2

# what both modules derive from networking.ranet3 for the daemon's command lines
{
  lib,
  cfg,
  options,
  # whether the module's daemon runs on macOS, where an exit takes no cap.exit
  darwin ? false,
}:

let
  configExtension = lib.last (
    lib.splitString "." (baseNameOf (builtins.unsafeDiscardStringContext (toString cfg.configFile)))
  );
  # every --control extraArgs hands the daemon, in either spelling the flag parser reads
  controlArgs =
    args:
    if args == [ ] then
      [ ]
    else if lib.head args == "--control" && lib.tail args != [ ] then
      [ (lib.elemAt args 1) ] ++ controlArgs (lib.drop 2 args)
    else if lib.hasPrefix "--control=" (lib.head args) then
      [ (lib.removePrefix "--control=" (lib.head args)) ] ++ controlArgs (lib.tail args)
    else
      controlArgs (lib.tail args);
  sockets = controlArgs cfg.extraArgs;
  exitReason = import ./exit-reason.nix { inherit lib; } cfg.settings;
  cap = cfg.settings.cap or { };
  # what the daemon refuses the cap.exit of an exit for, in its words and order, and empty for a block it takes on Linux
  exitBlock =
    let
      exit = cap.exit or { };
      fallback = exit.fallback or null;
    in
    if fallback == null then
      "cap.exit writes no fallback"
    else if fallback != "uplink" then
      "cap.exit writes fallback = \"${fallback}\""
    else if exit.default or null == "auto" then
      "cap.exit writes default = \"auto\""
    else if exit.forward or [ ] != [ ] then
      "cap.exit writes forward"
    else if exit.inbound or [ ] != [ ] then
      "cap.exit writes inbound"
    else if exit.lan or [ ] != [ ] then
      "cap.exit writes lan"
    else if cap.table.sourced or null != null then
      "cap.table.sourced is written"
    else
      "";
in
rec {
  # whether the daemon runs the file rendered from settings, the one case in
  # which a module can read what the file holds. Read from priorities alone, so
  # a configFile set by hand never forces the settings it replaces
  generated = options.networking.ranet3.configFile.highestPrio == (lib.mkOptionDefault null).priority;
  # The daemon refuses a file with fallback = "none" and no default at every
  # start, and a restart has ended the old daemon by then, which takes a host
  # reached over the mesh alone out of reach. So the evaluation refuses such
  # settings, in the daemon's words. An exit is refused that fallback whatever
  # its default, by exitRefused.
  exitDefault = {
    assertion =
      generated -> (cap.exit.fallback or null == "none" -> cap.exit ? default || exitReason != "");
    message = "networking.ranet3.settings gives a file the daemon refuses: config: cap.exit fallback = \"none\" is written and default is absent, so the file chooses no exit for the kill switch: write default = \"auto\" or a path's name to have both, or remove fallback for direct egress";
  };
  # it refuses an exit (exit-reason.nix) a block that sends more over a path than the connections the exit opens itself in the
  # same way, and on macOS every block
  exitRefused = {
    assertion =
      generated -> (cfg.settings ? cap.exit -> exitReason == "" || !darwin && exitBlock == "");
    message =
      "networking.ranet3.settings gives a file the daemon refuses: config: this node is an exit (${exitReason}), and "
      + (
        if exitBlock != "" then
          "${exitBlock}: an exit takes cap.exit only on Linux and only to send the connections it opens itself over a path, with fallback = \"uplink\" written and without default = \"auto\", forward, inbound, lan or cap.table.sourced"
        else
          "cap.exit is refused on an exit on macOS, which routes a socket bound to no address and no interface by its destination alone, so what this host's services answer to sessions from outside would follow the path: remove cap.exit, or stop offering the exit"
      );
  };
  # whether the daemon runs the cap.exit of an exit, whose own new connections a path it names then carries
  exitOwnFlows = generated && cfg.settings ? cap.exit && exitReason != "";
  # the daemon reads the file's format by its extension, which the link keeps
  etcName = "ranet3/config.${configExtension}";
  configPath = "/etc/${etcName}";
  # the socket the daemon serves when extraArgs moves it, the last one given as with the flag parser
  # empty turns the socket off, and null leaves it where ranet3 reload looks by itself
  controlSocket = if sockets == [ ] then null else lib.last sockets;
  reload = [
    (lib.getExe cfg.package)
    "reload"
  ]
  ++ lib.optionals (controlSocket != null) [
    "--control"
    controlSocket
  ];
}
