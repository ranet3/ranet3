# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: FSL-1.1-ALv2

# what both modules derive from networking.ranet3 for the daemon's command lines
{
  lib,
  cfg,
  options,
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
in
rec {
  # whether the daemon runs the file rendered from settings, the one case in
  # which a module can read what the file holds. Read from priorities alone, so
  # a configFile set by hand never forces the settings it replaces
  generated = options.networking.ranet3.configFile.highestPrio == (lib.mkOptionDefault null).priority;
  # The daemon refuses a file with fallback = "none" and no default at every
  # start, and a restart has ended the old daemon by then, which takes a host
  # reached over the mesh alone out of reach. So the evaluation refuses such
  # settings, in the daemon's words.
  exitDefault = {
    assertion =
      generated -> (cfg.settings.cap.exit.fallback or null == "none" -> cfg.settings.cap.exit ? default);
    message = "networking.ranet3.settings gives a file the daemon refuses: config: cap.exit fallback = \"none\" is written and default is absent, so the file chooses no exit for the kill switch: write default = \"auto\" or a path's name to have both, or remove fallback for direct egress";
  };
  # it refuses an exit cap.exit in the same way (exit-reason.nix)
  exitRefused = {
    assertion = generated -> (cfg.settings ? cap.exit -> exitReason == "");
    message = "networking.ranet3.settings gives a file the daemon refuses: config: cap.exit permits this node to use another exit, and this node is an exit (${exitReason}), whose own traffic and whose egress leave by its own uplink: remove cap.exit, or stop offering the exit";
  };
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
