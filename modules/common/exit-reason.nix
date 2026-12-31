# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: FSL-1.1-ALv2

# Why the daemon counts the node of these settings as an exit, which it takes few
# blocks of cap.exit from, in its own words, and empty for a node that is none. This is
# schema.ExitOf, and it never names an exit the daemon does not. Two things it
# leaves to the daemon: a prefix below the floor beside overlay entries of its
# family that hold as many addresses, whether in that prefix or not, and any
# prefix whose text the pattern below or the test for zero does not read.
{ lib }:

settings:

let
  cap = settings.cap or { };
  # an address and its length, null for any other text
  read =
    text:
    let
      parts = builtins.match "([0-9A-Fa-f:.]+)/(0|[1-9][0-9]{0,2})" text;
      address = builtins.head parts;
    in
    if parts == null then
      null
    else
      {
        zero = builtins.match "[0:.]+" address != null;
        ip6 = lib.hasInfix ":" address;
        bits = lib.toInt (lib.last parts);
      };
  # the /32s a prefix holds, one for a longer prefix too, so an overlay is never counted too small
  size = bits: if bits >= 32 then 1 else 2 * size (bits + 1);
  overlay = map read (settings.overlay or [ ]);
  inOverlay =
    prefix:
    lib.elem null overlay
    ||
      lib.foldl' (sum: entry: if entry.ip6 == prefix.ip6 then sum + size entry.bits else sum) 0 overlay
      >= size prefix.bits;
  counts =
    text:
    let
      prefix = read text;
      floor = if prefix.ip6 then 16 else 8;
    in
    prefix != null && (prefix.zero || prefix.bits < floor && !inOverlay prefix);
  advertised = lib.filter counts (cap.egress.advertise or [ ]);
  announced = lib.filter counts (map (entry: entry.prefix or entry) (cap.route.announce or [ ]));
  delivers = lib.filter (segment: segment.deliver or "" == "egress") (cap.segment.local or [ ]);
in
if advertised != [ ] then
  "cap.egress advertises ${lib.head advertised}"
else if announced != [ ] then
  "cap.route announces ${lib.head announced}, which counts as a default"
else if delivers != [ ] then
  "cap.segment local ${(lib.head delivers).sid} delivers to egress"
else
  ""
