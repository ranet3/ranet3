# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: FSL-1.1-ALv2

{ runCommand, python3 }:

runCommand "packet-rate" { } ''
  ${python3}/bin/python3 -B ${../profile/namespace}/test_packets.py
  touch "$out"
''
