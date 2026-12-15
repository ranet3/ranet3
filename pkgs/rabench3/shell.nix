# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: FSL-1.1-ALv2

{
  mkShell,
  devShells,
  rabench3,
  go-tools,
  goperf,
  gopls,
}:

mkShell {
  inputsFrom = [
    devShells.default
    rabench3
  ];

  packages = [
    go-tools
    goperf
    gopls
  ];
}
