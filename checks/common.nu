# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: FSL-1.1-ALv2

# nushell ends a script at a command that exits non-zero, with that command's status, in most forms
# but it goes on where some commands take the output, from json --objects and length in a let among them
# so a script runs each command it relies on through checked, which ends it with that command's own status, as set -e did
export def --wrapped checked [command: string, ...arguments: string]: nothing -> any {
  let result = (^$command ...$arguments | complete)
  print --raw --stderr --no-newline $result.stderr
  if $result.exit_code != 0 {
    print --raw --stderr --no-newline $result.stdout
    print --stderr $"($command) ($arguments | str join ' ') exited with ($result.exit_code)"
    exit $result.exit_code
  }
  $result.stdout
}

# whether a command whose status is its answer, as git merge-base --is-ancestor's is, answered yes by 0 or no by 1
# any other status, as git's where it cannot read an object or the repository, or a signal, ends the script with it
export def --wrapped answered [command: string, ...arguments: string]: nothing -> bool {
  let result = (^$command ...$arguments | complete)
  if $result.exit_code not-in [0 1] {
    print --raw --stderr --no-newline $result.stderr
    print --stderr $"($command) ($arguments | str join ' ') exited with ($result.exit_code)"
    exit $result.exit_code
  }
  $result.exit_code == 0
}

# as ${name:-fallback} reads a variable
export def env-or [name: string, fallback: string]: nothing -> string {
  let value = ($env | get --optional $name | default '')
  if ($value | is-empty) { $fallback } else { $value }
}
