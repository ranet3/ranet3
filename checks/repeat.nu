#!/usr/bin/env nu
# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: FSL-1.1-ALv2

# repeat.nu <events> <package> <count> <tests>: run tests of pkgs/ranet3/internal/<package> <count> times under the race detector
# <tests> names them, parted by spaces, a subtest by its whole path, and the events of go test -json go to the file <events>
# go passes where a name matches no test and where a test skips, so each named test has to pass or fail <count> times as well

use common.nu [env-or]

def main [events: path, package: string, count: int, tests: string] {
  let names = ($tests | split row --regex '\s+' | where $it != '')
  if ($names | is-empty) {
    error make {msg: 'no test is named'}
  }
  let events = ($events | path expand)
  cd ($env.FILE_PWD | path join .. pkgs ranet3)

  # a subtest runs with all of its test
  let pattern = '^(' + ($names | each {|name| $name | split row / | first } | uniq | str join '|') + ')$'
  # go's own limit comes before the step's, since go then writes the stack of every goroutine
  let status = (
    try {
      ^go test -race -json -count $count -timeout 30m -run $pattern $"./internal/($package)" o> $events
      0
    } catch {|error| $error.exit_code? | default 1 }
  )

  # a line go had no time to end says nothing of a test
  let ends = (
    open --raw $events
    | lines
    | where ($it | str starts-with '{')
    | each {|line| try { $line | from json } }
    | where Action in [pass fail skip] and $it.Test? != null
  )
  let counts = (
    $names
    | each {|name|
      let actions = ($ends | where Test == $name | get Action)
      {
        test: $"`($name)`"
        passed: ($actions | where $it == pass | length)
        failed: ($actions | where $it == fail | length)
        skipped: ($actions | where $it == skip | length)
      }
    }
  )
  let table = ($counts | to md --pretty)
  print $table
  $"($table)\n" | save --append (env-or GITHUB_STEP_SUMMARY /dev/null)

  let short = ($counts | where $it.passed + $it.failed != $count)
  for row in $short {
    print --stderr $"($row.test) passed or failed ($row.passed + $row.failed) of ($count) times"
  }
  exit (if $status != 0 { $status } else if ($short | is-not-empty) { 1 } else { 0 })
}
