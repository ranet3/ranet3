#!/usr/bin/env nu
# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: FSL-1.1-ALv2

# fuzz.nu <duration>: run each fuzz target of pkgs/ranet3 for <duration> with new inputs
# an input that fails may stop a node that receives it, and anybody can read a run on GitHub
# so what go test prints stays in a file, and the log takes from it only what a whole line of go's own form says, rebuilt
# a failure is told by its target, its commit and the SHA-256 of the file that holds the input, or that it has no verified digest

use common.nu [checked env-or]

# false where the summary could not take the line
def tell [line: string, summary: string]: nothing -> bool {
  print $line
  try { $"($line)\n" | save --append $summary; true } catch {|error| print --stderr $error.rendered; false }
}

def main [duration?: string] {
  if ($duration | is-empty) {
    error make {msg: 'duration of each target'}
  }
  cd ($env.FILE_PWD | path join .. pkgs ranet3)
  let commit = (checked git rev-parse HEAD | str trim)
  let output = (mktemp --directory --tmpdir-path (env-or RUNNER_TEMP /tmp) fuzz.XXXXXXXXXX)

  # go test prints the targets of a package as that package's output
  let targets = (
    checked go test -json -list '^Fuzz' ./...
    | from json --objects
    | where Action == output and ($it.Output? | default '' | str starts-with Fuzz)
    | each {|event| {package: $event.Package name: ($event.Output | str trim | split row --regex '\s+' | first)} }
  )
  if ($targets | is-empty) {
    error make {msg: 'pkgs/ranet3 has no fuzz target'}
  }

  let summary = (env-or GITHUB_STEP_SUMMARY /dev/null)
  mut new = false
  mut none = false
  mut unsaved = false
  mut unwritten = false
  for entry in ($targets | enumerate) {
    let target = $entry.item
    let path = $"($target.package)/($target.name)"
    print $path
    # go fuzzes one target of one package at a time
    let result = (^go test -run '^$' -fuzz ('^' + $target.name + '$') -fuzztime $duration $target.package o+e>| complete)
    # the file keeps go's bytes, and its number keeps apart packages such as a/b and a_b, whose names flatten alike
    let file = ($output | path join $"($entry.index)-($path | str replace --all / _)")
    let saved = (try { $result.stdout | save $file; true } catch {|error| print --stderr $error.rendered; false })
    if not $saved {
      $unsaved = true
      if not (tell $"- `($path)` failed at ($commit) with output that could not be saved" $summary) { $unwritten = true }
      continue
    }
    # decoded lossily, so output that is not UTF-8 is still judged
    let lines = ($result.stdout | into binary | decode utf-8 | split row "\n")
    if $result.exit_code == 0 {
      # go's last line on its progress, such as fuzz: elapsed: 15m0s, execs: 9612989 (10681/sec), new interesting: 2 (total: 31)
      let progress = (
        $lines
        | parse --regex '^fuzz: elapsed: (?<hours>[0-9]+h)?(?<minutes>[0-9]+m)?(?<seconds>[0-9]+s), execs: (?<runs>[0-9]+) \([0-9]+/sec\), new interesting: (?<inputs>[0-9]+) \(total: [0-9]+\)$'
        | each {|line| $" after ($line.hours | default '')($line.minutes | default '')($line.seconds), ($line.runs) runs, ($line.inputs) new inputs" }
        | last 1
        | str join
      )
      print $"passed($progress)"
      continue
    }
    # go writes a new input that fails to testdata/fuzz/<target> in the target's package, named by the first 16 hexadecimal digits of its SHA-256
    # it names no file for a seed that fails or a run that is killed, and a line of any other form, or more than one, names none either
    let written = ($lines | parse --regex ('^ *Failing input written to (?<input>testdata/fuzz/' + $target.name + '/[0-9a-f]{16})$') | get input)
    let input = (if ($written | length) == 1 { $written | first } else { '' })
    mut sum = ''
    if $input != '' {
      let listed = (^go list -f '{{.Dir}}' $target.package | complete)
      if $listed.exit_code == 0 {
        # an error of opening the file would name it, so it goes nowhere
        $sum = (try { open --raw ($listed.stdout | str trim | path join $input) | hash sha256 } catch { '' })
      }
    }
    if $sum != '' and ($sum | str starts-with ($input | path basename)) {
      $new = true
      if not (tell $"- `($path)` failed at ($commit) on a new input, SHA-256 ($sum)" $summary) { $unwritten = true }
    } else {
      $none = true
      if not (tell $"- `($path)` failed at ($commit) without a verified input digest" $summary) { $unwritten = true }
    }
  }
  let page = 'https://ranet3.com/docs/development/testing/#fuzz-targets'
  if $new {
    if not (tell $"No input is published. A target that failed on a new input is found again by fuzzing it at that commit, as ($page) says." $summary) { $unwritten = true }
  }
  if $none {
    if not (tell $"A target without a verified input digest failed on a seed, was killed, or wrote an input whose digest could not be read. Replay its seeds with `go test` without `-fuzz` first, and fuzz it again at that commit if they pass, as ($page) says." $summary) { $unwritten = true }
  }
  if $unsaved {
    if not (tell $"A target whose output could not be saved was not judged. Fuzz it again at that commit, as ($page) says." $summary) { $unwritten = true }
  }
  exit (if $new or $none or $unsaved or $unwritten { 1 } else { 0 })
}
