#!/usr/bin/env nu
# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: FSL-1.1-ALv2

# vulncheck.nu: run govulncheck over each Go module under pkgs, for linux and darwin
# govulncheck fails on a vulnerability in code that is called, which the run's summary lists, and -show verbose prints the others

use common.nu [checked env-or]

# awk's $(index + 1)
def field [line: string, index: int]: nothing -> string {
  $line | str trim | split row --regex '\s+' | get --optional $index | default ''
}

# Symbol Results holds the vulnerabilities in code that is called, each with the calls that reach it, and the first goes to the summary
def called [scan: string, scanned: string]: nothing -> list<string> {
  mut section = false
  mut id = ''
  mut fixed = ''
  mut found = []
  for line in ($scan | split row "\n") {
    if ($line | str starts-with '=== ') {
      $section = ($line | str contains 'Symbol Results')
    }
    if not $section {
      continue
    }
    if ($line | str starts-with 'Vulnerability #') {
      $id = (field $line 2)
    }
    if ($line | str starts-with '    Fixed in: ') {
      $fixed = (field $line 2)
    }
    if ($line | str starts-with '      #1: ') {
      let call = ($line | str replace --regex '^      #1: ' '')
      $found = ($found | append ('- [' + $id + '](https://pkg.go.dev/vuln/' + $id + ') in ' + $scanned + ', fixed in ' + $fixed + ': `' + $call + '`'))
    }
  }
  $found
}

def main [] {
  # the path is absolute whatever TMPDIR holds, and the directory is left to the runner
  let work = (mktemp --directory --tmpdir-path (env-or RUNNER_TEMP /tmp) vulncheck.XXXXXXXXXX | path expand)
  mkdir ($work | path join tmp)
  $env.TMPDIR = ($work | path join tmp)
  cp --recursive ($env.FILE_PWD | path join .. pkgs | path expand) $work
  cd ($work | path join pkgs)
  checked templ generate -path raweb3 | print --raw --no-newline

  let modules = (
    glob **/go.mod --exclude [**/vendor/**]
    | each {|file| $file | path dirname | path relative-to $env.PWD }
    | each {|dir| if $dir == '' { '.' } else { './' + $dir } }
    | sort
  )
  if ($modules | is-empty) {
    error make {msg: 'pkgs has no Go module'}
  }

  # govulncheck matches no entry of the database to a module that go.mod replaces
  # a module vendored with its replacements and then stripped of them names a fork's code as the module it replaces
  # go mod vendor writes no vendor/modules.txt for a module that requires none, which then has no replacement either
  for module in $modules {
    checked go -C $module mod vendor | print --raw --no-newline
    let listing = ($module | path join vendor modules.txt)
    if not ($listing | path exists) {
      continue
    }
    let lines = (open --raw $listing | split row "\n")
    let replaced = ($lines | parse --regex '^# (?<name>[^ ]*) => ' | get name)
    if ($replaced | is-not-empty) {
      checked go -C $module mod edit ...($replaced | each {|name| '-dropreplace=' + $name }) | print --raw --no-newline
      $lines
      | where {|line| $line !~ '^# [^ ]* => ' }
      | each {|line| if ($line | str starts-with '# ') { $line | str replace --regex ' => .*' '' } else { $line } }
      | str join "\n"
      | save --force $listing
    }
  }

  mut failed = false
  mut found = []
  for module in $modules {
    for platform in [{GOOS: linux GOARCH: amd64} {GOOS: darwin GOARCH: arm64 CGO_ENABLED: '0'}] {
      let named = ($platform | items {|key, value| $key + '=' + $value } | str join ' ')
      print $"($module) with ($named)"
      let scan = (with-env $platform { ^govulncheck -C $module -show verbose ./... | complete })
      print --raw --no-newline $scan.stdout
      print --raw --stderr --no-newline $scan.stderr
      if $scan.exit_code != 0 {
        $failed = true
      }
      $found = ($found | append (called ($scan.stdout | into binary | decode utf-8) $"($module) with ($named | split row ' ' | first)"))
    }
  }
  # written even when empty, so a summary that cannot be written fails the run
  let summary = ($found | each {|line| $line + "\n" } | str join)
  print --no-newline $summary
  $summary | save --append (env-or GITHUB_STEP_SUMMARY /dev/null)
  exit (if $failed { 1 } else { 0 })
}
