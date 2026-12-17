#!/usr/bin/env nu
# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: FSL-1.1-ALv2

use common.nu [checked env-or]

# A result is a stream of JSON objects, each of which can span several lines, with the tags of govulncheck's protocol.
def results [raw: string, jq: path] {
  let parsed = ($raw | ^$jq --slurp --compact-output --exit-status '
    def text: type == "string" and length > 0 and (test("[[:cntrl:]]|`") | not);
    def optional($field): (has($field) | not) or (.[$field] | text);
    def typed($field; $kind): (has($field) | not) or (.[$field] | type == $kind);
    def listed($field): (has($field) | not) or (.[$field] | type == "array" and all(type == "string"));
    def integer($field): (has($field) | not) or (.[$field] | type == "number" and floor == .);
    def position:
      type == "object" and typed("filename"; "string") and integer("offset") and integer("line") and integer("column");
    def frame:
      type == "object" and (.module | text) and
      optional("version") and optional("package") and optional("receiver") and optional("function") and
      (if has("function") then has("package") else has("receiver") | not end) and
      ((has("position") | not) or (.position | position));
    def valid:
      type == "object" and length == 1 and (
        if has("progress") then .progress | type == "object" and typed("message"; "string") and typed("time"; "string")
        elif has("SBOM") then .SBOM | type == "object" and typed("go_version"; "string") and listed("roots") and
          (.modules | type == "array" and length > 0 and all(type == "object" and (.path | text) and typed("version"; "string")))
        elif has("osv") then .osv | type == "object" and (.id | text)
        elif has("finding") then .finding | type == "object" and
          (.osv | text) and optional("fixed_version") and (.trace | type == "array" and length > 0 and all(frame))
        else false end
      );
    def scan:
      type == "object" and length == 1 and (.config | type == "object" and
        .scan_level == "symbol" and .scan_mode == "source" and (.go_version | text) and (.scanner_version | text) and
        (.db | text) and (.db_last_modified | text) and typed("protocol_version"; "string") and typed("scanner_name"; "string"));
    if (.[0] | scan) and all(.[1:][]; valid) and (map(select(has("SBOM"))) | length == 1)
    then {
      scanner: .[0].config.scanner_version,
      db: .[0].config.db,
      database: .[0].config.db_last_modified,
      go: .[0].config.go_version,
      calls: [.[] | .finding? // empty | .trace[0] as $frame | select($frame.function) |
        {id: .osv, package: $frame.package, symbol: ([$frame.receiver, $frame.function] | map(select(.)) | join(".")),
         fixed: (.fixed_version // "no fixed version")}] | unique
    } else error("invalid or incomplete result") end
  ' | complete)
  if $parsed.exit_code != 0 {
    error make {msg: $parsed.stderr}
  }
  $parsed.stdout | from json --strict
}

const targets = [{GOOS: linux GOARCH: amd64} {GOOS: darwin GOARCH: arm64 CGO_ENABLED: '0'}]

def target [platform: record] {
  $"($platform.GOOS)/($platform.GOARCH)"
}

# The Go modules a tree holds under pkgs, as the directories govulncheck is run in.
def modules [pkgs: path] {
  cd $pkgs
  glob **/go.mod --exclude [**/vendor/**]
  | each {|file| $file | path dirname | path relative-to $env.PWD }
  | each {|dir| if $dir == '' { '.' } else { './' + $dir } }
  | sort
}

def calls [runs: table] {
  $runs | each {|run|
    $run.calls | each {|item|
      let fix = if $item.fixed == 'no fixed version' { $item.fixed } else { 'fixed in ' + $item.fixed }
      {
        key: [$item.id $run.module $run.target $item.package $item.symbol]
        line: $"- ($item.id) in `($run.module)` for ($run.target), `($item.package).($item.symbol)`, ($fix)"
      }
    }
  } | flatten
}

def verdict [head: table, base: any] {
  let previous = if $base == null { [] } else { calls $base | each {|item| $item.key } }
  mut failed = false
  mut lines = []
  for item in (calls $head) {
    if $item.key in $previous {
      print $"::warning::Inherited ($item.line)"
      $lines = ($lines | append ($item.line + ' (inherited)'))
    } else {
      $failed = true
      $lines = ($lines | append $item.line)
    }
  }
  {failed: $failed lines: $lines}
}

# The sha256 is that of what `find . -type f -exec sha256sum {} + | LC_ALL=C sort` prints in the database's directory.
def snapshot [db: path] {
  let modified = (open --raw ($db | path join index db.json) | from json --strict | get modified)
  let listing = (do { cd $db; checked find . -type f -exec sha256sum '{}' '+' })
  {
    url: $"file://($db)"
    modified: $modified
    sha256: ($listing | lines | sort | each {|line| $line + "\n" } | str join | hash sha256)
  }
}

# Scans the tree of one revision with the Go on PATH, which is that of the revision's own dev shell.
def "main scan" [tree: path, --scanner: path, --jq: path, --db: string, --report: path] {
  cd ($tree | path join pkgs)
  checked templ generate -path raweb3 | print --raw --no-newline

  let modules = (modules $env.PWD)
  if ($modules | is-empty) {
    error make {msg: 'pkgs has no Go module'}
  }

  # the vendor directory holds the replacement code under the required module path and version
  mut replacements = []
  for module in $modules {
    let manifest = (checked go -C $module mod edit -json | from json --strict)
    let replaced = ($manifest.Replace? | default [])
    for entry in $replaced {
      let name = $entry.Old.Path
      let version = ($entry.Old.Version? | default '')
      let replacement = ([$entry.New.Path ($entry.New.Version? | default '')] | str join ' ' | str trim)
      if $version != '' {
        error make {msg: $"($module) has a versioned replace ($name) ($version) => ($replacement)"}
      }
      let required = ($manifest.Require? | default [] | where Path == $name)
      let lookup = if ($required | is-empty) { 'unused' } else { $"looked up as `($name) ($required.0.Version)`" }
      $replacements = ($replacements | append $"`($module)` replaces `($name)` with `($replacement)`, ($lookup)")
    }
    checked go -C $module mod vendor | print --raw --no-newline
    if ($replaced | is-empty) {
      continue
    }
    let listing = ($module | path join vendor modules.txt)
    let lines = (open --raw $listing | split row "\n")
    checked go -C $module mod edit ...($replaced | each {|entry| '-dropreplace=' + $entry.Old.Path }) | print --raw --no-newline
    $lines
    | where {|line| $line !~ '^# [^ ]* => ' }
    | each {|line| if ($line | str starts-with '# ') { $line | str replace --regex ' => .*' '' } else { $line } }
    | str join "\n"
    | save --force $listing
  }

  mut runs = []
  for module in $modules {
    for platform in $targets {
      let target = (target $platform)
      print $"($module) for ($target)"
      let scan = (with-env $platform { checked $scanner -C $module -db $db -format json ./... })
      $runs = ($runs | append ((results $scan $jq) | merge {module: $module target: $target}))
    }
  }
  {replacements: $replacements runs: $runs} | to json --raw | save --raw $report
}

# One revision, scanned from a tree of its own in the dev shell of its own flake.
def side [name: string, revision: string, repo: string, work: string, tools: record, snapshot: record] {
  let commit = (checked git -C $repo rev-parse --verify $"($revision)^{commit}" | str trim)
  let tree = ($work | path join $name)
  let report = ($work | path join $"($name).json")
  mkdir $tree
  checked git -C $repo archive --format=tar $"--output=($tree).tar" $commit | print --raw --no-newline
  checked tar -xf $"($tree).tar" -C $tree | print --raw --no-newline
  # read from the tree before the scan, so a scan that leaves a module out cannot pass for one the revision removed
  let present = (modules ($tree | path join pkgs))
  (
    checked nix develop $"path:($tree)#raweb3" --accept-flake-config --command
      $nu.current-exe $env.CURRENT_FILE scan $tree --scanner $tools.scanner --jq $tools.jq --db $snapshot.url --report $report
    | print --raw --no-newline
  )
  let scanned = (open --raw $report | from json --strict)
  let expected = ($present | each {|module| $targets | each {|platform| {module: $module target: (target $platform)} } } | flatten)
  if ($scanned.runs | select module target | sort-by module target) != ($expected | sort-by module target) {
    error make {msg: $"the scan of ($name) left out a module or target its tree holds, or scanned one it does not"}
  }
  for run in $scanned.runs {
    if $run.db != $snapshot.url {
      error make {msg: $"($name) ($run.module) for ($run.target) read the database at ($run.db), not the one given"}
    }
    if ($run.database | into datetime) != ($snapshot.modified | into datetime) {
      error make {msg: $"($name) ($run.module) for ($run.target) read a database modified ($run.database), not the one given"}
    }
  }
  $scanned | merge {name: $name commit: $commit present: $present}
}

# The absolute path of a command on PATH, found before a revision's dev shell can put its own first.
def resolve [name: string] {
  let found = (which $name | where type == external | get path)
  if ($found | is-empty) {
    error make {msg: $"no ($name) on PATH"}
  }
  $found.0
}

# Scans revision, and with --base that base too, with the one govulncheck and jq on PATH and the database in --db.
# A reachable call into an advisory fails the run unless the base makes the same one. A run that completes writes the
# calls to advisories.md and the database's modification time to database in the directory --advisories names.
def main [revision: string, --base: string, --db: path, --advisories: path] {
  if $db == null {
    error make {msg: 'no vulnerability database, --db names its directory'}
  }
  let snapshot = (snapshot ($db | path expand --strict))
  let advisories = if $advisories != null { $advisories | path expand }
  let tools = {scanner: (resolve govulncheck) jq: (resolve jq)}
  let repo = ($env.FILE_PWD | path dirname)
  let work = (mktemp --directory --tmpdir-path (env-or RUNNER_TEMP /tmp) vulncheck.XXXXXXXXXX | path expand)
  mkdir ($work | path join tmp)
  $env.TMPDIR = ($work | path join tmp)

  let older = if $base != null { side base $base $repo $work $tools $snapshot }
  let newer = (side head $revision $repo $work $tools $snapshot)
  let outcome = (verdict $newer.runs (if $older != null { $older.runs }))
  let sides = ([$older $newer] | compact)
  let changed = if $older == null { [] } else {
    ($newer.present | where {|module| $module not-in $older.present } | each {|module| $"- `($module)` is new at head" })
    | append ($older.present | where {|module| $module not-in $newer.present } | each {|module| $"- `($module)` was removed at head" })
  }
  let summary = (
    [$"- vulnerability database modified ($snapshot.modified), sha256 ($snapshot.sha256)"]
    | append ($sides | each {|side|
      $"- ($side.name) `($side.commit)` with ($side.runs.go | uniq | str join ', ') and govulncheck ($side.runs.scanner | uniq | str join ', ')"
    })
    | append $changed
    | append ($sides | each {|side| $side.replacements | each {|line| $"- ($side.name): ($line)" } } | flatten)
    | append $outcome.lines
    | each {|line| $line + "\n" }
    | str join
  )
  print --no-newline $summary
  $summary | save --append (env-or GITHUB_STEP_SUMMARY /dev/null)
  if $advisories != null {
    mkdir $advisories
    $outcome.lines | each {|line| $line + "\n" } | str join | save --raw ($advisories | path join advisories.md)
    $"($snapshot.modified)\n" | save --raw ($advisories | path join database)
    "complete=true\n" | save --append (env-or GITHUB_OUTPUT /dev/null)
  }
  exit (if $outcome.failed { 1 } else { 0 })
}
