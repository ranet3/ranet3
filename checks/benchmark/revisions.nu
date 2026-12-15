#!/usr/bin/env nu
# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: FSL-1.1-ALv2

# revisions.nu: the base, the head and the set of a comparison, as lines of GITHUB_OUTPUT, from a checkout with its whole
# history.
#
# A pull request's head is its own commit, never the merge GitHub makes, and its base the commit it branches from its
# base branch at, which is the base branch's tip for a branch on top of it. A run on the schedule compares the default
# branch with SWEEP, the head of the last sweep that reached a verdict and that it descends from, which sweeps.nu finds,
# so every commit is in one comparison however late it lands, and with itself a day before where there is none. A run by
# hand compares the commits it is given, and those of the schedule where none is. same=true is a sweep before which
# nothing landed.

use ../common.nu [answered checked env-or]

# the variable name, or the script ends where it is unset or empty
def required [name: string]: nothing -> string {
  let value = (env-or $name '')
  if $value == '' {
    error make {msg: $"($name) is unset or empty"}
  }
  $value
}

# the commit name names, or the script ends where there is none
def commit [name: string]: nothing -> string {
  if not (answered git rev-parse --verify --quiet $"($name)^{commit}") {
    error make {msg: $"no commit ($name)"}
  }
  checked git rev-parse --verify $"($name)^{commit}" | str trim
}

# SWEEP, or the commit of a day before head where there is none
def sweep [head: string]: nothing -> string {
  let given = (env-or SWEEP '')
  if $given != '' {
    return (commit $given)
  }
  checked git rev-list -1 --first-parent $"--before=((date now) - 1day | format date '%s')" $head | str trim
}

def main [] {
  let event = (required EVENT)
  let pair = match $event {
    'pull_request' => {
      let head = (commit (required HEAD_SHA))
      let base = (checked git merge-base $"refs/remotes/origin/(required BASE_REF)" $head | str trim)
      {base: $base head: $head set: 'pr'}
    }
    'schedule' | 'workflow_dispatch' => {
      let head = (commit (env-or INPUT_HEAD HEAD))
      let input = (env-or INPUT_BASE '')
      let base = (if $input != '' { commit $input } else { sweep $head })
      if $base == '' {
        error make {msg: 'the history holds no commit from before a day ago'}
      }
      {base: $base head: $head set: (env-or INPUT_SET full)}
    }
    _ => { error make {msg: $"no comparison for the event ($event)"} }
  }
  if $pair.set not-in [small pr full] {
    error make {msg: $"no set ($pair.set)"}
  }
  print $"base=($pair.base)\nhead=($pair.head)\nset=($pair.set)\nsame=($pair.base == $pair.head)"
}
