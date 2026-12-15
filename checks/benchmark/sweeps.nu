#!/usr/bin/env nu
# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: FSL-1.1-ALv2

# sweeps.nu: the head, INPUT_HEAD or the commit checked out, with its whole history, and the head of the newest scheduled
# run that reached a verdict and that the head descends from, empty where there is none or INPUT_BASE is given, as the
# lines head= and sweep= of GITHUB_OUTPUT. Compare takes both, so the sweep is that of the commit it compares, however
# the ref moves meanwhile.
#
# The Summary step runs only where the comparison wrote its summary, which it does last, so it tells a run that reached
# a verdict, good or bad, from one that failed before. GitHub lists the runs a page at a time, the newest first, and
# 1000 at most, so a walk that read that many and found none cannot tell the end of the history from the end of the
# list, and fails. The runs of every status are listed, so a sweep attempted again counts by the verdict of an attempt
# before, while the run in progress has no Summary step yet. The run this script runs in is passed over, since an
# attempt of it that reached a verdict would make the head its own sweep. This asks for the jobs of a run only where the
# head descends from the run's head, and of none past the first that reached a verdict, so a stretch of sweeps without
# one costs a request a sweep. It reads every page of the jobs of every attempt of a run, so a verdict an attempt reached
# still counts after a later attempt failed before its own.

use ../common.nu [answered checked env-or]

const listable = 1000

def main [] {
  let repository = (env-or GITHUB_REPOSITORY '')
  if $repository == '' {
    error make {msg: 'GITHUB_REPOSITORY is unset or empty'}
  }
  let current = (env-or GITHUB_RUN_ID '')
  if $current == '' {
    error make {msg: 'GITHUB_RUN_ID is unset or empty'}
  }
  let api = $"repos/($repository)/actions"
  let head = (checked git rev-parse --verify $"(env-or INPUT_HEAD HEAD)^{commit}" | str trim)
  print $"head=($head)"
  # a run by hand that names its base compares that, and needs no sweep
  if (env-or INPUT_BASE '') != '' {
    print 'sweep='
    return
  }
  mut listed = 0
  mut page = 1
  loop {
    let runs = (
      checked gh api $"($api)/workflows/benchmark.yaml/runs?event=schedule&per_page=30&page=($page)"
      | from json
      | get workflow_runs
      | sort-by --reverse run_number
    )
    if ($runs | is-empty) {
      break
    }
    for run in $runs {
      $listed += 1
      if ($run.id | into string) == $current {
        continue
      }
      # a sweep later than the head, or of a history that went, is passed over. git answers whether a commit it does not
      # hold is an ancestor with an error, so whether it holds the commit is asked first
      if not (answered git rev-parse --verify --quiet $"($run.head_sha)^{commit}") or not (answered git merge-base --is-ancestor $run.head_sha $head) {
        continue
      }
      let judged = (
        checked gh api --paginate --slurp $"($api)/runs/($run.id)/jobs?filter=all&per_page=100"
        | from json
        | each {|answer| $answer.jobs }
        | flatten
        | each {|job| $job.steps? | default [] }
        | flatten
        | any {|step| $step.name == 'Summary' and $step.conclusion? == 'success' }
      )
      if $judged {
        print $"sweep=($run.head_sha)"
        return
      }
    }
    $page += 1
  }
  if $listed >= $listable {
    error make {
      msg: ($"none of the ($listed) scheduled runs read reached a verdict the head descends from, and GitHub lists no "
        + $"more than ($listable), so an older one may have")
    }
  }
  print 'sweep='
}
