# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: FSL-1.1-ALv2

import json
import os
import sys

binary, report = sys.argv[1:]
environment = dict(os.environ)
environment["RANET3_DNS_VM"] = json.dumps(
    [binary, "-test.v", "-test.run=^TestServeForNativePaths$"]
)
environment["RANET3_DNS_REPORT"] = report
os.execvpe("unshare", ["unshare", "-n", binary, "-test.run=^$"], environment)
