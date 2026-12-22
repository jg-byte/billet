# SPDX-License-Identifier: Apache-2.0

"""Require a complete proof run and a witness for every Kani cover goal."""

import json
import sys

with open(sys.argv[1], encoding="utf-8") as stream:
    report = json.load(stream)

if report["run_state"] != "COMPLETE":
    sys.exit(f'Incomplete Kani run ({report["run_state"]})')

selection = report["harness_selection"]
if selection["unmatched_filters"]:
    sys.exit(f'Unmatched harness filters {selection["unmatched_filters"]}')

summary = report["summary"]
count = selection["matched_count"]
if not count or count != summary["total"] or count != summary["successful"]:
    sys.exit(f'Expected {count} verified harnesses, got {summary["successful"]}')

# Kani can exit successfully even when a cover goal has no witness.
if summary["covers_satisfied"] != summary["covers_total"]:
    for harness in report["harnesses"]:
        covers = harness["covers"]
        if len(covers["satisfied"]) != covers["total"]:
            print(f'Unsatisfied cover goals in {harness["name"]}', file=sys.stderr)
    sys.exit(1)

print(f'Verified {count} harnesses and reached all {summary["covers_total"]} cover goals.')
