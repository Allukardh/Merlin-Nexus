"""Partition *all* discovered cycle tests; weights affect assignment only.

A test process per shard changes cross-test process scope, not the list of
top-level tests or their subtests. Normal suite is still unfiltered.
"""
import json
import re
import sys
from collections import Counter
from pathlib import Path

SHARDS = 8
PACKAGE = "github.com/Allukardh/Merlin-Nexus/internal/cycle"
NAME = re.compile(r"(?:Test|Example|Fuzz)[A-Za-z0-9_]*\Z")
# Exact profile CI 46306793722, race top-level durations. New or unlisted
# tests always participate with a conservative nonzero default weight.
WEIGHTS = {
    name: float(seconds)
    for seconds, name in (line.split() for line in """112.25 TestManualPartialReverseDurableBoundaries
86.70 TestPartialReverseResumeAfterSuccessfulMutation
74.39 TestManualPartialForwardDurableBoundaries
61.75 TestManualPartialReverseMultiRuleExecution
57.57 TestManualPartialRemovalFourHostMatrix
56.00 TestPartialReverseMultiRuleExecution
55.09 TestPartialRemovalActualFourHostMatrix
42.98 TestPartialSpecialistBoundExecutionChoices
41.78 TestManualPartialContractNeverAcknowledgesWorkerEvents
40.16 TestPartialRemovalResumeAfterSuccessfulMutation
30.12 TestPartialReverseStopsDuringCleanupAndCancellation
29.12 TestPartialReverseExclusiveIPv6Mark
27.77 TestPartialReverseStopsOnJournalOrCommittedInterference
27.06 TestPartialReverseRejectsChangedObservedInitialDeletionSide
27.00 TestPartialReverseExecuteFromBothDeletionSides
26.95 TestPartialRemovalStopsAfterLostCoverageOrNativeChange
25.54 TestInitialAbortExecutionMatrix
21.86 TestManualPartialPendingWireChoicesAndReplay
21.72 TestPartialSpecialistBoundAdmissionRefusesExternalChange
17.64 TestPartialReverseStageAllBoundaries
15.58 TestManualPartialOperatorReviewPendingChoices
14.89 TestPartialSpecialistBoundReverseInterruptedResume
14.74 TestPartialReverseStopsOnRestoredProofFailure
14.62 TestPartialSpecialistBoundExecutionRejectsChangedPersistSide
14.45 TestPartialSpecialistBoundExecutionDoesNotFallbackOnProofFailure
14.27 TestPartialSpecialistBoundExecutionRejectsChangedStage
14.01 TestManualPartialInitialWireAndExecution
13.53 TestPartialReverseMultiRuleBinding
13.53 TestPartialRemovalResumeAcrossPersistBoundary
13.36 TestWorkerInitialPartialRequiresExplicitEntry""".splitlines())
}


def parse_list(lines):
    names = []
    summary = 0
    for raw in lines:
        line = raw.strip()
        if not line:
            continue
        if NAME.fullmatch(line):
            names.append(line)
        elif line.split()[:2] == ["ok", PACKAGE]:
            summary += 1
        else:
            raise ValueError(f"unexpected go test -list output: {line!r}")
    if summary != 1 or not names or len(set(names)) != len(names):
        raise ValueError("empty, duplicate or incomplete discovery")
    return sorted(names)


def make_plan(names, count=SHARDS):
    if not isinstance(count, int) or count < 1 or len(names) < count or len(set(names)) != len(names) or any(not NAME.fullmatch(n) for n in names):
        raise ValueError("invalid test inventory")
    groups = [[] for _ in range(count)]
    costs = [0.0] * count
    for name in sorted(names, key=lambda n: (-WEIGHTS.get(n, 4.0), n)):
        i = min(range(count), key=lambda n: (costs[n], n))
        groups[i].append(name)
        costs[i] += WEIGHTS.get(name, 4.0)
    if any(not group for group in groups) or Counter(n for g in groups for n in g) != Counter(names):
        raise ValueError("partition is not an exact cover")
    return {"include": [
        {"shard": i + 1, "tests": sorted(group),
         "pattern": "^(" + "|".join(sorted(group)) + ")$"}
        for i, group in enumerate(groups)
    ]}


def verify_events(lines, expected):
    if not expected or len(set(expected)) != len(expected) or any(not NAME.fullmatch(n) for n in expected):
        raise ValueError("invalid expected tests")
    runs = Counter()
    ends = Counter()
    top_runs = Counter()
    package_passes = 0
    for line in lines:
        event = json.loads(line)
        if event.get("Package") != PACKAGE:
            raise ValueError("unexpected package")
        action = event.get("Action")
        name = event.get("Test")
        if name:
            root = name.split("/", 1)[0]
            if root not in expected:
                raise ValueError(f"unexpected test: {name}")
            if action == "run":
                runs[name] += 1
                if name == root:
                    top_runs[name] += 1
            elif action == "pass":
                ends[name] += 1
            elif action in ("fail", "skip"):
                raise ValueError(f"{action}: {name}")
        elif action == "pass":
            package_passes += 1
        elif action in ("fail", "skip"):
            raise ValueError(f"package {action}")
    if package_passes != 1 or top_runs != Counter(expected) or runs != ends or any(n != 1 for n in runs.values()):
        raise ValueError("missing, repeated or unfinished test execution")
    print(f"Verified {len(expected)} top-level tests and {len(runs)} total test events, no skips")


def main():
    mode, source, target = sys.argv[1:]
    with Path(source).open(encoding="utf-8") as f:
        if mode == "plan":
            names = parse_list(f)
            plan = make_plan(names)
            print(f"Discovered {len(names)} tests; exact disjoint cover")
            for shard in plan["include"]:
                cost = sum(WEIGHTS.get(n, 4.0) for n in shard["tests"])
                print(f"Shard {shard['shard']}: {len(shard['tests'])} tests; weight {cost:.1f}")
            with Path(target).open("a", encoding="utf-8") as out:
                out.write("matrix=" + json.dumps(plan, separators=(",", ":")) + "\n")
        elif mode == "verify":
            verify_events(f, json.loads(target))
        else:
            raise ValueError("unknown mode")


if __name__ == "__main__":
    main()
