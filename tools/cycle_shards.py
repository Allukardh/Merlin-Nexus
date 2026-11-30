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
# Exact profile CI 46519029044, observed top-level race durations >=1s.
# Unlisted/new tests retain a conservative nonzero default weight; this
# changes distribution only, never discovery or coverage.
WEIGHTS = {
    name: float(seconds)
    for seconds, name in (line.split() for line in """80.08 TestManualPartialReverseDurableBoundaries
69.09 TestPartialReverseResumeAfterSuccessfulMutation
62.11 TestManualPartialReverseMultiRuleExecution
48.71 TestManualPartialForwardDurableBoundaries
43.33 TestPartialSpecialistBoundExecutionChoices
42.58 TestManualPartialContractNeverAcknowledgesWorkerEvents
41.74 TestCapabilityDurableLifecycleMixedScope
40.65 TestPartialRemovalActualFourHostMatrix
36.41 TestPartialReverseMultiRuleExecution
35.82 TestManualPartialRemovalFourHostMatrix
29.55 TestPartialRemovalResumeAfterSuccessfulMutation
28.23 TestPartialReverseStopsOnJournalOrCommittedInterference
26.94 TestPartialReverseExecuteFromBothDeletionSides
22.20 TestPartialSpecialistBoundAdmissionRefusesExternalChange
20.38 TestCapabilitySimStageGuardInterruptedEveryMutation
20.19 TestPartialReverseStopsDuringCleanupAndCancellation
18.91 TestCapabilitySimPersistReleaseCleanup
18.62 TestPartialRemovalStopsAfterLostCoverageOrNativeChange
18.31 TestPartialReverseExclusiveIPv6Mark
18.09 TestInitialAbortExecutionMatrix
18.06 TestManualPartialPendingWireChoicesAndReplay
17.34 TestPartialReverseRejectsChangedObservedInitialDeletionSide
14.92 TestPartialReverseStopsOnRestoredProofFailure
14.81 TestPartialSpecialistBoundExecutionRejectsChangedPersistSide
13.52 TestPartialRemovalExecuteBothModes
13.48 TestGenericIntentDispatchCannotBypassPartialEntry
12.75 TestInitialAbortInterruptionAfterSuccessfulOperationBeforeReceipt
12.63 TestPartialReverseStageAllBoundaries
11.78 TestPartialSpecialistBoundReverseInterruptedResume
10.80 TestWorkerInitialPartialRequiresExplicitEntry
10.39 TestManualPartialInitialWireAndExecution
10.29 TestWorkerInitialAbortFailureRecoveryAndReselection
10.27 TestPartialSpecialistBoundExecutionRejectsChangedStage
9.99 TestManualPartialOperatorReviewPendingChoices
9.66 TestDirectIntentEntriesRefuseNewPartialRemoval
9.34 TestPartialReverseMultiRuleBinding
9.03 TestPartialRemovalResumeAcrossPersistBoundary
8.75 TestPartialEntryExplicitBothModes
8.67 TestPartialSpecialistBoundExecutionDoesNotFallbackOnProofFailure
7.71 TestManualPartialForwardOnlyCannotSelectReverse
7.63 TestCapabilitySimCleanupDurableInterruption
7.15 TestPartialRemovalCancelledContextAndCleanupAudit
6.90 TestPartialRemovalStartedAbsentStageCanResume
6.79 TestCapabilitySimSwitchThroughWholeTransaction
6.04 TestInitialAbortAfterActualBootstrapOrActivationFailure
5.84 TestInitialAbortRepeatedInterruptions
5.44 TestManualPartialEvidenceCannotAuthorizeByHashAlone
5.44 TestWorkerPendingPartialNeverSelectsOrAcknowledgesRecovery
5.39 TestPartialReverseContractActualPending
5.33 TestPartialReverseDurableOriginAndReceiptPhases
5.26 TestWorkerExpandedRetirementRecoveryIdleAndReselection
5.25 TestManualConfirmationAdmissionBeforeAdapters
5.13 TestCapabilityFinalClearExactCompletedBothSides
5.10 TestPartialEntryRefusesInterferenceBeforeJournalCreation
5.07 TestCapabilityWriteFreshnessRecheckedBeforeEffect
4.96 TestExpandedRetirementCompleteModes
4.93 TestPartialRemovalFailureAfterRuleDeletionKeepsGuards
4.92 TestHistoricalRemovalRecoveryThenDedicatedRetry
4.72 TestCapabilityIntegratedAuditRefusesMissingOrChangedEvidence
4.53 TestPartialReverseRefusesForwardOnlyAndPersist
4.44 TestPartialSpecialistSelectionIsExplicitAndReadOnly
4.30 TestCapabilityFinalClearRejectsIncompleteOrChangedEvidence
4.22 TestWorkerInitialAbortCancelledContextAndChangedIntent
4.17 TestInitialAbortSecondHostFailureBeforeAndAfterCutover
3.90 TestPartialSpecialistRejectsChangedStageWithSameJournal
3.73 TestCapabilityCommittedWriteRejectsUnsafeEvidence
3.69 TestExpandedRetirementEarlyAndPersistBoundaries
3.69 TestInspectExpandedRetirementRefusals
3.67 TestCapabilitySimUnchangedVPNAtEverySwitchMutation
3.63 TestPartialSpecialistRejectsChangeDuringSelectedProof
3.57 TestInitialAbortStopsCleanupOnNativeChange
3.37 TestWorkerActualFailedBootstrapThenZeroIntentAbort
3.36 TestPendingPartialRemovalProofAndCommittedSide
3.26 TestActivationInterruptedBoundaries
3.23 TestInitialAbortObservedIdentityAndSpecialistIsolation
3.03 TestPartialLifecycleDiagnosticRefusesDriftAndInvalidCommittedSide
2.94 TestInspectPartialReverseAfterFailedForwardProof
2.93 TestWorkerInitialAbortRetainsNewEventDuringDeletion
2.79 TestPartialSpecialistFailureNeverFallsBack
2.74 TestExpandedRollbackRechecksGuardBetweenOverlayRestorations
2.73 TestWorkerExpandedRollbackRecoveryRetainsEvent
2.66 TestExpandedRetirementAllOverlayRollback
2.56 TestInitialAbortReauditsEveryRuleDeletion
2.46 TestExpandedRetirementRecordRoundTrip
2.35 TestCapabilityCrashBoundariesBothDirections
2.28 TestExpandedRetirementCanonicalCandidates
2.27 TestPartialReverseContractInterruptedRule
2.23 TestCapabilityKernelRejectsForeignAndMixedEvidence
2.19 TestCapabilitySimSwitchInterruptedEveryMutation
2.16 TestCapabilityCommittedWriteExactAndInterrupted
2.14 TestCapabilityCleanupReceiptsAndKernelInterruption
2.00 TestPartialRemovalPlanningMatrix
1.95 TestForwardAttachAndReleaseResume
1.83 TestExpandedRetirementCutoverProofRefusal
1.74 TestCapabilityCleanupRejectsUnrecordedOrContradictoryEffects
1.71 TestManualPartialOperatorReviewInitial
1.69 TestInspectGuardedInitialAbortMatrix
1.69 TestRetirementInterruptedBoundaries
1.65 TestCancelInitialConfirmedDetachedOnly
1.61 TestExpandedRetirementRepeatedForwardInterruptions
1.54 TestExpandedRetirementRechecksGuardBetweenOverlayDeletions
1.38 TestCapabilityCrashRollbackAndUncertainStage
1.38 TestCapabilitySimStageGuardBothDirections
1.24 TestActivationLostGuardAndPersistBoundary
1.21 TestExpandedRetirementSingleHostEntries
1.20 TestExpandedRecoveryBoundObservation
1.11 TestExpandedRetirementSecondHostFailureAndObservedResume
1.06 TestExpandedRetirementObservedInitialBinding
1.02 TestPartialRemovalStageCoverageAndReceipts""".splitlines())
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
