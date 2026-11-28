# START HERE — Merlin Nexus continuity

This is the canonical entry point for a fresh ChatGPT conversation or engineering agent. Repository: Allukardh/Merlin-Nexus, main. Project formerly AVP-vNext; Nexus is the independent successor to AVP and MWG6. No chat export, addon, transcript, or saved conversational memory is needed for engineering continuity.

## Read in this order
1. AGENTS.md and docs/WORKING_AGREEMENT.md — standing operator instructions, permission and rhythm.
2. docs/CHAT_HANDOFF.md — exact current task, code refs, CI and next atomic action.
3. STATUS.md (especially latest section), docs/CONTINUITY_LOG.md (decisions and causal history), ROADMAP.md, ARCHITECTURE.md, README.md.
4. Relevant subsystem notes (currently docs/PHYSICAL_READ_ONLY.md and docs/PHYSICAL_F0.md) and actual code/tests. docs/PROJECT_CONTINUITY_STANDARD.md governs checkpoints.
5. Verify actual main HEAD, CI conclusions for exact code SHAs, and artifact presence/digest; reconcile any changes since the checkpoint before modifying code.

## Resume, not restart
The operator's "continue", "pd continuar" or equivalent means perform the next safe offline engineering batch now. No need to ask what to do, repeat the prior design process, ask for a chat export, or re-request existing authorization. Work autonomously at the maximum safe pace, expand related test/implementation batches, preserve coherent commits and evidence. If a CI is pending, do not claim success; use independent safe work where possible and check before promotion. Use the live repository as source of truth; this document is not a fixed cursor.

## Current frontier — R3 exact CI PASS; physical battery issued (2026-11-28 BRT)
Operator confirms normal operation after power loss and retransfers R3. Exact R3 candidate admitted subject to pinned destination SHA256, wrapper command issued; await actual terminal log. Do not repeat R2 or approval. CI optimization validation passed. No production.

## Simple prompt for a fresh chat
Continue Merlin Nexus from Allukardh/Merlin-Nexus (main). Read START_HERE.md and follow its instructions; preserve our established pace and autonomy. Resume the first incomplete gate in the latest cursor; do not repeat completed observations or approvals. Continue safe independent work as appropriate.

If GitHub is not connected or access fails, say so and request access to this repo or the minimal handoff files. Never invent a commit, CI result or router measurement.

## Latest resume cursor — R3 physical battery issued
## 2026-11-28 — R3 exact CI PASS; post-power-loss physical admission
Operator reported power loss/reboot and confirmed normal operation after restoring the R3 candidate in /tmp. Five VPNs, Diversion and amtm reported OK; not independent packet evidence. No repeat F0–R2. CI policy validation run 46178519451 (6f5ea135388555f22e6bbd1d4cd6eef392314aa2) completed success. Exact R3 implementation 17ddb378c1681e0880086770fce820db3709eff2 run 46179369793 completed success, all 13 job steps passed (job 141085218371). Artifact 15277228359 nexus-linux-arm64-offline-preview, unexpired, ZIP 1416861 bytes SHA256 894062eb20f6d3ec985bfb5fc26ecd93aab6d2784c600fc271564d304616aa12. CI verifier log reports binary 3473560 bytes SHA256 a53ec9e395bda0770b222986a19df557908fff031fb1eef629ca785d1a77a7ed and exact vcs.revision. No independent artifact extraction by assistant; verify once at router. Exact wrapper tools/r3_physical.sh blob 4295d64a740478f80d3562a2df8b5ba68126057a reviewed from R3 commit; operator transfers it to /tmp/nexus-r3-17ddb37/r3_physical.sh and runs:
    sh /tmp/nexus-r3-17ddb37/r3_physical.sh /tmp/nexus-r3-17ddb37/nexus a53ec9e395bda0770b222986a19df557908fff031fb1eef629ca785d1a77a7ed
Already authorized. One sequential battery only, up to 12 cells, no parallel settings changes, no retries. Wrapper verifies digest and chmod, baseline before every cell, exact guard+lookup, socket proof and reverse cleanup. Stop on STOP or missing restoration, return actual terminal log without retry. Physical outcome pending; no router access by assistant. No code changes, no production. New workflow validation green, docs-only checkpoint expected not to trigger CI; confirm with API. No older attachments needed.
