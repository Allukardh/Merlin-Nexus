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

## Current frontier — F1 AUTHORIZED (2026-11-28 BRT)
F0 complete. Operator confirms stable network, MWG6 active, AVP disabled, no other controller. WinSCP selected; F1 temporary RAM-only transfer, checksum and version-only execution explicitly authorized. Follow docs/PHYSICAL_F1.md; review actual F1 results before F2. No repeated F0 or approval, no live controller, no legacy changes or install. Frozen candidate f6837fc48594013ac6db5788474f4c499f35e749, CI 46105777842 SUCCESS, artifact 15248445613. No Entware dependency. See handoff.

## Simple prompt for a fresh chat
Continue Merlin Nexus from Allukardh/Merlin-Nexus (main). Read START_HERE.md and follow its instructions; preserve our established pace and autonomy. Resume the first incomplete gate in the latest cursor; do not repeat completed observations or approvals. Continue safe independent work as appropriate.

If GitHub is not connected or access fails, say so and request access to this repo or the minimal handoff files. Never invent a commit, CI result or router measurement.

## Latest resume cursor — F1 prepared; evidence pending
## 2026-11-28 — F0 PASS; F1 AUTHORIZED and PREPARED
Operator explicitly confirms MWG6 active, AVP disabled, no other adaptive controller, stable network; WinSCP selected. F0 complete. Operator authorized temporary RAM transfer, SHA-256 and exclusive nexus version execution. New docs/PHYSICAL_F1.md (a716ec0756438d8529088e43223bc945d8bcfcf1) gives actual workstation hash checks, fresh private /tmp/nexus-f1-f6837fc scratch, strict mount/capacity preflight (16 MiB provisional transfer headroom only), binary-mode WinSCP transfer, no overwrite, exact checksum gate then version only. If df cannot prove actual scratch mount /tmp, stop and review; earlier /tmp/mnt result remains relevant. Live CI 46105777842 full success and artifact 15248445613 metadata exact candidate f6837fc48594013ac6db5788474f4c499f35e749 reconfirmed; version source emits identity JSON only. No new code, new CI, or router activity performed by assistant; F1 evidence outstanding. No host-check, cleanup, legacy change or production authorization. Next: review F1-B/F1-D console evidence and any transfer problems; no repeat F0 or F1 approval.


## 2026-11-28 — F1 transfer observed; df gate false rejection; simplified retry prepared
Operator supplied F1-D log: private scratch /tmp/nexus-f1-f6837fc mode 0700 exists, regular non-symlink nexus present (shell passed path/file checks); df reported tmpfs 509256 KiB total, 7240 used, 502016 available, mounted on /tmp/mnt. The exact df mount-column test stopped the block before SHA-256, chmod or version. This is an admission-script issue, not binary failure; actual mount identity remains to be checked from /proc/self/mountinfo. Do not redownload, recreate scratch, retransfer or clean up. Operator requests less redundant integrity checking; one trusted pinned SHA-256 at router before first execution of each new binary is sufficient for this physical preview workflow; optional workstation checks, no mandatory repeated ZIP/binary hash/size checks. Preserve CI artifact identity, private RAM scope and explicit execution gates. New F1-D2 uses mountinfo exact /tmp tmpfs rw executable and rejects direct scratch/file mounts, then one hash, chmod 700, version only. No execution yet; no code/CI change. Next review F1-D2 result; no F2 until identity verified.
