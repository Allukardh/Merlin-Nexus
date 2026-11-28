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

## Current frontier — F1 PASS; F2 prepared (2026-11-28 BRT)
F0 and F1 complete. Exact preview binary executed successfully on ASUS; see docs/PHYSICAL_F1.md and latest handoff. F2 read-only host-check is next, separately scoped; no repeat transfer/hash or F1 approval. Operator performs command after assent, review before F3. No controller activation, native/legacy changes, installation, cleanup or active probes. Candidate unchanged. Preserve concise evidence-first workflow.

## Simple prompt for a fresh chat
Continue Merlin Nexus from Allukardh/Merlin-Nexus (main). Read START_HERE.md and follow its instructions; preserve our established pace and autonomy. Resume the first incomplete gate in the latest cursor; do not repeat completed observations or approvals. Continue safe independent work as appropriate.

If GitHub is not connected or access fails, say so and request access to this repo or the minimal handoff files. Never invent a commit, CI result or router measurement.

## Latest resume cursor — F1 passed; F2 scope pending
## 2026-11-28 — F1 PASS; first native ASUS execution; F2 prepared, approval pending
Operator supplied F1-D2 console evidence: mount=/tmp fs=tmpfs options=rw,relatime; F1 checksum PASS; actual nexus version JSON commit=f6837fc48594013ac6db5788474f4c499f35e749, stage=offline-preview, version=0.1.0-dev; version_exit=0. The exact SHA-256 gate and chmod 700 succeeded; first native ARM64 execution confirmed, no Entware used. Prior df mount-column rejection resolved by mountinfo. Existing private scratch /tmp/nexus-f1-f6837fc/nexus retained. No transfer, hash repetition, cleanup, install, active probes or legacy changes needed. No code change or new CI; pinned run 46105777842 and artifact 15248445613 unchanged. F1 proves binary identity and launch, not routing, resource acceptance or production. Next F2 only: separately scoped read-only host-check (no native subprocess commands, no file writes per documented contract), use existing verified binary, collect JSON and individual exit code; review before F3 doctor-summary. Operator's prior authorization was version-only; F2 requires explicit operator assent, no repeat F1 approval. Proposed operator command: `/tmp/nexus-f1-f6837fc/nexus host-check; printf 'host_check_exit=%s\n' "$?"`. Stop if network concerns or binary/path changed. Production closed.
