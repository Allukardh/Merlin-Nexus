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

## Current frontier — M0 inventory PASS; M1/M2 conditional (2026-11-28 BRT)
F0–F2 PASS, F3/F3-B evidence recorded. M0 legacy identity/status confirmed exact deployed releases, AVP automation absent and MWG6 active with exact five hooks. Next conditional M1/M2 commands in docs/MIGRATION.md, only after operator confirms external backup and interim native IPv6 exposure acceptable. No repeat inventory or approval of retirement; no purge before post-removal verification. Existing Nexus candidate unchanged; F4 deferred. Preserve all native and other addon settings.

## Simple prompt for a fresh chat
Continue Merlin Nexus from Allukardh/Merlin-Nexus (main). Read START_HERE.md and follow its instructions; preserve our established pace and autonomy. Resume the first incomplete gate in the latest cursor; do not repeat completed observations or approvals. Continue safe independent work as appropriate.

If GitHub is not connected or access fails, say so and request access to this repo or the minimal handoff files. Never invent a commit, CI result or router measurement.

## Latest resume cursor — M0 inventory PASS; M1/M2 prepared
## 2026-11-28 — M0 inventory PASS; M1/M2 prepared conditional on backup and interim IPv6 acceptance
Actual M0 operator log: AVP 0.6.0-dev ebefa532bb34 linux/arm64, built 2026-09-23; binary_ready=true, hook_installed=false, hook_exact=false, cron_present=false, cron_exact=false; current release 0.6.0-dev and previous 0.5.1-dev dec4dc3e1071. MWG6 0.2.0-dev 7c4a7c4961124ac0b01688f3bc110486aaa61b7b, BinaryReady=true, Enabled=true, all five known hooks Exists/Installed/Exact=true, status exit=0. All M0 commands returned 0. Operator did not separately confirm external backup or temporary native IPv6 acceptance in uploaded log. Source at exact deployed refs checked: AVP lifecycle already absent, restore-base clears recorded owned rules under control lock and resets state; MWG6 lifecycle disable, remove and lifecycle remove require --apply and use common lock. Prepared concise conditional M1/M2 sequence using installed Go binaries, no kit transfer, no duplicate AVP lifecycle removal while already absent. Execute only once operator has verified external backups (settings, JFFS/releases/shared hooks, USB as applicable) and accepts possible native ISP IPv6 during gap; local IPv4 SSH, no competing manual changes. No purge yet. Stop at first error; inspect evidence before retrying. Following successful removal, run existing Nexus doctor-summary to establish post-removal baseline, even if blocked; then review absence of legacy objects and residual paths before M3 scoped purge. No mutation yet, no code/CI changes, Nexus production closed.
