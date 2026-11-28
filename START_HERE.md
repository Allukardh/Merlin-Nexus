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

## Current frontier — M3-A PASS; M3-B + M4 prepared (2026-11-28 BRT)
Both legacy controllers operationally retired, F3 clean. M3-A actual inventory and zero indicators reviewed. Next execute scoped M3-B + M4 from docs/MIGRATION.md only after external backup and client stability confirmed. Do not repeat earlier batteries. No shared hook edits, other addon changes, active probes or production. F4 follows evidence review; pinned preview unchanged.

## Simple prompt for a fresh chat
Continue Merlin Nexus from Allukardh/Merlin-Nexus (main). Read START_HERE.md and follow its instructions; preserve our established pace and autonomy. Resume the first incomplete gate in the latest cursor; do not repeat completed observations or approvals. Continue safe independent work as appropriate.

If GitHub is not connected or access fails, say so and request access to this repo or the minimal handoff files. Never invent a commit, CI result or router measurement.

## Latest resume cursor — M3-B + M4 pending
## 2026-11-28 — M3-A PASS; M3-B + M4 prepared, not performed
Actual M3-A operator log reviewed: /jffs/addons/avp contains only current/previous symlinks into its releases and releases directory; /jffs/addons/merlin-wg-ipv6 contains current symlink into its releases, releases and qa; /tmp/avp contains locks only; /tmp/.mwg6-control.lock is a regular file; /tmp/mwg6 absent. Top-level inventory matches known exclusive legacy components. pidof avpctl and mwg6 both exit=1, no matching process reported. reserved_ipv6_rules=0, filter_mwg6_references=0, mangle_mwg6_references=0, legacy_cron_references=0; M3-A complete. Combined with earlier successful scoped original removals and clean Nexus F3, no active legacy component found in performed checks. External backups and actual client stability still not separately confirmed; operator must have external backup before destructive purge. M3-B removes only the four explicitly inventoried legacy paths, with narrow no-symlink/physical directory and no nested mount guard; no glob deletion or shared hook editing. M4 same batch verifies path absence and runs existing Nexus doctor-summary. Do not rerun original uninstall or remove other addon/native paths. No active probes, new code/CI, Nexus apply or router mutation by assistant. After actual M4 and client stability evidence, prepare F4. Candidate f6837fc48594013ac6db5788474f4c499f35e749 unchanged.
