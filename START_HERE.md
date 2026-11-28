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

## Current frontier — M5-A PASS; M5-B prepared (2026-11-28 BRT)
F0–F4 complete. Actual hook contents reviewed; five 10-byte shebang-only files, four functional amtm/Diversion integrations. Operator reports Diversion and amtm OK. Next targeted M5-B from docs/MIGRATION.md, preserve four functional hooks and external backup. No repeat diagnostics or transfer, no production approval. See latest cursor.

## Simple prompt for a fresh chat
Continue Merlin Nexus from Allukardh/Merlin-Nexus (main). Read START_HERE.md and follow its instructions; preserve our established pace and autonomy. Resume the first incomplete gate in the latest cursor; do not repeat completed observations or approvals. Continue safe independent work as appropriate.

If GitHub is not connected or access fails, say so and request access to this repo or the minimal handoff files. Never invent a commit, CI result or router measurement.

## Latest resume cursor — M5-A PASS; M5-B pending
## 2026-11-28 — M5-A PASS; M5-B targeted empty-hook cleanup prepared
Operator explicitly reports Diversion and amtm OK. Actual M5-A console log inspected: all nine scripts listed, five (firewall-start, service-event-end, services-start, wgclient-start, wgclient-stop) each exactly 10 bytes and body #!/bin/sh with terminating newline only. Inert remnants, safe candidates for targeted removal after preserving external copy; no functional code to retain. Other four contain active expected historical integration: dnsmasq.postconf 74 bytes (Diversion post-conf), service-event 102 bytes (Diversion webui), post-mount 65 bytes (amtm mount-entware), services-stop 59 bytes (amtm rc.unslung stop). Preserve all four unchanged. Do not infer historical hash equality solely from visible content. Operator requested clean JFFS with only necessary hooks. M5-B proposed batch checks all five remain ordinary non-symlink files and exactly shebang-only, then deletes precisely these five and lists remaining hooks. No broad deletion, no alteration to four necessary scripts, no reboot. Copy the five files externally first if not covered by existing backup. Backup status not separately confirmed. After actual output, M5 can close; F0–F4 already PASS, no repeated diagnostic necessary absent changes to functional code. No router mutation by assistant, no code/CI change, production still closed. Next review M5-B result and continue next engineering gate.
