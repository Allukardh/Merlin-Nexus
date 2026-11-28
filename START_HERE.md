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

## Current frontier — R0-E post-reboot complete; R1 authorization pending (2026-11-28 BRT)
Normal reboot completed; actual log reproduces WGC IPv6 route lookup failures, native two-rule RPDB and four preserved hooks. No repeat of F0–F4 or rank. Next R1 scoped authorization and passive collision/selector preflight, then reviewed temporary local-only marked route proof/rollback if safe. No active probes or production approval. Confirm post-reboot connectivity and addons. Retransferred preview requires one pinned checksum before next execution.

## Simple prompt for a fresh chat
Continue Merlin Nexus from Allukardh/Merlin-Nexus (main). Read START_HERE.md and follow its instructions; preserve our established pace and autonomy. Resume the first incomplete gate in the latest cursor; do not repeat completed observations or approvals. Continue safe independent work as appropriate.

If GitHub is not connected or access fails, say so and request access to this repo or the minimal handoff files. Never invent a commit, CI result or router measurement.

## Latest resume cursor — R0-E complete; R1 authorization pending
## 2026-11-28 — R0-E post-reboot differential complete; R1 authorization pending
Operator performed normal reboot and supplied actual R0-E terminal log. Uptime at observation 6 minutes; load averages 0.04/0.19/0.11. wg show interfaces lists wgc1–5 (presence only, not verified handshake or packet delivery). Exact IPv6 RPDB rows: 0: from all lookup local; 32766: from all lookup main. For 2606:4700:4700::1111, ppp0 bound lookup exit=0 selected_device=ppp0; all five wgcN bound lookups exit=2 with RTNETLINK answers: Network is unreachable. Same observed behavior as pre-reboot. /jffs/scripts still lists only dnsmasq.postconf, post-mount, service-event, services-stop. R0-E complete. Volatile legacy residue hypothesis substantially weakened; not exhaustive exclusion of persistent state, native service readiness or other causes. No additional route changes or active probes. Operator reports retransfer of same preview to original RAM path and log shows chmod 700; checksum/identity of retransferred bytes not yet verified this boot; perform one pinned destination SHA-256 before next Nexus execution (no need for this shell-only R1). Prior candidate and CI unchanged. Post-reboot client connectivity, tunnel connectivity and amtm/Diversion operational confirmation outstanding. Next: obtain R1-specific authorization (not implied by reboot or log), prepare narrowly scoped passive collision/selector preflight, temporary local-only marked IPv6 route lookup and exact rollback for WGC1/one target; no traffic, no persistent changes, no actual rule installation until prerequisites proven. No new code/CI, production closed. No repeat F0–F4 or full rank.
