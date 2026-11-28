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

## Current frontier — M1/M2 and clean F3 PASS; M3-A prepared (2026-11-28 BRT)
Both legacy runtime retirements succeeded; native doctor-summary now 0 issues, exit 0. Existing preview remains unchanged, F0–F3 pass scoped diagnostics. Next M3-A residual inventory in docs/MIGRATION.md, confirm external backup and client stability, then reviewed targeted purge. No repetition of retirement or transfer, no purge before review, no production or active probes. M4 and F4 follow.

## Simple prompt for a fresh chat
Continue Merlin Nexus from Allukardh/Merlin-Nexus (main). Read START_HERE.md and follow its instructions; preserve our established pace and autonomy. Resume the first incomplete gate in the latest cursor; do not repeat completed observations or approvals. Continue safe independent work as appropriate.

If GitHub is not connected or access fails, say so and request access to this repo or the minimal handoff files. Never invent a commit, CI result or router measurement.

## Latest resume cursor — M1/M2 and clean F3 PASS; M3-A pending
## 2026-11-28 — M1/M2 PASS; F3 clean-baseline PASS; M3 residual inventory prepared
Operator actual M1/M2 log: AVP restore-base returned removed_rules=0, state_reset=true. MWG6 lifecycle disable returned Enabled=false and all five hooks still exact, remove --apply returned removed=true, lifecycle remove returned Enabled=false and all five hooks Exists=true Installed=false Exact=false. Both command PASS labels observed. Subsequent actual Nexus doctor-summary exit=0, schema 1, discovery_complete=true, native_audit_ready=true, selected_devices=2, tunnel_count=5, WAN4/WAN6 coverage true, state/journal absent, drift/forwarding not_observed, issue_count=0, checks_passed=true, packet_delivery_verified=false, apply_enabled=false. All 14 prior issues disappeared; exact cause of the previously redacted issue is not known. F3 passes its clean native audit scope, not packet/production acceptance. Usage elapsed_us=70385; self user_cpu_us=20171 system_cpu_us=3361 peak_rss_kib=4268; waited children user_cpu_us=15757 system_cpu_us=41571 peak_rss_kib=4268; observed=true cumulative_cpu_and_peak_rss=true. Total CPU 80860 us vs previous 127440; elapsed 46.1% lower in one before/after sample, no causal benchmark or runtime budget. No code/CI change; pinned preview unchanged. M3-A next: inventory only known legacy exclusive persistent/runtime paths, check named processes and remaining priority/chain/cron indicators, without printing raw network data; do not remove shared hooks or purge until inventory and external backup confirmed. Operator executed conditional retirement but backup availability and actual client connectivity remain not separately confirmed. No purge yet. M4 final audit after purge, F4 repeats thereafter; no active probes or Nexus apply authorized. Production closed.
