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

## Current frontier — F0–F4 PASS; M5-A hook review (2026-11-28 BRT)
Passive physical diagnostics completed, five repeated pairs passed. Operator requests remaining JFFS hooks reviewed; nine visible, five possible inert legacy remnants and four historical amtm/Diversion hooks. Next M5-A read-only inspection in docs/MIGRATION.md; review actual contents before any deletion. No repeated earlier batteries or transfer, no active probes or production approval. See latest handoff.

## Simple prompt for a fresh chat
Continue Merlin Nexus from Allukardh/Merlin-Nexus (main). Read START_HERE.md and follow its instructions; preserve our established pace and autonomy. Resume the first incomplete gate in the latest cursor; do not repeat completed observations or approvals. Continue safe independent work as appropriate.

If GitHub is not connected or access fails, say so and request access to this repo or the minimal handoff files. Never invent a commit, CI result or router measurement.

## Latest resume cursor — F4 PASS; M5-A pending
## 2026-11-28 — F4 PASS (five pairs); M5-A hook-content review requested
Actual operator F4 log read and parsed: five host-check and five doctor-summary JSON records; all ten exit 0; F4 complete. All host samples metadata complete, arm64/Linux, 4 CPUs, eight native tools, proc/tmpfs/ubifs; no tested write semantics or tool behavior. All doctor summaries discovery_complete/native_audit_ready/checks_passed=true, selected_devices=2, tunnel_count=5, both WAN coverages true, state/journal absent, drift/forwarding not_observed, issue_count=0, packet_delivery_verified=false, apply_enabled=false. Exact candidate unchanged. Actual samples below, columns elapsed_us/self_cpu_us/waited_child_cpu_us/self_peak_rss_kib/child_peak_rss_kib/total_cpu_us:
- host: 218/4106/0/3676/0/4106; 211/3980/0/3696/0/3980; 214/3945/0/3688/0/3945; 210/4001/0/3688/0/4001; 216/3943/0/3688/0/3943.
- doctor: 67034/23851/54857/4576/4576/78708; 71207/23688/56648/4776/4776/80336; 69307/24304/56404/4848/4848/80708; 74906/25406/58068/5012/5012/83474; 71284/23982/57506/5036/4728/81488.
Min/median/max: host elapsed 210/214/218 us, self CPU 3943/3980/4106 us, self RSS 3676/3688/3696 KiB, child CPU/RSS zero. Doctor elapsed 67034/71207/74906 us; self CPU 23688/23982/25406 us; child CPU 54857/56648/58068 us; total CPU 78708/80708/83474 us; self RSS 4576/4848/5036 KiB; child RSS 4576/4776/5012 KiB. Cumulative CPU lifetime and individual peak RSS, not instantaneous load/aggregate memory. Small observational sample, not production workload, soak or packet proof. F0–F4 passive diagnostic batteries completed. No optimization justified solely from these results. Operator has not separately reported backups/client connectivity/Diversion status.
Operator noticed nine files in /jffs/scripts screenshot and requests review of contents and only necessary hooks retained. Screenshot shows wgclient-stop, wgclient-start, services-start, service-event-end, firewall-start all modified 13:22 on 2026-11-28 (during MWG6 removal); services-stop, service-event, dnsmasq.postconf, post-mount predate removal. Actual AVP historical baseline docs/MERLIN_HOOK_BASELINE.md (Allukardh/AVP-vNext main) from 2026-09-22 confirms four scripts: services-stop and post-mount amtm/Entware, service-event and dnsmasq.postconf Diversion; services-start absent then. Current content unknown; five recently modified hooks are potential empty/shebang-only remnants, not proven. M5-A read-only review all regular scripts and byte counts; redact secrets before sending. Do not delete or edit until actual contents reviewed; preserve any third-party/custom functional hooks and shared content. Only remove exact verified inert legacy remnants, with external backup, in later scoped operator batch. No router mutations or code/CI changes this turn; production closed. Next: review M5-A evidence, then prepare targeted cleanup if justified, and choose next Nexus engineering gate after this housekeeping.
