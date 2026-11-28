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

## Current frontier — legacy retirement complete; F4 prepared (2026-11-28 BRT)
M0–M4 completed scoped legacy retirement; F0–F3 pass. Actual M4 clean doctor-summary, zero issues, all five legacy paths absent. Next F4 five sequential passive diagnostic pairs in latest docs/PHYSICAL_READ_ONLY.md. Confirm network/Diversion status and external backup availability alongside result. No repeated checks/transfer, no code change, no active probes or production. Review F4 before advancing.

## Simple prompt for a fresh chat
Continue Merlin Nexus from Allukardh/Merlin-Nexus (main). Read START_HERE.md and follow its instructions; preserve our established pace and autonomy. Resume the first incomplete gate in the latest cursor; do not repeat completed observations or approvals. Continue safe independent work as appropriate.

If GitHub is not connected or access fails, say so and request access to this repo or the minimal handoff files. Never invent a commit, CI result or router measurement.

## Latest resume cursor — M4 passed; F4 prepared
## 2026-11-28 — M3-B/M4 PASS; legacy retirement completed; F4 prepared
Actual operator log: M3-B PASS; all five exact paths absent (/jffs/addons/avp, /jffs/addons/merlin-wg-ipv6, /tmp/avp, /tmp/.mwg6-control.lock, /tmp/mwg6). M4 doctor-summary exit=0; schema=1, discovery_complete=true, native_audit_ready=true, selected_devices=2, tunnel_count=5, wan4_coverage=true, wan6_coverage=true, state/journal absent, drift/forwarding not_observed, issue_count=0, checks_passed=true, packet_delivery_verified=false, apply_enabled=false. Usage elapsed_us=70303; self user_cpu_us=17320 system_cpu_us=6495 peak_rss_kib=4272; waited_children user_cpu_us=21602 system_cpu_us=33219 peak_rss_kib=4272; both observed=true, cumulative_cpu_and_peak_rss=true. CPU sum=78636 us; not simultaneous aggregate RSS. Prior clean sample 70385 us (82 us difference); two clean samples, not a distribution or causal benchmark. Legacy scoped runtime retirement and file purge verified; external backups and actual client connectivity/Diversion behavior not separately confirmed by operator log. Request operator confirmation alongside F4 result; do not claim client packet delivery. No need to repeat legacy checks, hash or transfer while same private RAM binary remains. Candidate f6837fc48594013ac6db5788474f4c499f35e749, run 46105777842, artifact 15248445613 unchanged. F4 prepared: five sequential host-check/doctor-summary pairs with 1s interval between pairs, one process at a time; report all output and individual exit codes; stop on nonzero or network concerns. Operator assent by execution; only if network stable. No active probes, apply, installation, cleanup or new CI/code. Compute ranges and medians for elapsed, self CPU, waited-child CPU and individual peak RSS after actual log; no speculative performance acceptance thresholds. Production closed. Next after F4 evidence: review physical-read-only acceptance and roadmap, prepare separately scoped next offline/physical steps; do not infer production approval.
