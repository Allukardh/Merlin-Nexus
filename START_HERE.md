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

## Current frontier — F2 PASS; F3 prepared (2026-11-28 BRT)
F0, F1 and F2 complete. Existing exact preview on ASUS passed host-check, all metadata observed, first usage sample recorded in latest handoff. F3 one doctor-summary read-only invocation is next, separately scoped; no repeat transfer/hash or completed gates. Review results before F4. No controller activation, legacy changes, install, cleanup or active probes. Candidate unchanged. Preserve concise evidence-first workflow.

## Simple prompt for a fresh chat
Continue Merlin Nexus from Allukardh/Merlin-Nexus (main). Read START_HERE.md and follow its instructions; preserve our established pace and autonomy. Resume the first incomplete gate in the latest cursor; do not repeat completed observations or approvals. Continue safe independent work as appropriate.

If GitHub is not connected or access fails, say so and request access to this repo or the minimal handoff files. Never invent a commit, CI result or router measurement.

## Latest resume cursor — F2 passed; F3 scope pending
## 2026-11-28 — F2 PASS; first host-check physical sample; F3 prepared
Operator executed existing verified /tmp/nexus-f1-f6837fc/nexus host-check and supplied complete JSON and host_check_exit=0. Host schema 1, linux, binary/kernel arm64, expected_arm64=true, cpu_count=4. All eight executable candidates found (ip,wg,nvram,iptables,ip6tables,cru,ping,ping6). All three filesystem roles observed: proc=proc, runtime=tmpfs, persistent=ubifs, each read_only=false; proc_descriptor_directory_observed=true, all_metadata_observed=true. Correct boundaries filesystem_write_semantics_tested=false, native_tool_behavior_tested=false, apply_enabled=false. Usage sample elapsed_us=1359; self observed user_cpu_us=3569 system_cpu_us=1784 peak_rss_kib=3664; waited_children observed user/system/peak RSS all zero; cumulative_cpu_and_peak_rss=true. CPU/RSS are process lifetime cumulative/peak, elapsed is internal diagnostic before output; not directly comparable windows, not aggregate memory or production cycle timing. One sample only, no performance budget or packet proof. No Entware used, no code/CI change, no configuration mutation indicated. Candidate f6837fc48594013ac6db5788474f4c499f35e749, run 46105777842, artifact 15248445613 unchanged. Next F3 only: operator assent for one read-only doctor-summary invocation on existing verified binary; native read commands with bounded context and possible incidental route lookup effects; no rank/ping, apply, writes, install, legacy change or cleanup. Command `/tmp/nexus-f1-f6837fc/nexus doctor-summary; printf 'doctor_summary_exit=%s\n' "$?"`. Review JSON and exit code, including nonzero as evidence; no automatic repair or repeat until reviewed. No full doctor output requested. F4 repeats only after F3 review. Production closed.
