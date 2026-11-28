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

## Current frontier — R3 physical PASS; R4 evidence model and passive WAN audit (2026-11-28 BRT)
R3 12/12 cells passed safety and rollback, all five WGC connected to both endpoints, WAN timed out both. Do not repeat R3. Next passive WAN source/firewall audit R4-A in docs/R4_IPV6_EVIDENCE.md and offline target-specific measurement evidence design; keep WAN uncertainty, full-default semantics, no ranking/production activation.

## Simple prompt for a fresh chat
Continue Merlin Nexus from Allukardh/Merlin-Nexus (main). Read START_HERE.md and follow its instructions; preserve our established pace and autonomy. Resume the first incomplete gate in the latest cursor; do not repeat completed observations or approvals. Continue safe independent work as appropriate.

If GitHub is not connected or access fails, say so and request access to this repo or the minimal handoff files. Never invent a commit, CI result or router measurement.

## Latest resume cursor — R3 PASS; R4-A passive audit
## 2026-11-28 — R3 physical PASS; WAN-specific uncertainty isolated
Actual mounted terminal file RT-AX88U_Pro-5EE0.local (8854 bytes) read directly; parsed 12 JSON reports and checked terminal lines, not inferred. Exact R3 binary hash verified; 12/12 dial_invoked, preflight_passed, socket_options_verified, postflight_passed all true; apply_enabled and forwarded_client_verified false throughout. 10 guarded tunnel cells guard_exit=2 Permission denied, marked and bound route matched selected WGC and unmarked ppp0 remained. Twelve cell baseline restored markers, ten tunnel cell exit=0; final exact native rules 0 local and 32766 main, R3 complete cells=12, R3 baseline restored, no STOP. R3 authorized scope exhausted. One sample per endpoint/path; durations in microseconds (Cloudflare, Google), status:
- ppp0 timeout 3000138, 3001285 (3s bound attempts, not latency).
- wgc1 connected 40450, 40462 (mean 40456).
- wgc2 connected 40482, 40507 (mean 40494.5).
- wgc3 connected 42737, 43019 (mean 42878).
- wgc4 connected 42564, 42036 (mean 42300).
- wgc5 connected 171403, 171807 (mean 171605).
Total diagnostic elapsed_us per same order: 3028241,3029282,76275,73404,74448,72584,69681,71615,72330,71699,199910,201044. Sum 7040513us excludes shell and inter-cell operations, not batch wall time. Median (elapsed minus connect) 29450us includes admin/socket overhead; not CPU or pure command time. Prior WGC5 Smart Routing USA and IPv4 ~170ms consistent, not causal proof or artificial score penalty. All WGC success supports marked bound local socket architecture; independent wire egress, forwarding and sustained service quality not proven. WAN has both ICMP loss from R0 and current TCP timeout despite route/socket proof; do not declare ISP outage, hard-down, quarantine or client failure. Native source/prefix/firewall or upstream path may contribute. Do not repeat R3 without a reason.
Next R4-A passive WAN source/policy/firewall structural inspection prepared in docs/R4_IPV6_EVIDENCE.md. Read only, no packets/mutations, sanitized addresses, no raw rule dump. It is an independent diagnostic branch, not prerequisite to building safe tunnel measurement model. Structural firewall summaries are not proof of effective verdicts; exact source textual matching is conservative. No client VPN changes. After results, continue offline R4 evidence model: distinguish target-specific prefix presence, actual marked route proof, socket proof, connected/refused/timeout/local failure, freshness, and independent per-protocol metrics. Preserve discovery.Routes.Coverage full-default semantics; do not promote 2000::/3 to ::/0. Design fail-closed target prefix evaluation with longest-prefix/negative/multipath/ambiguity and exact read evidence, separately scoped to measurement, not planner transaction eligibility. Never convert TCP connect duration into ICMP RTT/jitter/loss or convert single/dual target timeouts into automatic hard-down. No broadening of live CLI or production. Future service endpoint discovery/shared cache priorities unchanged. CI-only optimization and R3 CI green; this round docs only, one commit, no technical run required. No new physical mutation authorization requested.
