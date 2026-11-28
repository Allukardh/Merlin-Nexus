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

## Current frontier — R0-C complete; R0-D passive source investigation (2026-11-28 BRT)
R0-B split routes confirmed. R0-C WAN lookups pass but ICMP fails; all ten WGC IPv6 bound route lookups exit 2, no tunnel pings. Next R0-D passive source/policy lookup in docs/PHYSICAL_READ_ONLY.md; no added rules or probes, no production. Candidate unchanged. Operator confirms WGC5 Smart Routing USA.

## Simple prompt for a fresh chat
Continue Merlin Nexus from Allukardh/Merlin-Nexus (main). Read START_HERE.md and follow its instructions; preserve our established pace and autonomy. Resume the first incomplete gate in the latest cursor; do not repeat completed observations or approvals. Continue safe independent work as appropriate.

If GitHub is not connected or access fails, say so and request access to this repo or the minimal handoff files. Never invent a commit, CI result or router measurement.

## Latest resume cursor — R0-C reviewed; R0-D prepared
## 2026-11-28 — R0-C complete; bound IPv6 lookup blocked; R0-D prepared
Actual latest R0-C terminal attachment inspected: ppp0 both target route_exit=0, bound_route=yes, source_class=public-range; each ping6_exit=1 with one transmitted, zero received, 100% loss. All ten wgc1–5/target route lookups exit=2; no tunnel pings sent. R0-C complete. Thus split-prefix coverage mismatch is confirmed but correcting it alone cannot enable tunnel measurement. Exact lookup errors omitted by prior collector; no proof of cause. Historical MWG6 source-policy experiment is context, not permission to install rules now. Current operator explicitly confirms BR#47 (wgc5) uses Smart Routing via USA, screenshot tooltip corroborates; plausible latency explanation, not reason for hardcoded penalty. No private screenshot/account data stored. Reviewed current health/tcp.go: optional TCP corroboration also requires same route-get oif and won't resolve unproven binding; do not run yet. R0-D passive query tests explicit source lookup and source+oif for one existing public target, native policy-rule selector counts and duplicate assigned IPv6 sources (no raw addresses). Report actual lookup error category; no ping, TCP, policy additions, route writes or network changes. If source-only lookup picks wrong device, do not treat as valid. Source+oif success would still require separately verified binding/socket behavior, not proof of forwarded traffic. Native IPv6 client connectivity not separately confirmed. Exact preview unchanged, no code/CI changes; production closed. Earlier F0–F4 and legacy cleanup remain complete. Next after R0-D: decide bounded measurement design and separate public coverage semantics, preserve full default/transaction guarantees. Do not weaken unknown handling or invent source binding proof.
