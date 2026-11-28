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

## Current frontier — R1-A reviewed; R1-B/C prepared (2026-11-28 BRT)
R1 authorized. Actual R1-A evidence supports scoped experimental mark 0x40000000 and priorities 10000/10001, exact local-origin target only. Next operator executes reversible shell proof in docs/PHYSICAL_READ_ONLY.md; no traffic, no code, no production. Verify actual rollback before next stage.

## Simple prompt for a fresh chat
Continue Merlin Nexus from Allukardh/Merlin-Nexus (main). Read START_HERE.md and follow its instructions; preserve our established pace and autonomy. Resume the first incomplete gate in the latest cursor; do not repeat completed observations or approvals. Continue safe independent work as appropriate.

If GitHub is not connected or access fails, say so and request access to this repo or the minimal handoff files. Never invent a commit, CI result or router measurement.

## Latest resume cursor — R1-A reviewed; R1-B/C pending
## 2026-11-28 — R1-A PASS for observed scope; R1-B/C reversible route simulation prepared
Actual R1-A attachment read directly (5924 characters). IPv4 RPDB priorities 0,20 (table 8437),11210/11211 (two selected clients lookup wgc1), two 12215 prohibit rules,32766,32767; no mark selectors observed. IPv6 RPDB exactly local priority 0 and main 32766. Both mangle tables show five PREROUTING and five POSTROUTING WGC rules each setting only bit 0x1/0x1, built-in ACCEPT policies, no other mark operations in filtered output. All five WG fwmarks off. WGC1 table prefixes ::/3, 2000::/4, 3000::/4, fc00::/7 and one specific DNS host route, all wgc1. Native ip help advertises fwmark/mask, iif/oif, pref, lookup and route get mark/oif; prohibit action not explicitly in help but normal iproute2 action and observed IPv4 policy. Must physically prove. Chosen experimental full-mask mark 0x40000000/0xffffffff and priorities 10000 (lookup) /10001 (prohibit) absent in observed rules, distinct from bit 0x1; not permanent mark allocation or exhaustive collision proof. Restrict to iif lo, exact IPv6 target /128. No socket traffic. R1-B/C use one operator shell batch with exact baseline verification, guard first, verify marked blocked and unmarked WAN, lookup second, verify marked WGC1 both with and without oif, unmarked WAN; trap cleanup removes lookup before guard, verifies original rule list and WAN route. If lookup removal fails leave guard, report rather than widening removal; no flush, no broad deletes. SIGKILL/power failure not covered by shell trap; reboot clears temporary rules, never use persistent startup. No claim of actual socket binding/packet delivery or all possible mark producers. Check current rules/mark observations unchanged before addition; stop on unsupported syntax or changed evidence. No new code/CI, no binary invocation. Explicit R1 authorization already received, no repeat request. Next inspect actual result and cleanup, separately scope actual marked socket traffic.
