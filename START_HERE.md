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

## Current frontier — R1 authorized; R1-A passive preflight (2026-11-28 BRT)
Post-reboot network, VPNs, Diversion and amtm confirmed OK by operator. R1 explicitly authorized within temporary local-only route-lookup scope. Next review R1-A actual collision and syntax evidence, then prepare exact reversible rule pair without asking again for the same scope. No traffic, persistent changes, or production. Preview unchanged; verify checksum before next binary execution only.

## Simple prompt for a fresh chat
Continue Merlin Nexus from Allukardh/Merlin-Nexus (main). Read START_HERE.md and follow its instructions; preserve our established pace and autonomy. Resume the first incomplete gate in the latest cursor; do not repeat completed observations or approvals. Continue safe independent work as appropriate.

If GitHub is not connected or access fails, say so and request access to this repo or the minimal handoff files. Never invent a commit, CI result or router measurement.

## Latest resume cursor — R1 authorized; R1-A preflight prepared
## 2026-11-28 — R1 explicitly authorized; R1-A passive collision preflight prepared
Operator explicitly confirms network, VPNs, Diversion and amtm OK after reboot and authorizes R1 within prior scope: temporary local-only IPv6 routing proof for WGC1 and one existing target, no active traffic, remove exact temporary rules afterwards. Authorization is sufficient for this bounded proof, not active packet probes, production installation, persistent hooks, broad route modifications or a daemon. First R1-A passive preflight collects current IPv4/IPv6 policy rules, mangle MARK/CONNMARK and mark-match statements, native WireGuard fwmarks, target-specific routing table shape and ip rule/route-get help to verify selector/action syntax. No addresses/keys from WireGuard configuration; do not upload full NVRAM or VPN config. Exact mark/mask and priority not chosen until actual output reviewed; no blind reservation or changes based on historical marks. If preflight cannot establish collision-free scope or firmware support, stop before insertion. Design: exact local-origin + destination + mark, terminal guard first and lookup second, exact removal in reverse order with rollback, prove baseline and marked route lookup; no packets. Existing RAM preview not invoked, checksum deferred to first actual binary execution. No repeat passive F0–F4, no code change, no new CI. Production gate closed.
