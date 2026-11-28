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

## Current frontier — F0 technical PASS (2026-11-28 BRT)
Initial F0 and F0-B have been executed and reviewed. Do not repeat them. Native /tmp tmpfs and /usr/bin/sha256sum confirmed; stat and command absent, native alternatives adequate. Current network stability and explicit MWG6/AVP/other adaptive controller status are the remaining F0 admission evidence. Operator reports fixed USB/Entware and Diversion, optional auxiliary resource only; no mandatory dependency or changes. After current status and separate F1 approval, choose actual transfer method, verify exact artifact on workstation, recheck /tmp capacity and create fresh private RAM scratch directory, transfer only verified nexus, verify checksum and execute version only. Review before F2 host-check. No installation, controller activation, legacy changes or production authorization. Frozen candidate f6837fc48594013ac6db5788474f4c499f35e749, CI 46105777842 SUCCESS, artifact 15248445613. Deferred service-aware measurement remains deferred. See handoff and PHYSICAL_F0.md.

## Simple prompt for a fresh chat
Continue Merlin Nexus from Allukardh/Merlin-Nexus (main). Read START_HERE.md and follow its instructions; preserve our established pace and autonomy. Resume the first incomplete gate in the latest cursor; do not repeat completed observations or approvals. Continue safe independent work as appropriate.

If GitHub is not connected or access fails, say so and request access to this repo or the minimal handoff files. Never invent a commit, CI result or router measurement.

## Latest resume cursor — F0 technical PASS; operator admission outstanding
## 2026-11-28 — F0-B native technical checks PASS; operator admission outstanding
F0-B supplied by operator: all five calls exit 0. /tmp and /tmp/mnt exist; /proc/mounts identifies / as squashfs and /tmp as tmpfs, and reports two tmpfs entries for /tmp/mnt. type and which both identify /usr/bin/sha256sum; BusyBox v1.25.1 sha256sum --help succeeded. Initial missing stat/command are native shell utility limitations, not missing kernel functionality or missing checksum support. Use /tmp directly, not /tmp/mnt, for a prospective fresh private scratch directory; verify current free space/mount and checksum operation before transfer/launch. Earlier df associated /tmp with /tmp/mnt, so do not assert exact /tmp capacity without rechecking. No writes or binary execution yet; no filesystem durability or resource acceptance inferred. Operator reports permanently attached USB drive with Entware available and Diversion installed; optional auxiliary tooling permitted if truly needed, no mandatory Entware dependency and no USB/Entware/Diversion changes. No installation needed for F0. Current network stability and MWG6/AVP/other adaptive controller status still need explicit operator statement (Diversion report is not proof of legacy status). F0 technical admission passes; full admission pending that statement. Then obtain separate F1 scope for workstation verification, newly created private RAM directory, transfer of exact pinned binary only, checksum and version-only execution. Transfer method to match operator's actual client. No host-check until version reviewed. Candidate f6837fc48594013ac6db5788474f4c499f35e749, CI 46105777842, artifact 15248445613 unchanged; no new code/CI or active probes. Production closed.
