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

## Current frontier — early legacy retirement authorized; M0 (2026-11-28 BRT)
F0–F2 PASS, F3/F3-B evidence recorded. Operator explicitly requests removal of AVP-vNext and MWG6 before Nexus activation. Next read docs/MIGRATION.md latest M0: private external backups, read-only installed legacy identity/status, then reviewed scoped original removal procedures. Do not repeat F3-B; no automatic purge, no Nexus apply. Candidate unchanged, F4 deferred until after removal and audit review. Preserve all native and other addon settings.

## Simple prompt for a fresh chat
Continue Merlin Nexus from Allukardh/Merlin-Nexus (main). Read START_HERE.md and follow its instructions; preserve our established pace and autonomy. Resume the first incomplete gate in the latest cursor; do not repeat completed observations or approvals. Continue safe independent work as appropriate.

If GitHub is not connected or access fails, say so and request access to this repo or the minimal handoff files. Never invent a commit, CI result or router measurement.

## Latest resume cursor — M0 prepared; legacy retirement authorized
## 2026-11-28 — F3-B reviewed; operator authorizes early legacy removal; M0 prepared
F3-B actual output: exit=2, 14 issues: one private/unknown issue, one legacy cron, two legacy firewall findings (ip6tables/filter and mangle), five potential mark conflicts --set-xmark 0x10000/0xf0000, five legacy hooks (firewall-start, wgclient-start, wgclient-stop, service-event-end, services-start). No attribution of the unknown issue or exact ownership from count alone. Operator explicitly requests removing AVP-vNext and MWG6 now, before Nexus activation; supersedes eventual-only timing. Native ISP IPv6 may resume for selected clients during the gap; no promise of leak protection or imminent production readiness. Preserve native Merlin, VPN Director, WGC/DNS/kill switch, amtm/Diversion/Entware and reference repos. Read actual legacy source: Allukardh/AVP-vNext cmd/avpctl/main.go implements lifecycle remove then restore-base (exact recorded owned rules under lock); Allukardh/Merlin-WireGuard-IPv6 tools/maintenance/uninstall.sh requires preflight exact five hooks and readable status, lifecycle disable --apply, remove --apply, lifecycle remove --apply, postchecks before purge. Script uses command -v unavailable in current shell, so plan direct original installed binaries only after M0 review; no blind run/purge. Backup externally first (NVRAM/JFFS/USB as applicable, legacy releases, hooks, native baseline; private, never upload); verify actual installed versions/status and no active writer. M0 read-only inventory and backup are next; removal/purge separate dependent steps with operator executing, no repeated approval for already authorized legacy retirement, but do not bypass safety or infer Nexus production approval. No router mutation in this turn; no code/CI change. F4 deferred until post-retirement F3 rerun and remaining issue investigation. Existing verified preview unchanged.
