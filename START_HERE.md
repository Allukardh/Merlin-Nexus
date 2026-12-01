# START HERE — Merlin Nexus continuity (Chat / Work / Codex)

Canonical repository: Allukardh/Merlin-Nexus, main. Independent successor to AVP-vNext and MWG6. This repo, not a chat export, local container or session memory, is the portable source of continuity.

## Current frontier

**RESUME OFFLINE — operator accepts degraded IPv4-only native WAN; native dual-stack validation deferred.** G5-P6R shows common ISP/upstream path failure, not exact root cause. Operator elects not to depend on NOC, alternative tunnel or ISP replacement. Outside VPN: native IPv4 internet, no external IPv6 while WAN IPv6 unavailable. Healthy VPN: coordinated IPv4+IPv6 unchanged. Design explicit protected degraded WAN mode for managed fallback, preserve LAN IPv6/local services and ownership boundaries; no global disable or silent mixed egress. Native dual-stack capability retained; design automatic recovery detection and guarded restoration after initial physical acceptance, without ISP/operator dependency at runtime. Until initial gate passes, detect/report only where safe; no automatic release. G5-P6R evidence preserved; native marked admission and production still closed. Resume from `work/g5-integrated` b9811321 CI 46335344771: first offline review/design of family health, explicit fallback and automatic recovery policy, affected lifecycle/recovery gates; confirm Proton path independently before physical claims. See [handoff](docs/CHAT_HANDOFF.md).

Current offline candidate: VERIFIED plan-to-journal `a2c24706` on `work/wan-capability-plan-journal`, CI 46552768682 SUCCESS 12/12 artifact 15441054834, 329s. Verified binary SHA256 19d68e672ecff225b3584a49ed43ef36d5915873b40c769e5d3a464c1d25ec30 from exact verify log (archive not downloaded). Docs-only consolidation on main: docs/WAN_CAPABILITY_ACCEPTANCE.md (copied exact technical matrix) and docs/WAN_NEXT_PHYSICAL_GATE.md (review historical actual evidence, smallest new positive forwarded VPN IPv4/IPv6 observation using existing Entware tcpdump; no new binary required). Next requires separately scoped operator capture approval and current already-VPN client/WGC confirmation, then instantiate bounded command. No repeat ISP diagnosis, no config change/native producer/dispatcher/admission. Permanent engineering rule 03c4669d.

## Mandatory fast startup

1. Read [AGENTS.md](AGENTS.md), [standing working agreement](docs/WORKING_AGREEMENT.md), and [continuity standard](docs/PROJECT_CONTINUITY_STANDARD.md). Preserve the operator's existing broad offline authorization, methodology and tone.
2. Before any physical shell procedure, read [canonical native tool inventory](docs/MERLIN_NATIVE_TOOLS.md); do not assume generic BusyBox options or Entware availability.
2a. Read the compact [current handoff](docs/CHAT_HANDOFF.md); verify live main HEAD, working tree/diff and CI/artifact for the exact technical SHA. Reconcile changes since the checkpoint before acting. Never reset newer work.
3. Read the relevant actual source/tests and targeted sections of [R4_TCP_CONTAINMENT.md](docs/R4_TCP_CONTAINMENT.md), [R4_IPV6_EVIDENCE.md](docs/R4_IPV6_EVIDENCE.md), [STATUS.md](STATUS.md), [ROADMAP.md](ROADMAP.md). Follow the first unfinished dependency, not a stale historical heading.
4. Consult [ARCHITECTURE.md](ARCHITECTURE.md), [CONTINUITY_LOG.md](docs/CONTINUITY_LOG.md), [SERVICE_AWARE_MEASUREMENT.md](docs/SERVICE_AWARE_MEASUREMENT.md), migration and physical notes when relevant. Do not reload all duplicated historical logs each round. Old START_HERE full text is retained in the [immutable previous revision](https://github.com/Allukardh/Merlin-Nexus/blob/70f38369ef1f4c10f2e57b83ba4870e0f3515b7d/START_HERE.md); historical handoff likewise [here](https://github.com/Allukardh/Merlin-Nexus/blob/70f38369ef1f4c10f2e57b83ba4870e0f3515b7d/docs/CHAT_HANDOFF.md). Git history is not deleted.

## Permanent engineering principle
Evolve through generalization, not accumulation. The new capability lifecycle is intended to replace superseded dual-stack-only decisions after validation, not become a second permanent operating mode or a Slimnet-specific fix. Retain healthy dual-stack, explicit degraded behavior, verified recovery and a single policy owner. Follow the detailed rule in the standing agreement, including retirement conditions for transitional duplication.

## Resume, not restart

"continue", "pd continuar", "adianta o que puder" and equivalent mean do the next safe offline work, not merely describe it. Maximize coherent independent progress and validation; avoid unnecessary permission prompts, redundant polling, duplicate builds, repeated physical tests and speculative layers. No artificial slowdown, no weakened safety checks. Report in Brazilian Portuguese with technically useful explanations, actual results, decisions and limitations, exact refs and next gate. Friendly and collaborative tone; continuity is engineering, not a persona promise.

## Work / Codex / credit-safe handoff

The operator has returned from Work to ordinary Chat because of its usage limits, and may switch environments again at any time. The same standing methodology and recoverable checkpoints apply in all environments. Prefer High reasoning if available; use more effort only when justified. Never assume access to account quotas, time remaining, local files, live router or background execution. Start with a durable PREPARED checkpoint; preserve each meaningful intermediate result remotely before starting the next substantial batch. Never leave the only recoverable source in a local worktree, temporary file, unfinished tool call or chat. Keep candidate commits reachable by a named remote ref if they cannot be promoted safely; record exact SHA, base, branch, test state, blockers and next atomic action. Follow the actual CI policy (technical branch pushes can trigger CI; do not weaken or bypass tests to conserve credits). Checkpoint early and often enough to survive abrupt cutoff, not just at the end. Do not wait for a quota warning; no promise of future completion. See continuity standard for the complete procedure.

Offline work and GitHub commits are authorized within the agreed scope. Physical commands are executed by the operator after specific scope approval; Work/browser/computer access does NOT expand authorization. No installation, production, marked pilot, traffic capture, remote router login or policy mutation without the corresponding gate. No secrets or raw terminal logs in Git. No repeat of G5-P0/P1, F0–R3 or legacy removal just because the chat changed.

## Minimal new-session prompt

Continue Merlin Nexus from Allukardh/Merlin-Nexus (main). Read START_HERE.md and follow the standing agreement and continuity standard. Resume the first incomplete gate, maximize safe independent progress, and persist remotely recoverable checkpoints throughout the work, including before possible interruption or credit exhaustion. No repeated approvals for offline work; no unapproved physical action. No chat export required.

If access is missing, explain the precise blocker and ask for access or only the minimum files. Never invent a Git ref, test result, artifact or physical observation.
