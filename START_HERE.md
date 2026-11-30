# START HERE — Merlin Nexus continuity (Chat / Work / Codex)

Canonical repository: Allukardh/Merlin-Nexus, main. Independent successor to AVP-vNext and MWG6. This repo, not a chat export, local container or session memory, is the portable source of continuity.

## Current frontier

**BLOCKED — native WAN IPv6 reachability; upstream investigation recommended after G5-P6J.** Actual paired capture ready, br0 Ethernet and ppp0 LINUX_SLL, each 8 captured/8 filter/0 kernel drops, both timeout124 expected. All 8 matching client outbound observations correlate across interfaces (two ICMP echo requests and six TCP SYN including retransmissions to Cloudflare/Google), same addresses/ports/sequence identifiers, no matching inbound replies. Positive LAN-to-PPP observation, not physical wire proof or definitive ISP causality. Prior P6I reconnect renewed prefixes without improvement; IPv4 works, AiProtection OFF made no difference, PC outside VPN Director per operator. Stop repeated router probes/reconnects/protection toggles; recommend ISP IPv6 routing/PD/BNG investigation and optional separate direct-provider control only if appropriate and approved. AiProtection restoration and VPN handshake status not independently confirmed. Physical G5 marked admission remains blocked, no native writer or policy change. Bound V4 candidate b9811321 CI 46335344771 SUCCESS preserved; G5-P5 retired. Distinguish diagnostic tcpdump positive outgoing control from native observer or tunnel proof. See [handoff](docs/CHAT_HANDOFF.md).

## Mandatory fast startup

1. Read [AGENTS.md](AGENTS.md), [standing working agreement](docs/WORKING_AGREEMENT.md), and [continuity standard](docs/PROJECT_CONTINUITY_STANDARD.md). Preserve the operator's existing broad offline authorization, methodology and tone.
2. Before any physical shell procedure, read [canonical native tool inventory](docs/MERLIN_NATIVE_TOOLS.md); do not assume generic BusyBox options or Entware availability.
2a. Read the compact [current handoff](docs/CHAT_HANDOFF.md); verify live main HEAD, working tree/diff and CI/artifact for the exact technical SHA. Reconcile changes since the checkpoint before acting. Never reset newer work.
3. Read the relevant actual source/tests and targeted sections of [R4_TCP_CONTAINMENT.md](docs/R4_TCP_CONTAINMENT.md), [R4_IPV6_EVIDENCE.md](docs/R4_IPV6_EVIDENCE.md), [STATUS.md](STATUS.md), [ROADMAP.md](ROADMAP.md). Follow the first unfinished dependency, not a stale historical heading.
4. Consult [ARCHITECTURE.md](ARCHITECTURE.md), [CONTINUITY_LOG.md](docs/CONTINUITY_LOG.md), [SERVICE_AWARE_MEASUREMENT.md](docs/SERVICE_AWARE_MEASUREMENT.md), migration and physical notes when relevant. Do not reload all duplicated historical logs each round. Old START_HERE full text is retained in the [immutable previous revision](https://github.com/Allukardh/Merlin-Nexus/blob/70f38369ef1f4c10f2e57b83ba4870e0f3515b7d/START_HERE.md); historical handoff likewise [here](https://github.com/Allukardh/Merlin-Nexus/blob/70f38369ef1f4c10f2e57b83ba4870e0f3515b7d/docs/CHAT_HANDOFF.md). Git history is not deleted.

## Resume, not restart

"continue", "pd continuar", "adianta o que puder" and equivalent mean do the next safe offline work, not merely describe it. Maximize coherent independent progress and validation; avoid unnecessary permission prompts, redundant polling, duplicate builds, repeated physical tests and speculative layers. No artificial slowdown, no weakened safety checks. Report in Brazilian Portuguese with technically useful explanations, actual results, decisions and limitations, exact refs and next gate. Friendly and collaborative tone; continuity is engineering, not a persona promise.

## Work / Codex / credit-safe handoff

The operator has returned from Work to ordinary Chat because of its usage limits, and may switch environments again at any time. The same standing methodology and recoverable checkpoints apply in all environments. Prefer High reasoning if available; use more effort only when justified. Never assume access to account quotas, time remaining, local files, live router or background execution. Start with a durable PREPARED checkpoint; preserve each meaningful intermediate result remotely before starting the next substantial batch. Never leave the only recoverable source in a local worktree, temporary file, unfinished tool call or chat. Keep candidate commits reachable by a named remote ref if they cannot be promoted safely; record exact SHA, base, branch, test state, blockers and next atomic action. Follow the actual CI policy (technical branch pushes can trigger CI; do not weaken or bypass tests to conserve credits). Checkpoint early and often enough to survive abrupt cutoff, not just at the end. Do not wait for a quota warning; no promise of future completion. See continuity standard for the complete procedure.

Offline work and GitHub commits are authorized within the agreed scope. Physical commands are executed by the operator after specific scope approval; Work/browser/computer access does NOT expand authorization. No installation, production, marked pilot, traffic capture, remote router login or policy mutation without the corresponding gate. No secrets or raw terminal logs in Git. No repeat of G5-P0/P1, F0–R3 or legacy removal just because the chat changed.

## Minimal new-session prompt

Continue Merlin Nexus from Allukardh/Merlin-Nexus (main). Read START_HERE.md and follow the standing agreement and continuity standard. Resume the first incomplete gate, maximize safe independent progress, and persist remotely recoverable checkpoints throughout the work, including before possible interruption or credit exhaustion. No repeated approvals for offline work; no unapproved physical action. No chat export required.

If access is missing, explain the precise blocker and ask for access or only the minimum files. Never invent a Git ref, test result, artifact or physical observation.
