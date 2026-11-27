# Native-only base changes: forward convergence foundation (no executor)

A Director edit can replace the native IPv4 base before Nexus observes it. If the previous committed destination used that base without a Nexus overlay, the old record is still valid ownership evidence but no longer describes an effective dual-stack policy. Restoring its ledger cannot restore the missing native rule. Never treat this as an ordinary adaptive rollback or rewrite the Director file.

## Proposed narrow convergence contract

Start only with an established, same-boot committed record, stable IP/MAC, same LAN and profile, no pending journal, and a fresh new native fingerprint. Verify exact old Nexus rules/chains and new native source rules. Require a genuinely changed base, no prior overlay for the affected identity, new native IPv4 lookup already selecting the new base, old IPv6 mark policy intact, fresh verified new dual-stack path and usable observed IPv6 identity. Current old filter may drop traffic whose native IPv4 route already changed; do not claim uninterrupted traffic before detection.

Plan an explicit forward-convergence transaction with the old ownership ledger and the complete immutable new record, both fingerprints and state digests, affected MAC set, stage receipts, and boot-bound journal. Unlike normal transactions, journal must retain the full validated intended record (or an exact durable reference) before any kernel mutation so a restart can resume without ranking or inventing metadata. New record must still validate against the exact current intent and canonical rule/chain specs. Separate journal kind and entry; do not change ordinary rollback semantics.

Stage alternate final chains and both temporary guards detached. Revalidate native intent and exact old ownership. Under the shared lock attach both guards, record the guarded phase, converge IPv4 and IPv6 using exact known rule subsets and confirmed chain specs, verify new effective routes and current native policy, atomically persist new record, release guards and clean detached objects. No network waits under guard. No native source writes.

On error before guard attachment, clean only confirmed detached objects with coherent observed old ownership; do not assert old route effectiveness. On error after partial guard/route change, retain journal and any proved protection; do not use generic rollback-to-old-base. Dedicated forward recovery may resume only from known exact subsets with both confirmed guards intact, same boot/new intent, exact shared-rule preservation and intact canonical staged objects. If the new committed record is already present, verify final policy before releasing remaining guards. Missing/foreign guards, another native edit, lost shared rules, ambiguous creation, stale evidence or corrupt journal require explicit operator-safe recovery. Do not automatically reopen traffic or fall back to WAN. No inferred support for last-host removal or address rebinding.

## Acceptance matrix before implementation is exposed

- Native WGC1→WGC2 with no old IPv4 overlay: detect asymmetric starting policy; reject ordinary rollback.
- New base not ready, offline host, missing native rule, changed LAN/profile/identity, stale sample: no writes.
- Crash before/after each guard insertion, IPv4 boundary, IPv6 addition, final attachment, persist/rename and release; verified continuation or explicit refusal.
- Repeat interruption; no journal phase regression; exact new state and unchanged unaffected histories.
- Foreign reserved rule, missing shared rule, altered native intent, missing/partial stage, different boot: no speculative mutation.
- Recovery cannot depend on another successful ranking; fresh destination evidence for release must be explicitly defined without network waits under guards.
- Real forwarding, native kill switch, DNS/NAT66, conntrack behavior and gaming disruption require physical acceptance. A forward-only design can leave affected clients blocked on failure; bounded recovery time and operator-visible status are mandatory before production.

The mutation/recovery design remains unimplemented. The existing explicit gate continues to refuse native-only prior preference changes. Compare a temporary independently owned bridging overlay only if it can be journaled before writes and proved not to fabricate a previous committed state; do not silently add it as a workaround.

## Implemented foundation

PrepareForward creates a pure canonical proposal from fresh explicit intent planning; restricts to stable membership/profile/LAN, actual changes of native-only base, identical IPv4 overlay ledger, unchanged retained policies and counters. InspectForward additionally checks native rule coverage, native audit, old first chains and absent staging names, new native IPv4 lookup and old marked IPv6 lookup separately. No mutation or journal write. The shared journal supports forward_* phases with complete raw immutable before/after runtime records and SHA-256 checks. DecodeForward validates typed state, canonical ledger, transition and firewall plan; ordinary recovery refuses forward journals. Both records are stored to avoid inventing old metadata after a crash. Digests are integrity, not authorization. The executor, locked revalidation, guard-phase resume, forward-only persistence/release and interruption matrix remain unimplemented. Combined tests check read-only proposal, exact serialization round trip, tamper/mismatched phase refusal and invalid scope. CI in STATUS.
