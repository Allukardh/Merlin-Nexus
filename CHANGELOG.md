# Changelog

## 0.1.0-dev (preview; no physical deployment)
- Establish successor architecture, continuity policy and frozen provenance; record succession in old repositories.
- Port selected AVP-vNext and MWG6 Go components and tests, immutable release groundwork, native tool runner.
- Introduce modern adaptive profiles, dual-family scoring and stable per-device decision; confirmed outage bypasses cooldown, unknown does not trigger mutation, healthy VPN can recover from WAN within tolerance.
- Single strict inventory and dual-family route discovery, bounded diagnostic ICMP ranking.
- Staged transaction coordinator with failure/rollback injection; separate preparation/guard timing.
- Adapt IPv6 mock adapter to NX6 chains, dynamic WAN and exact policy shape, refuse active legacy jumps; project one decision into both family policies.
- Production apply, hooks, installer, rollback integration and physical acceptance remain gated.

### Evening integration
- Exact policy-rule ledger and guarded reconciliation/recovery; reject unknown/duplicate selectors and bare-priority deletion.
- Shared flock, RAM write-ahead journal, recovery refusal on interruption/corruption.
- Detached firewall specifications and driver; only changed MACs get temporary guards, no table flush.
- Bind both families into one backend; simulated VPN/WAN transitions and rollback pass CI.
- Forwarded route simulation for IPv4 and IPv6 privacy addresses (latest CI pending at checkpoint).

### Runtime and cycle integration
- Boot-bound committed state with strict canonical ledger, atomic RAM persistence and refusal to overwrite invalid evidence.
- Native preflight and read-only doctor; diagnostic runner denies mutation commands.
- Freshness and sample replay protection, route revalidation and current handshake age.
- Strict internal observer and pure adaptive cycle planner, bootstrap from Director base; state-only cycle under shared lock without firewall writes. CI results tracked in STATUS.

### Isolation and recovery evidence
- Separate absent/unknown client observation from path health; retain exact established policy and reset consecutive counters for unobserved clients.
- Structural WireGuard absence in two fresh complete inventories, corroborated with kernel links; no hard-outage claim from ICMP loss alone.
- Scope route simulation and required destination health to affected devices; rollback to unavailable prior path restores policy, not connectivity.
- Combined actual adapters over simulated native command runner; corrected fixture passed bootstrap, isolated failover, injected IPv6 failure and retry.
- Write-ahead per-chain creation status and read-only journal chain classification in doctor. See STATUS for latest CI.

### Recovery identity and detached cleanup
- Bind journal to boot and exact prior/next committed record SHA-256, with explicit prior absence.
- Internal recovery for already coherent policy: only confirmed detached chain cleanup under shared lock, native audit and exact state verification; refuse critical phases and uncertain ownership.
- Combined simulated process interruption tests during preparation, cleanup and guard insertion; track CI in STATUS.
- doctor distinguishes missing/detached policies from conflicting, partial, reordered or unreadable policies after native rebuild. Diagnosis only; no mutating repair yet.

### Critical recovery
- Resume partially completed guard release only when exact committed policy and native preflight agree; no rerank or route rewrite.
- Restore known mixed IPv4/IPv6 rule subsets under both verified temporary guards and exact prior/next chain specs. Journal rollback_recovery and rollback_unguard separately for retry.
- Combined interruption tests for mixed-family rollback, second interruption, foreign rules, lost guard and committed release. Latest CI tracked in STATUS.
- Distinguish normal rollback release from forward commit release and recognize already persisted next state in persist phase.

### Native rebuild repair
- Reconstruct only missing committed rule/chain objects and reattach exact detached chains under dedicated journal and shared lock; no ranking, no committed metadata changes.
- Preserve intact policy with zero kernel writes; guard all managed MACs conservatively during repairs. Refuse foreign or reordered/partial objects, changed intent/boot/LAN and changed WAN egress.
- Combined command-adapter tests for full rebuild, detached chain, no-op, conflict refusal and interrupted repair.
- Resume verified final guard release/cleanup without rule changes. Early interrupted repair remains gated. Latest CI tracked in STATUS.

### Guarded repair and TCP corroboration
- Resume confirmed guarded repairs and preserve monotonic phases; repeated interruption CI PASS.
- Optional native bound TCP corroboration after complete ICMP loss with independent successful comparison path. Initial syntax failure corrected; CI evidence in STATUS.

### Explicit intent reconciliation
- Record original Director preference and complete profile SHA-256; detect same-name policy changes.
- Pure reconciliation plan preserves unchanged identity/destination/history, resets profile-dependent counters, proposes new base, and returns removed clients to native ownership. Ambiguous identity/LAN changes blocked.
- Internal metadata-only executor with shared lock and repeated native checks, no kernel writes. Include IPv4 overlay-only changes in affected MAC scope. Actual changed-intent transactions still gated. CI evidence in STATUS.

### Narrow intent execution
- Separate intent observer and two-fingerprint journal; add verified device or remove redundant IPv4 overlay without changing effective destination.
- Verify native source rule coverage, identity and affected routes under shared lock. Rollback restores Nexus policy only; ordinary recovery refuses changed-intent journals.
- Combined interruption, native-rule refusal, rollback/retry and overlay tests; initial unused import fixed. CI evidence in STATUS.

### Dedicated intent recovery
- Separate recovery entry for changed Director fingerprint, reconstruct canonical old/new/guard policies from exact ledgers and current native intent.
- Refuse missing shared rules, changed native configuration or identity; verify affected coherent-side routes before release. Preserve native edit on rollback and retry.
- Combined interrupted addition, committed release and redundant overlay rollback tests. Latest CI evidence in STATUS.

### Actual preference change with prior overlay
- Extend dedicated intent execution and recovery when a previously owned exact overlay preserves the prior effective route despite a new native base.
- Simulated WGC3 preference, rollback and retry; reject native-only prior before writes. Pure native return eligibility with DHCP, native rules and overlay checks; no removal executor. CI in STATUS.

### Narrow native-main return
- Remove selected identity only with independently restorable prior overlay, unchanged reservation/neighbor/LAN, strict native rules and another managed host remaining.
- Verify native main mark-zero dual-family forwarding simulation, preserve shared rules and retained decision history; dedicated recovery and native postcondition tests. Fixture mismatch injection corrected; CI in STATUS.
- Specify separate forward-convergence design for native-only base changes; not implemented.

### Native-only convergence foundation
- Distinct forward journal with immutable full before/after records and digest checks; typed canonical decoder, ordinary recovery refusal.
- Read-only native-only proposal and split-path inspection, preserving retained policies and counters; no mutation. Combined round-trip and refusal tests, CI in STATUS.

### Forward-only convergence
- Execute native-only base change under lock with immutable intended record, ordered stage receipts, both guards, exact known subset and shared rule checks.
- Resume guarded convergence, persist/release/cleanup without rollback to missing native base or changing selected target. Caller-provided fresh evidence; early partial guard and ambiguous cases gated.
- Combined tests for repeated interruption, preserved shared rules, stale evidence, persisted state and lost guard refusal. CI in STATUS.

### Early forward recovery
- Resume confirmed detached stage prefix and absent started stage, never adopt matching unconfirmed objects.
- Ordered guard insertion receipts permit verified early resume; refuse confirmed missing guard, unrecorded jump and legacy guard phase without receipts.
- Read-only doctor exposes receipt/observed jump diagnostics. Updated interruption tests and CI in STATUS.

### Early repair recovery
- Capture initial attached final chains and ordered guard receipts; resume confirmed stage prefix and absent started creation, never adopt unconfirmed existing objects.
- Preserve initial rule subset and jump state before guard completion; refuse lost confirmed guards/initial finals and legacy early records.
- Doctor reports repair guard and initial attachment evidence. CI in STATUS.

### Explicit zero intent and idle lifecycle
- Classify selected/zero/unconfirmed empty/unavailable/invalid; strict primary fallback only on not-exist.
- Clean idle state with no owned policy, locked double audit and no probes or kernel writes; doctor identifies idle.
- Pure last-host retirement proposal with restorable prior overlay and no final chains, dedicated executor/recovery pending. CI in STATUS.

### Last-host retirement
- Immutable retirement journal, typed canonical prior and idle records, temporary guard receipts and guarded exact removal without replacement final chains.
- Resume forward completion only; native dual-family route simulation before idle persistence and guard release. Explicit rollback and activation pending. Combined fixtures and CI in STATUS.

### Retirement rollback
- Dedicated guarded restoration of prior ledger and finals, unchanged prior digest, exact prior dual-family route proof before guard release and temporary cleanup.
- Separate rollback phases with interruption recovery; no native edit reversal or rollback after persist. New failure/refusal fixtures and CI in STATUS.

### Explicit activation foundation
- Read-only activation proposal from actual clean idle with fresh per-host preferred path, observed identities and exact native source rules; no inherited history or IPv4 overlays.
- Dedicated immutable activate_* journal and typed canonical validation; ordinary recovery refuses. Combined retirement-to-two-host proposal and refusal fixtures. Executor/resume pending. CI in STATUS.

### Activation execution and lifecycle foundations
- Locked activation executor and guarded resume with exact idle/active digests, fresh same-target evidence, no native IPv4 mutation, verified active persistence and cleanup; explicit abort/rollback pending.
- Advisory lifecycle classifier prioritizes pending recovery and native repair before adaptive work.
- Pure native event allowlist, bounded coalescing and provisional cadence; boot-bound atomic mailbox with separate lock and generation-safe acknowledgement. CI in STATUS. No live worker or hooks.

### Lifecycle worker foundation
- Coherent locked read-only lifecycle inspection and light active route simulation; no kernel writes or network probe under control lock.
- Separate serialized worker lease, injected specialist dispatch, post-inspection and generation-safe acknowledgement; recovery/failed/blocked work retains events.
- Narrow adapter and stable adaptive cycle bridge; bootstrap/changed-intent dispatch still unwired. CI in STATUS. No live hooks or cron.

### Bound intent and integrated worker
- Select metadata-only, rollback-capable or narrow forward-only intent specialist before writes; bind exact plan/prior, no executor failure fallback.
- Actual worker/adapter end-to-end simulated kernel tests cover light check, repair, addition rollback/retry, forward and activation recovery and event retention.
- Provisional cooperative worker deadline and elapsed/status, bounded event ingress mailbox contention retries; no live launch. CI in STATUS.

### Controlled bootstrap
- Explicit absent prior, immutable active target and guarded initial-policy executor; dedicated bootstrap decode and recovery dispatch, no synthetic idle state.
- Expanded integrated worker fixtures for bootstrap recovery and retirement-idle-reselection; observed LAN binding, persisted-before-release and event-arrival tests. CI in STATUS. No live command.
