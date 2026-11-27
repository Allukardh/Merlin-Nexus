# Volatile transaction journal and lock

control.Controller serializes Nexus writers with flock. A private /tmp/nexus/transaction.json is written atomically before each phase, with exact old/new rule ledgers and assignments. New writers refuse any existing journal (including corrupt evidence). Successful commit or verified rollback+cleanup clears it; uncertain restoration, cleanup or journal-write failure leaves evidence. RAM only, not JFFS.

The integrated backend now records every chain stage in strict planned order: started before the command, then created_complete, created_partial, or uncertain. If a process dies between creation and confirmation, an existing matching chain is still unconfirmed; do not adopt/delete it solely based on shape. Creation evidence is historical, not proof that an object survived a firmware rebuild. doctor reports exact attached/detached/partial, absent, unconfirmed or foreign/unreadable observations for journal chain specs. A journal phase is write-ahead, so an operation may or may not have occurred.

No journal-clear or recovery CLI. Internal narrow detached recovery is implemented for already coherent states (DETACHED_RECOVERY.md); critical phases remain gated. Recovery still requires verified boot, intent, committed record, exact rule and chain state, guard order and native state. The lock protects Nexus writers only. Reboot loses RAM journal and volatile kernel rules; rediscover, never adopt stale objects. Tests include stage evidence order and refusal to identify an unconfirmed matching chain as owned. Actual router behavior remains untested.
Recovery identity: RECOVERY_IDENTITY.md; exact prior/next committed state digest and boot collected under the lock.

Critical recovery is internal: see COMMITTED_RECOVERY.md and GUARDED_ROLLBACK.md. Exact after-side release, established prior-side guarded rollback and distinct retry phases now implemented; ambiguous, lost-guard and initial absent-state cases remain gated. No production command.

Distinct repair_* phases identify native rebuild reconstruction, not a destination switch. Normal recovery refuses these phases. ResumeRepair handles only verified release/cleanup; other repair phases require dedicated recovery work. See DRIFT_REPAIR.md.

Forward_* phases carry immutable before/after runtime payloads and integrity digests; ordinary recovery refuses them. Cycle DecodeForward checks canonical typed state and firewall plan. Dedicated internal forward executor and guarded resume added; narrow early preparation/guard resume with ordered receipts added; ambiguous cases remain gated; see NATIVE_ONLY_CONVERGENCE.md.

Forward payload guard_protocol and ordered guards receipts distinguish started/attached from unrecorded jumps. Only exact prior ledger, confirmed stages and safe live parent order permit early resume. Doctor reports diagnostics, not recovery permission.

Repair journals may now carry repair.initial_attached and ordered repair.guards receipts. Early resume requires the exact initial ledger and initial jump positions, confirmed stage prefix and known guard order. Legacy early records and ambiguous ownership remain gated. Diagnostic evidence is not authorization.

Retire_* phases use a dedicated retirement payload holding complete immutable prior and idle records, digest checks, ordered stage and guard receipts, no desired final chains. Generic recovery refuses retirement. Internal forward completion and resume require verified explicit zero intent and native return; explicit rollback remains pending. See IDLE_LIFECYCLE.md.

Retire rollback has distinct retire_rollback, retire_rollback_release and retire_rollback_cleanup phases. Exact prior digest must remain committed; ordinary and forward retirement recovery refuse this branch. Old final chains remain owned; cleanup deletes only temporary guards after coherent prior route proof. No rollback at or after retire_persist.

Activate_* phases hold dedicated immutable idle/active runtime payloads, exact hashes and canonical stage/guard evidence. Ordinary recovery refuses activation records. The activation proposal/inspection is read-only; execution and recovery are not yet implemented. See IDLE_LIFECYCLE.md.

Dedicated internal activation executor and guarded resume now pass full CI. Uses activate_* phases, complete immutable idle/active payload, guard receipts and stage evidence, same current selected fingerprint and fresh sample for same target. Ordinary recovery still refuses; activation rollback/abort contract pending.

Initial-policy activate_* phases can also encode controlled bootstrap using Activation payload, identity.before_absent=true, raw prior null and empty previous-intent fingerprint. DecodeBootstrap and DecodeActivation distinguish absent vs actual idle; lifecycle routes recover_bootstrap separately. Ordinary recovery refuses both. Absent prior required until persist, persist allows absent or exact target, release/cleanup require exact committed target. No automatic rollback or abort after guards without verified native return.
