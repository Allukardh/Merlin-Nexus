# Diagnostic CLI

nexus doctor is read-only. It reads native discovery, boot ID, private committed state (if present), pending journal, native firewall/cron, known hook paths, and checks exact ledger and active chain order. If committed state exists, it simulates forwarded routes for both families. Nonzero exit means a diagnostic check was incomplete or blocked. With MWG6 still installed, legacy collision reports are expected: do not remove anything merely to make this preview green. No apply, scheduler, install or recovery command is exposed. The preview firmware runner rejects ip writes, nvram writes, firewall changes and cron changes. Local output may contain addresses or firewall rules; sanitize before publishing. ChecksPassed is not production readiness, and cannot prove actual traffic/DNS, all native policies, ownership after a crash, or physical latency.
Pending journals now include per-chain recorded stage and read-only observed exact/partial/absent/unconfirmed/foreign classification. No automatic recovery action. Historical stage evidence alone does not authorize mutation.

Committed drift diagnosis now reports missing rules and absent/detached chains separately from foreign/unreadable/partial/reordered objects. Missing-only does not authorize repair. Internal detached recovery is not exposed by doctor.

Forward journals now expose journal_guards with ordered recorded insertion status and observed chain shape/jump, distinguishing missing confirmed and unrecorded jumps. This is diagnostic only; it does not validate full parent order or authorize recovery. The command remains read-only.

Repair journals also expose journal_guards and repair_initial_attached (when nonempty). These are historical receipt and observation diagnostics only; they do not authorize automatic recovery. Older repair journals report legacy-unrecorded guards.

Initial-policy cancellation diagnostics expose journal_fingerprint (validated record at read time) and cancellation_receipts (recorded deletion attempts/completions). A pending activate_cancel is explicitly reported as requiring operator-directed completion; no automatic recovery authorization. Doctor remains read-only, not a coherent locked recovery authorization; specialist revalidates all evidence under lock. Tests and CI in STATUS.

For validated explicit expanded retirement evidence, doctor exposes retirement_mode and reports that expanded execution is not enabled. This is recorded mode, not a recovery authorization; low-level shape and typed canonical/live audits are distinct. No writes or automatic fallback.
