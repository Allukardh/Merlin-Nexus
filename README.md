# Merlin Nexus

**Returning from another chat?** Start with [START_HERE.md](START_HERE.md). The [standing working agreement](docs/WORKING_AGREEMENT.md) and [canonical handoff](docs/CHAT_HANDOFF.md) preserve decisions, autonomy, pace and exact technical progress without importing a chat export. Chat, Work and Codex all use the same credit-resilient [continuity standard](docs/PROJECT_CONTINUITY_STANDARD.md).

Intelligent Network Control for Asuswrt-Merlin, initially ASUS RT-AX88U Pro. One Go executable, one adaptive destination per selected device, coordinated IPv4/IPv6. VPN Director is the device-intent source; DHCP reservations resolve MAC identity. WireGuard/WAN configuration remains native Merlin. Provider-independent; native-first preference, no mandatory Entware dependency currently adopted. Entware diagnostic tooling and justified runtime dependencies may be evaluated under the [architecture policy](ARCHITECTURE.md#native-first-dependency-policy-current). See [firmware-native tool inventory](docs/MERLIN_NATIVE_TOOLS.md).

**0.1.0-dev — preview; not ready for production.** Current R4 frontier: G5K CI PASS; G5-P0/P1/P2 physical PASS; scoped positive observation proposal in the handoff. See current handoff. The scoped diagnostic CLI also includes host-check, doctor-summary, r2-marked-tcp, r3-cell and the separately confirmed r4-pilot-capability and r4-dormant-calibration (specific physical scope and evidence required; these are not production control commands). The CLI supports version, profile list/show, offline plan and partial-review from supplied JSON, read-only inspect and doctor, and diagnostic rank (bounded ICMP probes). No live mutation, automatic lifecycle or installation CLI. Exact IPv4/IPv6 rule ledgers, detached firewall driver, write-ahead journal and integrated transaction backend now pass simulated integration tests. Internal observer, boot-bound state, fresh sample cycle planning and evaluation-only persistence are implemented. Combined simulated native command adapters now exercise bootstrap, isolated structural failover and rollback. Boot-bound recovery identity, narrow detached-chain recovery and native rebuild drift diagnosis are added. Verified committed guard release and guarded known-subset rollback are implemented internally, with combined interruption tests. Missing-only native rebuild repair and post-verification repair resumption are implemented internally, preserving committed state. Guarded repair resumption passes CI; narrow early repair preparation/guard resume added, latest CI in STATUS. Ambiguous recovery, physical acceptance and production integration remain gated. The preview is not a live controller.

- [Status](STATUS.md) · [Architecture](ARCHITECTURE.md) · [Roadmap](ROADMAP.md)
- [Canonical handoff](docs/CHAT_HANDOFF.md) · [Continuity standard](docs/PROJECT_CONTINUITY_STANDARD.md)
- [Preview commands](docs/OFFLINE_PREVIEW.md) · [Discovery](docs/DISCOVERY.md) · [Probes](docs/PROBES.md)
- [Transitions](docs/TRANSITIONS.md) · [IPv6 adapter](docs/IPV6_ADAPTER.md) · [Migration](docs/MIGRATION.md) · [Release groundwork](docs/RELEASE.md)

Do not install or enable preview artifacts as router controllers. No changes to the current ASUS have been performed.

Engineering notes: [ownership](docs/KERNEL_OWNERSHIP.md), [journal](docs/RECOVERY_JOURNAL.md), [firewall plan](docs/FIREWALL_PLAN.md), [driver](docs/FIREWALL_DRIVER.md), [integrated backend](docs/KERNEL_BACKEND.md), [forwarded route verification](docs/ROUTE_VERIFICATION.md).

Runtime notes: [committed state](docs/RUNTIME_STATE.md), [native preflight](docs/NATIVE_PREFLIGHT.md), [freshness](docs/MEASUREMENT_FRESHNESS.md), [doctor](docs/DOCTOR.md), [observer](docs/OBSERVER.md), [cycle](docs/CYCLE_PLAN.md).

Latest engineering notes: [client isolation](docs/CLIENT_ISOLATION.md), [combined adapter test](docs/FULL_ADAPTER_TEST.md), [recovery journal](docs/RECOVERY_JOURNAL.md).

Recovery notes: [identity](docs/RECOVERY_IDENTITY.md), [detached recovery](docs/DETACHED_RECOVERY.md), [drift diagnosis](docs/DRIFT.md).

Critical recovery: [committed guard release](docs/COMMITTED_RECOVERY.md), [guarded rollback](docs/GUARDED_ROLLBACK.md).

Native rebuild repair: [DRIFT_REPAIR.md](docs/DRIFT_REPAIR.md).

Optional active-path failure diagnostic: [ACTIVE_PATH_FAILURE.md](docs/ACTIVE_PATH_FAILURE.md), `rank --corroborate`. Check latest CI in STATUS before promotion.

Explicit intent planning and profile metadata-only commit: [INTENT_RECONCILIATION.md](docs/INTENT_RECONCILIATION.md). Narrow internal changed-intent execution (addition/redundant overlay) implemented; dedicated interrupted-intent recovery added for the same narrow scope; other changes remain gated. Latest CI in STATUS.

[Explicit intent execution](docs/INTENT_EXECUTION.md) — internal only; no live command.

[Dedicated intent recovery](docs/INTENT_RECOVERY.md) — internal only, latest CI in STATUS.

[Preference change with prior overlay](docs/PREFERENCE_ROLLBACK.md) and [native return eligibility](docs/NATIVE_RETURN.md). Narrow native-main removal execution added; native-only changes, other native policies and last-host removal remain gated.

[Native-only convergence design](docs/NATIVE_ONLY_CONVERGENCE.md) — immutable journal and internal forward-only executor/guarded resume added; provable early preparation/guard resume added; ambiguous objects and missing confirmed guards remain gated.

Latest forward CI in STATUS. No live controller.

Forward executor initial CI PASS, combined fixtures CI PASS; early recovery latest CI in STATUS. No live mutation command.

[Idle lifecycle](docs/IDLE_LIFECYCLE.md) — explicit zero-selection classification, clean metadata-only idle commit and last-host retirement internal forward executor and resume; guarded prior-side rollback CI PASS; explicit activation proposal and journal foundation added, latest CI in STATUS. Internal activation executor and guarded resume CI PASS; explicit abort/rollback pending. No live command. Raw empty source remains unconfirmed.

[Lifecycle selection](docs/LIFECYCLE_DISPATCH.md) — advisory classifier, coherent inspection, serialized internal worker and narrow specialist dispatch CI PASS; stable cycle bridge and completion tests in STATUS. Bound changed-intent dispatch and initial end-to-end worker/adapter simulated kernel tests CI PASS; controlled absent-state bootstrap and dedicated recovery dispatch added, CI in STATUS. Bootstrap/activation abort still gated. [Scheduler policy and mailbox](docs/SCHEDULER_POLICY.md) — policy/mailbox CI PASS; internal worker, cooperative deadline and bounded event ingress retries added, CI in STATUS; no native hooks, cron or process launcher.

[Initial-policy cancellation](docs/INITIAL_POLICY_ABORT.md) — explicit internal detached-only cancellation and observed idle activation recovery; automatic worker blocks pending cancellation. Guarded abort remains design only. CI in STATUS. No live command or router acceptance.

## Current milestone (2026-11-27)
Guarded initial abort and expanded retirement are implemented and CI-verified internally. Expanded partial removal has a canonical no-sample planner, joint route proof, independent journal/receipts, continuous retained-coverage stage inspection and explicit forward executor for both removal modes; see [PARTIAL_REMOVAL.md](docs/PARTIAL_REMOVAL.md) and current STATUS for exact CI. Explicit reverse restoration and automatic partial-removal worker dispatch remain pending. Earlier milestone descriptions above are historical where superseded by this summary and the current handoff. No live mutation CLI or physical acceptance.

Latest partial-removal work: confirmation-bound internal execution CI verified at 14bf011. Offline `partial-review` reads supplied private evidence and emits a bounded advisory summary only; see [preview commands](docs/OFFLINE_PREVIEW.md) and STATUS for validation. No execution or capture command, worker activation or router production gate change.

Private evidence transport is CI-verified internally at f9e3f66. New offline `partial-options` and `partial-prepare-confirmation` views operate only on saved selected evidence, without live inspection or execution; see STATUS and [preview commands](docs/OFFLINE_PREVIEW.md). Production gate remains closed.

Physical diagnostic groundwork: [read-only protocol](docs/PHYSICAL_READ_ONLY.md), proposed scoped validation only. `host-check` observes host metadata; `doctor-summary` reuses existing doctor with bounded aggregate output and measured process usage. CI status in STATUS; no hardware acceptance or permission to install/activate.
