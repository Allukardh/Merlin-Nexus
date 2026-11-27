# Merlin Nexus — canonical chat handoff

**PREPARED — 2026-11-26, isolation and outage semantics.** Phase 2 backend previously simulated PASS. Runtime/observer/cycle work advanced; production gate remains CLOSED. Operator authorized autonomous offline work and later controlled removal of both legacy installations. No router action performed. Single adaptive dual-stack, availability-first intentional WAN, modern profiles, gaming-aware stage/commit, DNS resolved per operator. Native kill switch only if needed after replacement validation.

## Exact refs
Starting main 267566772108b47b58b594cb7d2e7b99567ef39a; prior code 9ddacf6e790b62aea152585d8129aefce31d43db / run 45921843853 SUCCESS.
Latest code before docs checkpoint a8f51f80c4f834aa230a3adbcf640b718579ef29; check [45922720155](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45922720155) and actual HEAD.
- f75d784aab92e2d324871f31ea8c6b25ef757b57 / [45922364030](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45922364030) — SUCCESS: boot-bound atomic committed state.
- cd8c4b5f687830df9772275afdc7ff0310133507 / [45922427032](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45922427032) — SUCCESS: native collision audit, connected LAN scope.
- 05cf4003b797a6e7862a12c3b246b470e0321978 / [45922480567](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45922480567) — SUCCESS: freshness, replay refusal and route revalidation.
- b806d3f73f612f7815c8ac96f06039dbea21ed38 / [45922525873](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45922525873) — SUCCESS: read-only doctor and strict preview command grammar.
- 1fc0d3a9df54f3207f0dc03429003328bc9385ed / [45922593019](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45922593019) — SUCCESS: strict observer with boot/intent/route/freshness and persistence contract.
- f6e490f7dca4ef84a09b432f4fc0b3e32fd43f60 / [45922669729](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45922669729) — SUCCESS: pure adaptive cycle planner, bootstrap, state-only and switch.
- a8f51f80c4f834aa230a3adbcf640b718579ef29 / [45922720155](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45922720155) — SUCCESS: state-only locked executor, revalidate before counter persistence.
Original frozen refs AVP-Legacy 10fd662b2a2af6467e951f9cf177eba5a9320561; AVP-vNext 0c00a4d5c5c8496425b1ce16c56e94f83e10515e; MWG6 7361daee97d24065c0d75cd2ae8f8aafd6bbe1b3. Succession notices 85fdaa6b05413ad701d80c0e6540a49a7e174ac3 / 7d7ea83b4b8c71f3b6f0a0b055a2da5818f7269e / 914ce3c29c62e351eacda3a60b43248bca438b9f; no archives/deletions.

## Next atomic action
1. Verified actual main d11f916 and both pending runs SUCCESS. This session: distinguish structural path failure from unknown telemetry, isolate missing client neighbors, test scope and preserve unaffected policies. Production gate closed.
2. Close critical semantic blockers: strict Observer currently requires visible prior and desired IPv6 neighbors, which can block a transition when another client is offline or current path is truly down. Separate unverifiable client from confirmed route failure, preserve policy for offline devices, scope actual route checks to affected devices while verifying unchanged ownership. Corroborate hard outage independently (e.g. successful WG/interface inventory, not failed command or ICMP alone). Revalidate routes/intent and freshness before commit. Handle changed Director/profile/LAN via explicit verified reconciliation; no speculative state overwrite.
3. Complete full combined command-runner tests (real Driver and kernelrules with simulated native output, real Observer/store), failure injection incl. reboot/rebuild, staged creation evidence and verified journal recovery, explicit no-op repair. Do not expose production apply until gate.
4. Lifecycle/event coalescing and production release/installer/migration, then operator physical diagnostic and single canary. Existing MWG6/AVP remain unchanged; doctor legacy findings expected. No reset. DNS transitions, native kill switch, WGC1–5 and gaming latency/session effects require external physical evidence.

## Recovery
README → STATUS → CONTINUITY_LOG → this file → ROADMAP and ARCHITECTURE. Compare actual HEAD/runs/artifacts; resume first incomplete gate. No secrets/backups in Git. Preserve known-good bundles and router baseline. Preview CLI is read-only; do not enable or deploy as controller. No physical acceptance claimed.
