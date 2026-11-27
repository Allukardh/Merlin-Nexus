# Status — 2026-11-26 evening

**Phase 2 integrated backend simulated PASS; production gate CLOSED.** Nexus 0.1.0-dev remains a preview. No installation, physical tests, old addon removal or kill-switch changes. MWG6 considered complete and DNS resolved per operator; preserve current production setup until migration. AVP-vNext historically paused. Original refs and succession notices in docs/PROVENANCE.md and CHAT_HANDOFF.md.

## Verified code and CI
All six prior-session code workflows completed SUCCESS: 45863570269, 45863846102, 45864022609, 45864263053, 45864474341, 45864601835 (last prior code 483924c544c59fd67a79361487c55006b711f397).
- 01f40f8476f93fe58ee1b472d15efa5d186d1ab8 / 45921317690 PASS: strict dual-family rule ledger, deterministic IPv4 allocation, exact selectors, guarded reconciliation and known-subset recovery.
- 6095ca1821fd88c2235b890b54415ceee8b5fb02 / 45921381984 PASS: flock and private volatile write-ahead journal, pending/corrupt/crash refusal.
- 81bc413afd18e6b8e0ea229c2802208ac5b4ed79 / 45921476005 PASS: staged IPv4/IPv6 firewall specs and affected-MAC-only temporary guards; local prefix exemptions.
- 1de4f3828ae31e3f0a97266a97ed2710155b3bda / 45921572552 PASS: exact detached chain driver, attach/detach, no flush, foreign refusal and partial stage cleanup.
- bd6a890b1b0c0128593e496e297d61253cc03cbe / 45921667319 PASS: bind rule/chain adapters and journal in one backend with injected observer.
- a3d88afaa042beee8381ef60d249d491c8630cda / 45921740433 PASS: simulated first activation, VPN→WAN, IPv6 add and state write failure rollback, WAN→VPN, foreign chain refusal. Fake rule runner requires both guards; chain driver/observer simulated. All vet/unit/race/preview build steps pass. ARM64 preview artifact 15165075391.
- 9ddacf6e790b62aea152585d8129aefce31d43db / 45921843853: forwarded route simulation by IPv4 source and observed IPv6 GUA/MAC with expected mark. CI PASS.

## Additional runtime and cycle integration — 2026-11-26
- f75d784aab92e2d324871f31ea8c6b25ef757b57 / [45922364030](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45922364030) — SUCCESS: boot-bound atomic committed state.
- cd8c4b5f687830df9772275afdc7ff0310133507 / [45922427032](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45922427032) — SUCCESS: native collision audit, connected LAN scope.
- 05cf4003b797a6e7862a12c3b246b470e0321978 / [45922480567](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45922480567) — SUCCESS: freshness, replay refusal and route revalidation.
- b806d3f73f612f7815c8ac96f06039dbea21ed38 / [45922525873](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45922525873) — SUCCESS: read-only doctor and strict preview command grammar.
- 1fc0d3a9df54f3207f0dc03429003328bc9385ed / [45922593019](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45922593019) — SUCCESS: strict observer with boot/intent/route/freshness and persistence contract.
- f6e490f7dca4ef84a09b432f4fc0b3e32fd43f60 / [45922669729](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45922669729) — in progress at checkpoint: pure adaptive cycle planner, bootstrap, state-only and switch.
- a8f51f80c4f834aa230a3adbcf640b718579ef29 / [45922720155](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45922720155) — in progress at checkpoint: state-only locked executor, revalidate before counter persistence.

## Open gates
The strict Observer, boot-bound store, native audit, freshness, pure cycle planner and state-only executor are implemented internally; validate pending runs above before promotion. Still need actual full command-runner integration tests across the entire controller; corroborated hard outages (ICMP alone insufficient), offline-neighbor handling/per-device isolation, changed VPN Director/profile/LAN reconciliation, and safe explicit drift repair/crash recovery with exact chain creation evidence. Current strict observer can block healthy switches if a prior path vanishes or a selected client lacks a current IPv6 neighbor; no production apply until refined. Current audit conservative and may report native mark false positives; verify actual firmware output. Production lifecycle, release/installer and migration tests remain. Preview CLI only version/profile/plan/inspect/doctor/rank; no mutation or installation. No ASUS action. DNS, kill-switch, real routes, boot, delay and ongoing session behavior must be physically verified.
