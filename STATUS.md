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
- 9ddacf6e790b62aea152585d8129aefce31d43db / 45921843853: forwarded route simulation by IPv4 source and observed IPv6 GUA/MAC with expected mark. CI in progress at checkpoint; verify before promotion.

## Open gates
Real observer implementing strict current effective state, native priority/mark/chain conflict and legacy absence, verified connected LAN prefixes, freshness and corroborated outage, atomic committed runtime state with boot identity, and integration of routeverify. Need combined real-command-driver mock, injected crashes/rebuild/drift, verified journal recovery and no-op policy repair path. Exact rule/chain shape is not proof of packet delivery, native firewall acceptance, DNS, NAT66 or session continuity. Current preview CLI still only version/profile/plan/inspect/rank. No production apply/install/lifecycle. Physical evidence needed before any live canary; preserve rollback and do not turn off native kill switch prematurely.
