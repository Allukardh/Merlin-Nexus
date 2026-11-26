# Status — 2026-11-26

**Foundation and integrated adapter development; production gate CLOSED.** Nexus 0.1.0-dev, no installation, no physical tests, no old addon removal. MWG6 complete and DNS resolved per operator, no independent full-DNS proof added here. AVP-vNext previously paused. Operator approved removal of both when physical work is ready; preserve recovery bundles and native state before removal. Native kill switch can be disabled if necessary only after validated replacement.

## Evidence

- Source references frozen and three SUCCESSION.md notices committed; docs/PROVENANCE.md.
- CI PASS at 7bcd60cc1f7c3cc095ca002c364b9f6845362307 (run 45863570269): parity source ports + new adaptive profiles, scoring, unified simulation.
- CI PASS at c2f991b01fbd3f9fb6078f3e5b3e33edbd63e945 (run 45863846102): read-only dual-family discovery.
- CI PASS at 7d1bcd966b7ab09b0ce1f1eef9705888e0caa9af (run 45864022609): staged transition coordinator with fake backend and rollback injection.
- CI PASS at 332a737261d56067d3922b29071c70a1ceca72bf (run 45864263053): diagnostic rank, target/profile validation, transition validation. Artifact nexus-linux-arm64-offline-preview, ID 15140130949 (not expired at observation).
- Code 51a2a6a84a3bb8790ddfe3e2e29969898e0caa2c (run 45864474341) implements new IPv6 chain namespace NX6, WAN mark 0x60000 priority 12106 and exact rule checks; CI in progress at checkpoint.
- Code 483924c544c59fd67a79361487c55006b711f397 (run 45864601835) adds unified projection, canonical target validation and release manager; CI in progress at checkpoint. Verify actual conclusion before promoting.

## Still missing before live apply

Actual kernel transaction backend binding projection to IPv4 allocator and IPv6 detached stage, owned IPv4/IPv6 egress guards, strict ownership ledger, shared lock and recovery journal, postcondition verification and rollback; effective per-device current route discovery for both families; probe freshness, corroborated hard-outage detection and observation persistence; native kill switch/DNSVPN interactions; lifecycle/event scheduling, production release manifest and installer/rollback; operator physical preflight, migration and canary tests. Do not confuse fake backend, independent kernel mock or source CI with physical acceptance.
