# Roadmap

0. **DONE:** freeze references, charter, continuity and succession.
1. **CI foundation demonstrated:** port selected Go source/test packages, modern profiles, read-only CLI, pure unified destination and scoring. Latest code CI verification pending at checkpoint.
2. **IN PROGRESS:** strict inventory, read-only dual-family probes/scoring, unified projection, IPv6 effective destination/WAN mock adapter, staged transaction orchestration implemented. Actual shared lock, recovery journal, real kernel backend (IPv4 allocator + IPv6 detached staging + guard ownership + coordinated rollback), verified observed effective policies, freshness and corroborated outage still required. No production apply.
3. Full route matrix (base, alternate, WAN, recovery, missing family, unknown, disabled device, collisions, concurrent hooks, DNS and state-write failure); release manager ported but production CLI/lifecycle/migration still to implement. Offline fixture/mock evidence only.
4. Physical preflight, backups and removal of legacy controllers; read-only discovery, single canary, WGC1–5 multi-device, reboot/firewall/events, DNS, native kill switch, gaming transition timing. Rollback on failure; no format required.
5. Integrated soak including Proton evening congestion; latency, loss, jitter, transition metrics, throughput only bounded and justified.
6. Optimize (former AVP phase 7): tune profiles/cadence/score and operator controls. Profiles shipped in foundation, calibration here. Evaluate WebUI after core.
7. Stable 1.0 after physical gates. Future functions scoped separately.
