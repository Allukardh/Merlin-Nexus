# Merlin Nexus — current handoff

## Closed offline stage

The exact egress evidence contract is validated offline. Technical base for the next work is [`7e07763dfdd40dff9ec7c43d1d93d9d7a2d6cf1d`](https://github.com/Allukardh/Merlin-Nexus/tree/7e07763dfdd40dff9ec7c43d1d93d9d7a2d6cf1d), reachable on `work/g5-egress-contract`, based on `b8caf4a5dcd03007409cbfabc487e64619abe1cb`. The `main` branch carries the handoff. Begin code work from the verified technical ref unless a newer verified revision supersedes it.

- [CI 46294235626](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46294235626), job 141444454522, completed SUCCESS for that SHA. Vet, normal and race tests, offline plan, static Linux ARM64 build, verifier and upload passed. Local focused tests, ten race repetitions, package vet and ARM64 test cross-compilation passed.
- [Artifact 15324385370](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46294235626/artifacts/15324385370) was independently verified in the completed work and remained available at handoff. ZIP SHA-256 `2b7c5bc39e8f58491f2f2c195a5aa501b7f79175aa22a09a6374baf4741d9380`. ARM64 executable SHA-256 `21eab702082fa2df97a845b0d6ff18274e20d0baf4347af5b0e951e4fe0b0503`, 3,604,632 bytes.
- The private coordinator correlates egress evidence to the exact prepared IPv6 TCP tuple, boot, baseline and bind index. It rechecks the restriction before and after writing `connect_possible`, then again before retirement. Post-write drift or uncertainty keeps ownership and rules for inspection. Equal snapshots alone leave continuity unproven. Native retirement, the G4 marked interlock and production approval are still open.
- The isolated mark-rewrite controls passed on Linux 6.18/nf_tables and Debian Linux 4.19/legacy. The WAN peer accepted the uncontrolled rewrite, the preinstalled exact deny blocked the forced wrong-egress case, and the tunnel control connected. The separate queue fixture showed that packets already below the software hook can still be delivered. Both results are guest evidence.

Full chronology, exact prior binaries, source references and fixture details are preserved at the [previous immutable handoff](https://github.com/Allukardh/Merlin-Nexus/blob/8ba7590e10e58b99f818461ed5f571f015420f96/docs/CHAT_HANDOFF.md). Use that record for deeper review rather than loading old chats, temporary worktrees or raw operator exports.

## First unfinished action

**Design and test durable ownership of the exact egress guard in the offline model.** Start with [`pilot_session.go`](https://github.com/Allukardh/Merlin-Nexus/blob/7e07763dfdd40dff9ec7c43d1d93d9d7a2d6cf1d/internal/measureproof/pilot_session.go), [`pilot_ledger.go`](https://github.com/Allukardh/Merlin-Nexus/blob/7e07763dfdd40dff9ec7c43d1d93d9d7a2d6cf1d/internal/measureproof/pilot_ledger.go), and their matching tests. The current v1/v2 records cover RPDB ownership and possible connect, while the ephemeral tuple and independent egress guard are in-process evidence. Decide the persisted identity and write-ahead transition before planning any rule insertion. Bound it to the boot, baseline, reserved tuple, exact guard and hook position. Preserve compatible handling of old records. Tests should establish the read-only pending result for an interrupted installation or mismatched shape, including a pre-existing matching rule with unproved ownership.

After that offline gate, plan how to obtain independent ASUS evidence through the actual firmware egress path, including acceleration and tuple/mark transformations. Review existing physical evidence before requesting a narrowly scoped new operator action. The recorded build flags and software trials leave those firmware behaviors open. Keep the current interlock and preserve owned rules when admission or retirement is uncertain.

## Physical state

- ASUS RT-AX88U Pro running Merlin 3006.102.9_0, Linux 4.19.183 aarch64. F0–F4 and scoped legacy retirement M0–M5 complete. R1–R3 completed in their original scope. Ten tunnel TCP cells connected and two WAN cells timed out. Prior native state was restored. WAN IPv6 reachability remains inconclusive.
- R4-A and G5-P0/P1/P2 completed in scope. G5-P2 verified the locked filter and dormant counters on `ppp0` and `wgc1`. It leaves active packet reception on the ASUS open.
- G5-P3's one-shot unmarked trial stopped before opening TCP or packet sockets. Passive follow-up verified the `wgc1` address and a candidate in its table. The unbound mark-zero lookup used `ppp0`, while the mark-zero lookup scoped to `wgc1` failed. This experimental path is retired under that baseline. Prior R3 success was with the scoped marked route.
- There is no pending operator action. Physical tests with new marked traffic, packet capture or rule changes require separate scope approval. Preserve Merlin, WireGuard, VPN Director, Diversion, amtm and native-first operation. New install, reboot, broad accelerator changes and production activation require their own scope. Preserve sanitized evidence in Git.

## Resume from a new chat

Read [START_HERE.md](../START_HERE.md), [AGENTS.md](../AGENTS.md), the [working agreement](WORKING_AGREEMENT.md) and [continuity standard](PROJECT_CONTINUITY_STANDARD.md). Confirm the live `main` and named technical refs before editing. Continue with the first unfinished offline action. The operator requested that work proceed autonomously offline and that updates requiring attendance wait for a genuine decision or router action.

The deferred priority after safe calibration is automatic service endpoint discovery for the PS5/Genshin Impact and LG OLED C2, followed by general-use clients and a bounded shared measurement cache. Preserve one coordinated dual-stack egress decision per device and verified fallback. See [SERVICE_AWARE_MEASUREMENT.md](SERVICE_AWARE_MEASUREMENT.md).
