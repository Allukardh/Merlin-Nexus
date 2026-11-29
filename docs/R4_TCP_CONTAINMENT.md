# R4 residual TCP containment — offline review, physical gate closed

## What is established
R3 demonstrated router-originated marked IPv6 TCP and exact RPDB restoration, not absence of delayed packets. A successful descriptor close is not a proof of kernel queues draining, no retransmissions or peer responses. Linux socket(7) documents linger semantics; upstream net/ipv4/tcp.c has an explicit zero-linger disconnect branch. These are general Linux references, not evidence of the ASUS kernel's exact version, vendor patches or routing behavior:
- https://man7.org/linux/man-pages/man7/socket.7.html
- https://github.com/torvalds/linux/blob/master/net/ipv4/tcp.c
- https://linuxman7.org/linux/man-pages/man8/ip-rule.8.html

## G4 implemented mitigation
On the private Linux adapter, set SO_LINGER on with zero interval and read back the exact struct before preparation. Check again before connect and before close after any attempted connect. Always attempt one close, no retry; an inconsistent close option returns uncertainty. Real local TCP6 loopback test with no payload observes ECONNRESET at the peer; also test option divergence without connection. This does not prove absence of queued SYN/RST, late peer packets or firmware rebuild races.
The private native entry refuses all ten marked tunnel cells BEFORE filesystem, rules or socket side effects; prepare/connect also refuse them. The two mark-zero WAN cells are not affected by this specific gate, but remain private and not physically authorized. Simulated cycle contracts remain testable; do not mistake simulated success for native availability. This is a deliberate temporary safety interlock, not a solution to the measurement problem.

## Selected next design direction (not implemented, not authorized on router)
Prefer route containment to guessing a drain interval: investigate a boot-scoped, journal-owned terminal protection for reserved diagnostic marks, independent of each transient lookup. Different paths need disjoint reserved marks so a delayed marked packet from one tunnel cannot select another tunnel's transient table. For a minimal first proof, one WGC and one existing destination, exact local-origin selector, exact full mask, priority collision checks, verified prohibit while lookup absent. Keep protection after removing the per-cell lookup; avoid a return to ordinary WAN fallback for the diagnostic mark. Expand only after verifying actual native mark readers/writers, IPv4/IPv6 policies, firewall and wire behavior. A mark namespace or priority is not approved solely from prior one-mark R3 evidence. No blanket changes to existing mark allocations, no broad firewall flush, no changes to native WG, global sysctls or controller policy. A long-lived guard changes the baseline and lifecycle; do not repurpose existing exact-baseline proofs by relaxing them. Needs distinct owned ledger, boot identity, native rebuild handling, collision audit and a separate explicit release/recovery protocol. Future physical acceptance requires operator approval and evidence; if a boot-scoped guard is unacceptable or impractical, reconsider design rather than silently install. A local output filter may be evaluated as independent protection but must not be assumed to preserve marks or cover unmarked kernel-generated replies. Neither terminal protection nor SO_BINDTODEVICE proves all packets, including late replies, are marked; actual wrong-interface egress and late generated resets need scoped observation. No claim of universal leak protection.

## Acceptance gates
Before a new marked native entry: closed local test plan for no connect, connected, refused, timeout, cancellation and interrupted process; prove the guard is retained when any lookup is removed, other paths cannot take a previous cell's marked traffic, ordinary unmarked WAN unaffected, exact rule/boot ownership preserved; check actual kernel/firmware capability and supported passive capture tools first, no install; then explicitly scoped physical trial, observe actual egress on WAN and selected tunnel during and after close, including late responses, and record limitations of packet observation. No finite packet capture establishes impossibility of future traffic. Do not require repeated F0–R3 or retest the old binary without reason. Revisit R4 admission semantics if containment changes the environment baseline. Do not clear inherited SOCKET_STARTED/FINISHED evidence merely because an FD, PID or TCP table entry is absent. No arbitrary sleep, no automatic marker clearance. Current G3 READY-only recovery remains unchanged.


## G5 offline model (2026-11-28)
The separate containment policy contract models one WGC1/Cloudflare pilot and a hypothetical ten-cell matrix. Native mangle observed during R4-D uses MARK --set-xmark 0x1/0x1 in PREROUTING/POSTROUTING for the five WGC interfaces. Therefore exact full-mask terminal protections cover both each proposed base mark and its low-bit-set variant. Only the base mark can select the one active lookup; the variant terminates in prohibit. Different paths have distinct proposed base marks; same-path different destinations remain destination-specific. This addresses the modeled low-bit change, not arbitrary mark rewriting or packet delivery. Proposed allocations 0x40000000, 0x41000000, 0x42000000, 0x43000000, 0x44000000 and priorities 10000..10020 require actual collision audit. They are not reserved or installed. No permission inferred from the prior R3 0x40000000 experiment. The pure model proves 220 selection cases and exact expected policy rows, not native egress. The pilot must be the sole first scope. Native marked entry remains interlocked; no changes to the old cycle or environment baseline. Future audit must account for local table precedence, native table/dev and peer identity, exact rule ownership, low-bit behavior and any other mark transformations/late unmarked replies, cached routes and firmware rebuilds. No claim of universal traffic protection.


## G5B baseline audit and minimal pilot path (2026-11-28)
The private audit now reuses the R4-D collector and fingerprints two complete baseline observations. It adds the IPv6 local table (target must not match) and exact mark-zero/base/low-bit route queries (all must select same WAN source/device before any overlay exists). Additional IPv6 NAT/security tables are collected, not semantically approved. Inventory `/proc/net/ip6_tables_names` must explicitly list filter, mangle, raw, nat, security before deliberately querying them; missing or ambiguous inventory stops the audit. This is conservative, may refuse the actual firmware, and avoids knowingly querying unloaded tables; it is not proof that an absent table is unsupported or that a loaded table cannot change. No new install, modprobe, arbitrary shell or live command. Native R4-D IPv4 mangle observation remains inherited. Capture equality does not prove no intervening drift.

Next scope: request a separate minimal passive physical capability observation when appropriate, without a new binary transfer or rerunning F0–R3: kernel identity, `/proc/net/ip6_tables_names` and `/proc/net/ip_tables_names` if readable, native capture executable presence (use direct path checks, not absent `command` or `stat`), no capture yet, no optional package installs. Decide from observed capability whether optional tables need a revised proof; do not force-load missing tables. Separately design one-pilot boot-scoped owned guard ledger: exact boot, target, original/low-bit selector pair and prior baseline; write-ahead intent and readback per add; guard pair both positively proved before lookup; lookup own receipt, remove lookup without removing terminal pair; guard-only is a distinct verified retained state, not original baseline; block generic controller and other pilots while retained guard lifecycle unresolved; interrupted adds remain uncertain; explicit release is not allowed solely by descriptor close or elapsed time, preserve through authorized boot-scoped experiment until independently verified safe release/reboot policy. This is design only, not authorization to install, keep or delete rules. No full matrix deployment, no claim of protection for unmarked peer responses or cached/in-flight packets. A later approved physical trial must verify selected tunnel and WAN packet evidence with minimal bounded capture, no payload or user-identifying raw logs in repo. Native marked entry still deliberately disabled.


## G5C retained ownership and passive capability proposal (2026-11-28)
Candidate 91613a77f6e75dd8ede7348dd2088ca5d816d697 records a single boot-scoped pilot with exact baseline digest and phases: begin, base adding/owned, variant adding/pair owned, lookup adding/owned, lookup deleting, retained. No guard removal or reuse operation; ordinary control lock and earlier recovery refuse this ledger. This is offline contract only, tested with simulated RPDB and actual temp files/flock. Do not treat a retained state as original baseline. No native writer, socket admission or release/recovery integration. The private native G4 marked gate is unchanged.

### Proposed G5-P0 — minimal passive capability observation
Separate operator opt-in by running the following in an existing router shell. No binary transfer, file writes, module loading, capture, probe, firewall or route mutation; report terminal output only. The path check is availability evidence, not execution or compatibility. Entware presence is informational only. Do not run if operator has not accepted this specific passive scope. No requirement to run older batteries again.

~~~sh
(
  echo '=== NEXUS G5-P0 ==='
  uname -srm
  for f in /proc/net/ip6_tables_names /proc/net/ip_tables_names; do
    echo "--- $f ---"
    if [ -r "$f" ]; then cat "$f"; echo "read_exit=$?"; else echo unavailable; fi
  done
  echo '--- capture executables (presence only) ---'
  found=0
  for p in /usr/sbin/tcpdump /usr/bin/tcpdump /sbin/tcpdump /bin/tcpdump /opt/sbin/tcpdump /opt/bin/tcpdump; do
    if [ -x "$p" ]; then printf '%s\n' "$p"; found=1; fi
  done
  [ "$found" = 1 ] || echo 'none in checked paths'
  echo '=== G5-P0 END ==='
)
~~~

Only collect kernel identity, table names and executable paths, no public/private addresses, keys, NVRAM or packet data. Assess actual availability before adapting inventory grammar; missing optional tables not presumed supported or empty. This does not authorize guard installation, active traffic, capture, reboot or production. Keep raw console logs out of Git, record sanitized results only.


## G5D pilot-specific read-only inspection
Candidate 9f8bcd420fd4f43febb7db07f3e194b580d329ea adds exact phase/shape classification and independent observation under existing shared lock; ordinary inspection/recovery refuses pilot presence. The retained shape is observational only, not positive routing or packet-drain proof. G5-P0 still proposed; no output yet. Prior passive command above remains the next capability observation; no transfer or earlier battery repetition. Native execution remains blocked.


## G5-P0 physical evidence and G5E adaptation (2026-11-28)
Actual terminal output: Linux 4.19.183 aarch64; IPv6 inventory nat/raw/mangle/filter and IPv4 raw/nat/mangle/filter, both read_exit=0. security not listed in either; no claim of unsupported table. tcpdump executable absent from six checked paths, not exhaustive absence. G5-P0 complete. Do not force-load security or install tcpdump. Candidate 5fe3ec86443823dd406452e1cb271fbd43c15572 changes audit digest domain to v2: require the four observed names for both families, optional security presence, include both inventories with before/after comparison, do not query absent IPv6 security. Unknown/missing required/duplicate tables fail closed. IPv4 non-mangle contents still not audited, no semantic/physical egress proof. Native first: AF_PACKET protocol-zero capability helper, based on https://man7.org/linux/man-pages/man7/packet.7.html. Checks proc presence, opens unbound SOCK_DGRAM protocol zero, reads back domain/type/protocol/index then closes; no packet reception or transmission, no capture or raw output. Local actual packet socket creation test skipped due to unavailable permission/capability; invalid FD/ordinary UDP/canceled test passed, ARM64 compiled. Firmware compatibility unproven. Next scoped native capability and passive audit CLI only after verified CI and operator authorization, no repeated G5-P0. If supported, later evaluate filtered observer bound to exact ppp0/wgc1 indexes, fixed pilot TCP tuple, bounded metadata only and drop accounting; no promiscuity, payload logging, promiscuous capture or package installs; separate explicit authorization before receiving packets. If absent, revisit evidence options rather than invent support. G4 native marked gate remains in force.


## 2026-11-28 — G5C CI verified; cumulative G5D/G5E/G5F publication
G5C exact e1d66945eed606b257c2e2fc0b2893017e42a77a CI 46205552134 completed SUCCESS every step, artifact 15287957363 available (1416854 bytes, GitHub SHA256 ac3f3b3943ae2d6052b85c547b79226456ddc7211fd5469dfec32d9d87172d92, archive not independently downloaded). Main e3598ac differs only by docs. G5F candidate d38b360bfca81ded4e78052589a185820d7e3455 tree 1598285ce51c0dcb81669a7509d90e9e718fc6e9 parent 5fe3ec8. Seventeen exact Go blobs from cumulative candidate verified and overlaid actual main. G5F adds narrowly confirmed CLI `r4-pilot-capability --confirm` with fixed WGC1/Cloudflare, no additional args, bounded 40s context, 30s audit budget inherited, independent sanitized baseline and dormant packet-socket status, emits report even on partial failure then nonzero exit. No digest/addresses/keys/raw errors or native output in report; closed stage labels only. Unsupported platform refuses. No active TCP, bind/capture, rule writer, recovery, state files or rank change; native marked gate remains. Baseline is read-only evidence, not atomic snapshot or permission; does not take/create control lock. Protocol-zero socket opening capability is not capture support or proof of safe firmware behavior. No physical invocation yet; new scope requires operator opt-in. Actual local Go 1.23.2 workspace /mnt/data/nexus-r4e-work: go test -count=1 ./internal/measureproof ./internal/runlock ./internal/systemio PASS (0.515/0.016/0.002s), CLI helper file-pair test PASS (0.003s); vet both PASS; race both PASS (1.847/1.031/1.016 and 1.008s); static Linux ARM64 test builds measureproof and CLI helper both PASS, file verified AArch64. Positive dormant AF_PACKET local test explicitly SKIP capability unavailable (reconfirmed), not a PASS. Local reconstructed packages and standalone CLI helper files only; full cmd/nexus dispatch and whole-repo build require CI. Seven new G5F blob hashes match local gofmt/tested code (main exact original formatting plus import/usage/dispatch):
- internal/measureproof/pilot_pending.go 921c217e7d4870c9cf73c7dfddabd384ca828546
- internal/measureproof/pilot_pending_test.go 6b37bb1378cbc462217cc92272ebf2443a92a85e
- internal/measureproof/pending.go 3e334098bc535b0e01982e88b7d211f4c2ec41d4
- internal/measureproof/recover_ready.go d7774431873214fbda23479263f5c66d1e4c212c
- internal/measureproof/pilot_audit.go 67e5fe9ffb8c778b3f1a4e7d662b4cbb8a7fa1d1
- internal/measureproof/pilot_audit_test.go 108b28684309869ec863acea85eba02cc4392423
- internal/systemio/r4_pilot.go acb67b3539a298257d9289313ff3e0c7c55f48cb
- internal/systemio/r4_pilot_test.go e16c8b460f3a5ddb1436d71f73dcb753ccd7478c
- internal/measureproof/packet_capability_linux.go f7c86e5c957181213488db15969c7c130bbd58d9
- internal/measureproof/packet_capability_linux_test.go af09d478d1be10e802b993da0ddbeb7c39c8b8f1
- internal/measureproof/pilot_capability.go 5b1cae75e67f0fe8fe34cf37c02db2b75fd353ef
- internal/measureproof/pilot_capability_linux.go 813603e1b4620ad2c140b111d6698a370635386d
- internal/measureproof/pilot_capability_other.go 564b8099ca7500bde1bacac12b20adec3c8934e8
- internal/measureproof/pilot_capability_test.go 7560cf77d0b308718cd5642d12a64dfc6f77265f
- cmd/nexus/pilot_capability.go e0e50c6416fcc61433692c85fe592148d6b26eb2
- cmd/nexus/pilot_capability_test.go 33341c9e19129fe19ee048cb9bf07f6f4d9b454b
- cmd/nexus/main.go 9559f5850fb854375d25f03e1149c50cf97208b8
First next gate: confirm new exact technical CI run and artifact; if green, prepare single scoped physical G5-P1 diagnostic from verified binary, SHA256 on destination once, no older battery repetition. Do not use old binary for new command. No capture or live rules authorized. Avoid extra speculative development while awaiting actual AF_PACKET capability and audit evidence. No raw terminal log in Git. G5-P0 already complete. No new install or router action.
