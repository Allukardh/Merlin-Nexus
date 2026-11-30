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


## 2026-11-28 — exact G5D/G5E/G5F publication and physical diagnostic gate
Main technical ref 910a79b511679b94013c67775f4413e17119debb confirmed; exact CI 46207486502 https://github.com/Allukardh/Merlin-Nexus/actions/runs/46207486502 observed queued, no verdict or artifact. First gate verify exact run and available artifact. After green, obtain actual binary SHA256 (distinct from archive digest), prepare one destination verification and explicit G5-P1 opt-in command `./nexus r4-pilot-capability --confirm`. No transfer or run yet; no old binary, no repeated G5-P0, no capture, active TCP or rule changes. JSON reports separate baseline and dormant protocol-zero AF_PACKET capability, nonzero exit on incomplete evidence, no sensitive raw fields. G5F local tests and limitations recorded above. Actual firmware result required before designing capture or enabling marked pilot. Do not add speculative layers to fill waiting time. This checkpoint only modifies ignored Markdown.


## G5-P1 execution gate — prepared, not yet released (2026-11-28)

Exact code 910a79b511679b94013c67775f4413e17119debb; Go CI 46207486502. At the latest check, setup, vet and full ordinary tests succeeded, race test running; build, archive verification and upload not complete, no artifact available. Do not run an old binary or trigger a replacement workflow.

Reviewed .github/workflows/ci.yml and tools/verify_preview.py at exact code. The artifact name is nexus-linux-arm64-offline-preview. Its ZIP must contain exactly nexus, nexus.sha256, commit.txt. The workflow verifies the locally generated preview ZIP, ELF AArch64 static shape, checksum and commit, and Go build metadata (vcs.revision exact, vcs.modified=false, GOOS=linux, GOARCH=arm64, CGO_ENABLED=0). The uploaded artifact ZIP digest is not the executable digest or necessarily the workflow's temporary preview-ci.zip digest. Validated availability of decoded job logs using the previous successful job 141167296190: the verifier emits JSON binary_sha256, binary_bytes, commit and ELF result, so retrieve the NEW job's verified binary hash after its successful conclusion. Do not reuse a previous hash.

Release conditions: exact workflow head SHA, every step success, non-expired artifact under that run, actual executable hash from verification job output (and archive metadata; if downloading independently, verify ZIP and contents). Give operator the direct workflow/artifact link and actual hash. Operator transfers only nexus from that verified archive using WinSCP into a new isolated /tmp/nexus-g5p1-910a79b/ directory, not existing /tmp/nexus control state. Set chmod 700 on that binary. Perform ONE destination binary SHA256 comparison against the exact hash before execution, fail closed on missing command/file or mismatch. Then one invocation of ./nexus r4-pilot-capability --confirm, print exit status even on failure, retain JSON. Do not issue executable instructions with a guessed/placeholder digest; fill actual hash at release. No installation, packet reception/transmission, capture, TCP connection, firewall/RPDB writes, reboot, rank or service changes. This is the new diagnostic only; operator opts in by executing it. No repeat of G5-P0 or R3.

Interpret independently:
- baseline verified + packet_socket verified: capability evidence for the next bounded observer design; still no guard ownership, packet capture, traffic isolation or live marked admission.
- baseline not_verified + packet_socket verified: use closed baseline_issue stage to narrow real firmware investigation. Do not weaken baseline by assumption; packet socket capability alone may be usable later.
- baseline verified + packet_socket not_verified: preserve baseline evidence, examine sanitized packet_issue before considering native alternatives. Do not install tcpdump or change capabilities without separate decision.
- both incomplete or not_run: record actual status and investigate specific blockers; no generic repeat or broader probes.
A nonzero exit is valid diagnostic evidence, not permission to rerun indefinitely. A stable two-pass read is not an atomic snapshot; protocol-zero socket capability is not yet filtered capture support. AF_PACKET precheck reduces but does not eliminate module-autoload race. No positive local AF_PACKET proof (permission skip). Full marked path remains interlocked. No additional code changes needed before G5-P1 evidence; prioritize verified physical result and avoid speculative expansion.


## 2026-11-28 — G5D/G5E/G5F CI PASS; G5-P1 released for scoped operator opt-in
Exact technical ref 910a79b511679b94013c67775f4413e17119debb, workflow 46207486502 completed SUCCESS, every step green including full vet/test/race/plan/ARM64/verification/upload. Artifact 15288044399 nexus-linux-arm64-offline-preview non-expired, 1448583 bytes, GitHub-reported uploaded ZIP SHA256 44a9f21e08db219a62d8099a749e4c9403157a338cd777e14effc935c80ccce2. Decoded verified job 141173410072 reports exact executable SHA256 ca2d9d4e8eea76f323b174e59ad1a204f2d6b1b68748de2e980975a7d2f3b9de, 3604632 bytes, linux-arm64-static-shape, exact vcs.revision 910a79b511679b94013c67775f4413e17119debb, vcs.modified=false, GOOS=linux GOARCH=arm64 CGO_ENABLED=0, binary_executed=false, apply_enabled=false. Temporary CI preview ZIP hash cbe655f7936fb99c6a190a59e71077ee9b13be0ae50f82ffbe58a8c95075dafc is NOT uploaded ZIP hash. Verified metadata and CI log, did not independently download archive. Release scope: operator downloads artifact from https://github.com/Allukardh/Merlin-Nexus/actions/runs/46207486502/artifacts/15288044399, extracts only nexus to /tmp/nexus-g5p1-910a79b/ via WinSCP, checks executable SHA256 once against exact above, chmod 700, then runs ./nexus r4-pilot-capability --confirm once, returns JSON and exit status even if 2. Fail closed on any mismatch or missing checksum tool/file. No packet capture, TCP connection, native rule change, production, reboot or install. Protocol-zero socket only; baseline and packet result independent, neither grants admission. G5-P0 already complete; no need repeat. Await physical G5-P1 result; no speculative code changes. No router action executed by assistant. Docs-only checkpoint.


## G5-P1 physical PASS; G5G offline kernel filter (2026-11-28)
Operator terminal attachment RT-AX88U_Pro-5EE0.local read directly from uploaded bytes: SHA256 PASS for ca2d9d4e8eea76f323b174e59ad1a204f2d6b1b68748de2e980975a7d2f3b9de; G5-P1 JSON scope wgc1/cloudflare; passive baseline and protocol-zero socket only, baseline verified, packet_socket verified, diagnostic_exit=0. G5-P1 complete. No raw terminal or shell identity committed. This establishes actual firmware baseline collector and dormant AF_PACKET capability, NOT packet reception, wire egress or guard admission. No repeat G5-P0/P1. G5G adds private Linux classic BPF filter construction only, fixed Cloudflare IPv6/443 + actual local global IPv6 and nonzero port, exact both directions, IPv6 direct TCP only, header/declared length checks, returns 54 bytes (40 IPv6 + TCP through flags, no options or application payload for valid matching packets), rejects mismatches and unsupported packet formats. Real kernel cBPF attached to private AF_UNIX datagram socketpair, synthetic data only: 14 accepted and 110 rejected datagrams per run, six invalid tuples, 100 repeated suites PASS, go vet PASS, race PASS, static Linux ARM64 test compilation PASS. Actual local Go 1.23.2, isolated two-file module /mnt/data/nexus-g5g-work, NOT full reconstructed repo; exact hashes 5795bad656e86df90836277e9fe3c30926d9931f and 8e029121a67cd849d7fb5b038d36a3c9450472e2. No positive AF_PACKET reception test, no native socket bind/capture implementation, no new router action. Full repo CI required. SOCK_DGRAM cooked packet layout and direction per packet(7) https://man7.org/linux/man-pages/man7/packet.7.html, must verify on actual ppp0/wgc1. Exact tuple filter deliberately misses rewritten source/port, extension headers/fragments, encapsulated outer traffic, unsupported header layouts/offloads; zero observed packets not proof of no leakage. Do not use as universal negative evidence. Next bounded metadata observer design must establish capture before connect using prepared socket local identity, attach/lock filter before activation, per-interface bind/readback and direction, drop accounting and finite resource bounds, no raw output/payload, assess blind spots separately. No new marked native admission, no capture until explicit scope approval. Retained guard and actual egress proofs remain distinct. Prior CI 46207486502 SUCCESS; publish two exact Go files in one technical batch and verify new CI/artifact. Do not run old diagnostics again.


## G5H bounded observer accounting candidate (2026-11-28)
G5-P1 physical PASS remains established. Reopened actual local upload RT-AX88U_Pro-5EE0.local and confirmed SHA256 PASS, baseline/packet_socket verified, exit0. No repeat needed. Main before checkpoint f26de59e873f21f9a84678fed4c29657c8a744dc; G5G exact technical ref 9f001e6a88dc3c67a328cec8294752753a04e256, CI 46211217798 in_progress, vet/full normal tests PASS, race last observed running, no artifact. G5H candidate 4efd3973f6e838a57c41b4faad49423e41ffdcc7 tree edd499593da9dfbe6f40de7647cb58d7b317ac3d parent 9f001e6, NOT on main. Two exact Go blobs checked against local tested git hash-object and candidate tree:
- internal/measureproof/packet_observer_linux.go 1a3373c738d7638c8f938d29a552e9f881f14b56
- internal/measureproof/packet_observer_linux_test.go 102cfb7c2e63e88287db5f46c52ef5b8962b9741
Local isolated four-file module /mnt/data/nexus-g5g-work, Go1.23.2, exact G5G hashes rechecked. After final loss-counter refinement go test -count=100 ./... PASS (0.053s), go vet ./... PASS, race PASS (1.028s), CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go test -c PASS (file static AArch64). Not full repo local. Four new top-level tests: 20 valid observations across 2 paths x 2 directions x 5 flag categories; 16 invalid metadata/header/time cases; seven final-statistics/window cases; five invalid initialization cases and hard 256-packet limit. Counts by WAN/tunnel and in/out, exclusive flags RST then FIN then SYNACK then SYN then other; not TCP sequence/state validation, not deduplicated. Private pure accounting contract accepts 54-byte G5G header only, rechecks exact tuple and header version/TCP length grammar, socket path index and host-order ETH_P_IPV6, PACKET_OUTGOING for forward / PACKET_HOST for reverse; monotonic receive clock expectation, 10s span, hard 256 total cap conservatively marks incomplete at cap. One-shot finish requires both trusted fresh-socket statistics identities, zero drops and matching count, bounded positive span. Latches first fault; preserves all prior counted observations and valid per-path kernel packet/drop counters even on incomplete/limit; invalid stats never adopted. Zero observed packets can be accounting-complete with zero matching stats; NOT evidence of no leak or healthy path. No raw address/header/port in output, no storage, no native AF_PACKET receive, no changes to existing socket or CLI. Actual receiver must verify fresh stats epoch, Linux PACKET_STATISTICS semantics/reset, interface identity and filter locking, bounded poll/recv/stop/close and positive observation with expected layout; no arbitrary delay or queue-drain claim. Exact tuple blind spots remain (rewrites/extensions/fragmentation/other encapsulation, no guarantee after window). Next verify 46211217798/artifact then overlay two exact G5H blobs onto actual main in ONE technical CI. Independent next G5I minimal dormant filter-install/readback/lock and adapter design, check actual Linux 4.19 packet semantics before receiving, separate explicit physical scope. Avoid full matrix or production enablement; no actual capture, rule mutation, active measurement or ASUS action this turn. Docs-only checkpoint. Older attachments may expire; raw logs not committed, no reupload required for current step.


## 2026-11-28 — G5H published; G5I dormant locked native filter candidate
Operator requested safe advance while dining. G5G exact 9f001e6a88dc3c67a328cec8294752753a04e256 CI 46211217798 SUCCESS all steps; artifact 15289799328 available (1448659 bytes, GitHub-reported SHA256 cd17a76f55f88624ec330ea3c46355bb1d57ce7675be5d925a5c339605dae2db; archive not independently downloaded). Two exact G5H blobs from 4efd3973f6e838a57c41b4faad49423e41ffdcc7 overlaid actual main, technical ref 253e92ca87f6a2fb51bec97f00c6be0213582e95 confirmed; exact CI 46213552395 https://github.com/Allukardh/Merlin-Nexus/actions/runs/46213552395 in_progress, no conclusion or artifact verified. G5I candidate e1350fe7e464cf24067586b11ad731fb0f06c2c8 tree 6ec78c8ba4acbd5744a5ed6ad2f93f566bd29750 parent 253e92c, NOT on main. Three exact Go blobs checked against local tested git hash-object and candidate tree:
- internal/measureproof/packet_capability_linux.go 1b81591d883ca1e17679cb3824caceba5721a8f5
- internal/measureproof/packet_filter_lock_linux.go 77bb14dc08e4be4a34d565f76a456fa37cc9c170
- internal/measureproof/packet_filter_lock_linux_test.go a24381f914b7f7d74d6dd150891914ee6bf5534e
Local /mnt/data/nexus-g5g-work, isolated 7-file module, Go1.23.2. Prior G5G/G5H 4 hashes checked, original capability source hash f7c86e5c957181213488db15969c7c130bbd58d9 verified before refactor. Final go test -count=100 ./... PASS (0.084s), vet PASS, race PASS (1.027s), CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go test -c PASS, file confirms static AArch64. Positive dormant AF_PACKET filter/stats test skips on unavailable permissions locally; invalid input/cancellation checked before skip. No full repo local test. Real Linux AF_UNIX tests: SO_GET_FILTER exact instruction count and content; rejects altered/shorter/longer/nil expected program, SO_LOCK_FILTER readback; actual kernel EPERM for replace/detach/unlock, clipping still 54 bytes; wrong FD and wrong domain rejected. Native filter adds kernel ancillary checks for IPv6 EtherType and exact positive signed-int32 interface index before G5G tuple/length checks; invalid index and wrong/no native metadata rejected, native prefix jump targets tested; positive matching AF_PACKET metadata NOT tested locally. Fresh dormant protocol-zero stats check requires TPACKET_V1, exact 8 bytes and zero packet/drop counters. Reuses existing protocol-zero descriptor lifecycle, verifies dormant before and after private callback, always closes once; original CLI scope unchanged, new probe private/no caller except tests. Callback trusted internal, not a capability sandbox. No bind/receive/send in new production code, no capture, no router action. No change to G4 marked native gate.


## G5I upstream ABI and capture-lifecycle findings
Reviewed upstream stable Linux v4.19.183 net/core/dev.c (https://github.com/gregkh/linux/blob/v4.19.183/net/core/dev.c) ptype_head and dev_queue_xmit_nit: outgoing taps use global/per-device ptype_all; an IPv6-specific protocol subscription can miss egress. Future active observer requires per-interface ETH_P_ALL tap, never unfiltered: create protocol-zero, build exact tuple+IPv6 protocol+index filter, attach, read back, lock, read back, then activate exact interface; reject any mismatch. This is upstream evidence, not exact ASUS vendor code or affirmative capture proof. G5I now constructs required metadata-prefixed filter and verifies filter identity/lock offline. Kernel-side filter rejects unrelated protocols before tuple parsing. No actual ETH_P_ALL subscription added. Upstream v4.19 net/core/filter.c sk_get_filter https://github.com/torvalds/linux/blob/v4.19/net/core/filter.c confirms instruction-count optlen; net/packet/af_packet.c https://github.com/torvalds/linux/blob/v4.19/net/packet/af_packet.c confirms packet_rcv filter clipping and queue/drop accounting, PACKET_STATISTICS copies/resets counts, tp_packets includes drops; packet_bind protocol zero falls back to current protocol after activation, so do NOT assume rebinding zero stops a live socket. Exact stable af_packet.c URL could not be retrieved in this round; reviewed upstream v4.19 base instead. Need actual firmware verification. Candidate stop direction (design only): consider rebind to specific IPv4 EtherType on same ifindex, with locked IPv6-only filter rejecting all deliveries, verify upstream unregister synchronization and actual readback; then bounded queue drain and one final stats read, close. This is not an atomic proof of no late traffic; if stop cannot be established, report incomplete and close, retain any positive WAN observations. Do not rely on repeated stats reads, arbitrary sleep, or successful close to assert no future packets. If statistics absent, wrong version/identity, mismatched counts, queue not drained, or lost interface, mark incomplete. Need positive outgoing/incoming test for each actually observed device and layout, bound interval/256 caps, no broad capture or promiscuity, no payload or raw logging, no production activation. Next G5J: implement minimal bounded private native observer lifecycle, including safe stop and fault tests, then propose explicitly authorized narrow physical calibration; do not require another old G5-P1 or new package. Do not start actual AF_PACKET receive before separately scoped approval. Existing guard journal, semantic collision and residual uncertainty gates still independent.

First next gate verify CI 46213552395 and artifact then overlay three exact G5I Go files on actual main in ONE technical batch. Independent next work as above. Some old attachments expired, no reupload needed for current step. Docs-only checkpoint, no duplicate CI.


## 2026-11-28 — G5H CI PASS; G5I/G5J cumulative publication
Exact G5H code 253e92ca87f6a2fb51bec97f00c6be0213582e95 CI 46213552395 SUCCESS all steps, artifact 15291303062 available (1448660 bytes; GitHub-reported archive SHA256 d4e62ca3c94c762a0d2ec494973a0514541a03b8376a135b70049bc88483a564, not independently downloaded). G5J cumulative candidate 56c92aec2cad21687bc24b355d28b0a7d1d07c77 tree 89d33cbf4a11c18bba8719c3df2e9cd48a809c3e parent G5I e1350fe7e464cf24067586b11ad731fb0f06c2c8. Seven exact locally tested Go blobs verified and overlaid actual main (3b1d86d docs-only delta):
- internal/measureproof/packet_capability_linux.go 1b81591d883ca1e17679cb3824caceba5721a8f5
- internal/measureproof/packet_filter_lock_linux.go 77bb14dc08e4be4a34d565f76a456fa37cc9c170
- internal/measureproof/packet_filter_lock_linux_test.go a24381f914b7f7d74d6dd150891914ee6bf5534e
- internal/measureproof/packet_window_linux.go ea0f4996eada07aa07e68b8bf308f880b86f083e
- internal/measureproof/packet_window_linux_test.go 6bdf86423095252b4efd654cae780bf0ed4c1162
- internal/measureproof/packet_window_native_linux.go 89bf9228343213e57c9c9c394390633fd0fc779e
- internal/measureproof/packet_window_native_linux_test.go fdb479bcc24a38058a8be4d454e2f824caf17fca
G5J private synchronous controller prepares both sockets before either activation, one trusted callback only after both active, stops both then reads bounded nonblocking queues, reads each final stats once, closes once. Immediate close on uncertain activation/stop, deferred close on panic (panic propagates), no retry. Preserves accepted observations from successfully stopped sockets even if experiment or other socket fails; expired/canceled context may prevent drain, no claim of complete evidence. Uses prior G5H 256-packet cap and 10s accounting/context budget, not hard bound on blocked kernel syscall/noncooperative caller; drain timestamps are user-space receipt time not wire arrival. Native adapter private and uncalled, fixed ppp0/wgc1 and index/UP check, fresh protocol-zero AF_PACKET SOCK_DGRAM|NONBLOCK|CLOEXEC, 64KiB requested socket receive buffer (Linux reported <=128KiB), exact filter lock/readback, zero stats. Activate per-device ETH_P_ALL only after verification; rebind same device to ETH_P_IP for stop with immutable IPv6-only filter, verifies link identity, bound protocol/index, filter lock/instructions and SO_ERROR. Nonblocking recvmsg only after stop, exact 54 bytes, reject truncation/control truncation/wrong sockaddr; convert network order metadata, separate G5H tuple/direction checks. One final TPACKET_V1 8-byte stats read after stop, identity recheck, count/drops checked by controller. No positive AF_PACKET capture/stop/stats test, no CLI, no active measurement caller, no raw packet log or transmission API. Upstream Linux v4.19 af_packet.c packet_do_bind invokes __unregister_prot_hook(sk,true), synchronizing old taps (https://raw.githubusercontent.com/torvalds/linux/v4.19/net/packet/af_packet.c); vendor behavior not proven. Exact tuple limitations, queue drops, interface recreation ABA, offload and unobserved packet forms remain; no absence-of-leak conclusion. Local isolated 11-file module /mnt/data/nexus-g5g-work Go1.23.2; exact seven prior hashes checked. Actual final go test -count=100 ./... PASS 0.123s; go vet PASS; race PASS 1.024s; static ARM64 test compile/file PASS; 16 lifecycle cases including normal, failures, cancellation/deadline, additional panic close and unprepared native descriptor guard tests. Positive dormant AF_PACKET lock capability explicitly SKIP local permission; active native adapter never invoked on valid input, no actual reception test. Existing kernel AF_UNIX synthetic tests PASS. Full repo CI pending. Next verify exact CI/artifact, then prepare a separately scoped physical calibration proposal: first dormant locked filter+stats verification on actual ppp0/wgc1 without reception; decide if combined bounded observer validation can be safely authorized with positive expected packet evidence, no marked path or production changes. Need real firmware semantics before calling native observer, no speculative full matrix. G4 marked native interlock unchanged; semantic collision and retained guard/socket lifecycle independent. No ASUS action this turn.


## 2026-11-28 — G5I/G5J CI confirmed; Work migration checkpoint
Technical ea04f97f48fe431e82e8a9eeff861fa313400435, CI 46215273121 completed SUCCESS all steps, artifact 15292181262 present, non-expired at inspection. Job 141197840862 reports exact executable SHA-256 f991c87b642f522123b4580e447875fcbf4cb842feb348cd39f8994e7291b147, 3604632 bytes, static Linux ARM64 and exact clean VCS metadata. Uploaded ZIP SHA-256 4732cecec2c3dce15692ab6e87127148e2c1d07e9fc1902116a99bc5876bcccf, 1448886 bytes; archive not independently downloaded. Prior checkpoint 70f38369ef1f4c10f2e57b83ba4870e0f3515b7d only docs after code. G5I/G5J private native window code is validated in CI, not physically exercised. G5-P0/P1 physical PASS unchanged. Current handoff compacted with pinned historical links and Work/credit-resilient checkpoints. Next proposed dormant calibration entry, actual positive AF_PACKET lock/stats still pending, no capture or marked native execution authorized. No technical change, no new physical action, no CI duplicate. See START_HERE and CHAT_HANDOFF for exact state and first atomic action.

## G5K — dormant calibration candidate verified, physical result pending

Technical SHA e409cad7f07f40c93c8f8739b234c1cca8c1422d, named branch work/g5k-dormant, PREPARED 06fd6cbb42864c013006d44fc62c685455545187. [CI 46220058648](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46220058648), job 141212508561, passed vet, normal/race tests, plan, static linux/arm64 build, verifier and upload. [Artifact 15294323027](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46220058648/artifacts/15294323027), 1456356 bytes, uploaded ZIP SHA-256 sha256:53f112696d8654a6b19a7a85a84f6f25df3542195566811a524df4689bedd786. Verified binary SHA-256 3418127e1f3de427649b110437453cb33c9c8ab74657f762672317a4782f1a45 from the exact CI job. The operator uses the binary digest once after transfer.

Fixed documentation-prefix source and high port serve only as filter constants. Existing fixed peer, exact filter readback and lock, fresh protocol-zero socket and verified zero stats. The interface index is embedded in the immutable filter; the socket stays unbound. Consult [operator handoff](CHAT_HANDOFF.md) for the physical gate.

## G5-P2 — physical calibration passed (2026-11-29 BRT)

Operator terminal export checked on 2026-11-29 BRT. SHA-256 3418127e1f3de427649b110437453cb33c9c8ab74657f762672317a4782f1a45 for artifact 15294323027 / e409cad7f07f40c93c8f8739b234c1cca8c1422d, `nexus: OK`, `ppp0: verified`, `wgc1: verified`, `diagnostic_exit=0`. G5-P2 physically PASS. The physical result covers the exact locked filter and its readback, zero initial TPACKET_V1 counters on fresh unbound protocol-zero sockets, successful close and the interface identity read before and after each check.

Active interface layout, packet direction, final accounting and stop are the next evidence gate.

## 2026-11-29 — G5-P4 physical result
Operator terminal export confirms approved executable hash OK and diagnostic_exit=0. IPv6 listings stable; filter OUTPUT policy ACCEPT, two rules; security not_listed; registered matches inventory stable, tcp registered, comment not_listed. This is structural/capability evidence only, not effective egress or support for insertion. G5-P4 complete; next targeted passive ordered OUTPUT listing, no new binary, no changes or module loading; exact procedure in current handoff. No raw terminal or rules recorded. Comment registration absence does not prove unsupported; no weakening of ownership token semantics. Marked native interlock remains.

## G5-P4 targeted OUTPUT follow-up — PASS
Actual terminal confirms stable ordered OUTPUT: ACCEPT, UDP then TCP destination port 53 with u32 DNS predicates, both jump OUTPUT_DNS. No direct overlap with expected TCP/443 at that hook. Candidate comment-free chain shape modeled offline in 527011eb; no native syntax/insertion proof, no ownership/admission from shape. See G5 ownership doc on work/g5-integrated and current handoff. No router action, no raw terminal stored.

## G5-P5 — isolated native grammar calibration (operator opt-in)


## STABLE offline V4 candidate / AWAITING PHYSICAL EVIDENCE — G5-P5
Exact b9811321b0e822739de54242dded8d3af76fab1b CI 46335344771 all 12 jobs SUCCESS 266s, artifact 15340041776 available ZIP digest fb808a82c997ec240af136d053583ca10a3434ca0343639ffc088f464d6b035b, binary cc7f433007cf8bdf6ff73d11f5eb58ab9fd0a49b0ff1334670e8a945d857af54 exact revision verified job 141575526820; archive not independently downloaded. Main prior 22e528b5. Reviewed actual candidate grammar, standing agreement and prior physical evidence. G5-P0/P1/P2/P4 and narrow OUTPUT follow-up complete; P3 retired. No need for more offline persistence layers or another binary transfer. Next G5-P5 is specifically proposed operator opt-in disposable isolated network namespace ip6tables grammar/readback, with explicit proof of different namespace identity, preloaded filter/tcp, pristine initial policy, fixed synthetic tuple/name, exact stages, no root fallback, no connections/capture/route writes/module installs, parent listing/inventory compared without printing. Scope not authorized by period shorthand; operator may choose to execute exact block in R4_TCP_CONTAINMENT.md. Namespace support unknown; if missing/unlisted, stop and return result, not an unsupported-extension proof. Shared kernel, possible incidental module effects/races not fully excluded, table snapshots not atomic; no deliberate unloaded table queries. Namespace process ends without named/persistent namespace or background process. No attempt to load absent table, no production rule mutation or cleanup. Actual synthetic insertion/readback only, not existing DNS precedence, continuous protection, real WG egress or positive AF_PACKET reception. No native writer or admission. Await actual P5 evidence, then decide next concrete gate. No repeated prior physical batteries; no new CI for doc-only checkpoint.

This is a new physical scope, not authorized by `.` alone. **SUSPENDED after namespace identity refusal; do not execute the historical block below.** Operator may execute only the passive follow-up at the end. `unshare -n` must create a distinct disposable network namespace and its filter table and tcp match must already be listed; no deliberate loading of absent table/match, no root namespace fallback, no installations, no traffic generation or capture, no actual VPN interface modification. Fixed synthetic addresses/name/port for grammar only. Namespace shares kernel resources; not a guarantee of zero global effects. Root filter listing compared before/after, not printed. Readback exact including order; any mismatch stops. No automatic retry. No native cleanup outside disposable namespace. Return terminal output and status, even on refusal. No assumption of namespace support or insertion support. Successful synthetic insertion does not prove production semantics, actual packet traversal or continuous protection.

```sh
(
  parent=$(readlink /proc/self/ns/net) || { echo 'p5=namespace_identity_unavailable'; exit 1; }
  case "$parent" in net:\[*\]) ;; *) echo 'p5=namespace_identity_unavailable'; exit 1 ;; esac
  inventory=$(cat /proc/net/ip6_tables_names) || exit 1
  printf '%s\n' "$inventory" | grep -qx filter || exit 1
  before=$(ip6tables -t filter -S) || exit 1
  [ "$(cat /proc/net/ip6_tables_names)" = "$inventory" ] || exit 1

  unshare -n sh -c '
    parent=$1
    isolated=$(readlink /proc/self/ns/net) || exit 1
    case "$isolated" in net:\[*\]) ;; *) exit 1 ;; esac
    [ "$isolated" != "$parent" ] || { echo "p5=not_isolated"; exit 1; }
    echo "p5_namespace=isolated"
    inv=$(cat /proc/net/ip6_tables_names) || exit 1
    printf "%s\n" "$inv" | grep -qx filter || { echo "p5=isolated_filter_not_listed"; exit 1; }
    grep -qx tcp /proc/net/ip6_tables_matches || { echo "p5=tcp_not_listed"; exit 1; }

    same_ns() { [ "$(readlink /proc/self/ns/net)" = "$isolated" ]; }
    show_stage() {
      same_ns || return 1
      [ "$(cat /proc/net/ip6_tables_names)" = "$inv" ] || return 1
      observed=$(ip6tables -t filter -S) || return 1
      [ "$(cat /proc/net/ip6_tables_names)" = "$inv" ] || return 1
      printf "p5_stage=%s\n%s\n" "$1" "$observed"
      [ "$observed" = "$2" ]
    }

    base=$(printf "%s\n" "-P INPUT ACCEPT" "-P FORWARD ACCEPT" "-P OUTPUT ACCEPT")
    name=NXG_010000000000000000000000
    declared=$(printf "%s\n%s" "$base" "-N $name")
    drop="-A $name -j DROP"
    populated=$(printf "%s\n%s" "$declared" "$drop")
    jump="-A OUTPUT -s 2001:db8::2/128 -d 2606:4700:4700::1111/128 ! -o wgc1 -p tcp -m tcp --sport 49152 --dport 443 -j $name"
    attached=$(printf "%s\n%s\n%s" "$declared" "$jump" "$drop")

    show_stage absent "$base" || exit 1
    same_ns && ip6tables -t filter -N "$name" || exit 1
    show_stage created "$declared" || exit 1
    same_ns && ip6tables -t filter -A "$name" -j DROP || exit 1
    show_stage populated "$populated" || exit 1
    same_ns && ip6tables -t filter -I OUTPUT 1 -s 2001:db8::2/128 -d 2606:4700:4700::1111/128 ! -o wgc1 -p tcp -m tcp --sport 49152 --dport 443 -j "$name" || exit 1
    show_stage attached "$attached" || exit 1
    echo "p5_grammar=exact"
  ' sh "$parent"
  status=$?
  [ "$status" -ne 127 ] || echo 'p5=unshare_or_child_command_unavailable'

  [ "$(readlink /proc/self/ns/net)" = "$parent" ] || exit 1
  [ "$(cat /proc/net/ip6_tables_names)" = "$inventory" ] || { echo 'p5_parent=inventory_changed'; exit 1; }
  after=$(ip6tables -t filter -S) || exit 1
  [ "$(cat /proc/net/ip6_tables_names)" = "$inventory" ] && [ "$before" = "$after" ] || { echo 'p5_parent=listing_changed'; exit 1; }
  echo 'p5_parent=stable'
  printf 'p5_exit=%s\n' "$status"
  exit "$status"
)
```

## G5-P5 shell compatibility correction
Operator reports `command` is not recognized on the actual Merlin shell. Do not require `command -v` or substitute unverified availability builtins. The revised block directly invokes readlink and unshare, checks their actual result, reports exit 127 as unshare or child command unavailable, and retains the namespace identity and parent-listing safety checks. The original block is superseded; no physical result received, no native mutation or CI. No fallback to parent namespace.

## G5-P5 — namespace identity refusal

Actual operator RDM export read directly (3055 bytes), final output `p5=namespace_identity_unavailable`. Revised procedure from f444ef24 stopped at the first readlink or namespace identity pattern check, before table inventory, unshare or any firewall mutation. It does not distinguish failed readlink from unexpected/empty successful result; absence of CONFIG_NET_NS is not established. Original full block is now suspended, do not retry or bypass the check. Next separately scoped passive follow-up only:

```sh
ls -ld /proc/self/ns /proc/self/ns/net
printf 'ls_exit=%s\n' "$?"
readlink /proc/self/ns/net
printf 'readlink_exit=%s\n' "$?"
```

Return actual output even on failure. No packet capture, module load, namespace creation, firewall changes, install or production fallback. If identity unavailable, retire isolated calibration on this device rather than force support; review alternative evidence gates. No raw terminal/host/user identity stored, no new CI. Prior physical results unchanged.

## G5-P5 passive follow-up result — isolated route retired on present firmware
Actual RDM export: `/proc/self/ns` exists, `/proc/self/ns/net` reports No such file or directory, ls_exit=1, readlink_exit=1 with no target. ls and readlink recognized; this is not a missing shell command. Identity prerequisite unavailable; retire P5 isolated namespace calibration on this firmware, no repeat, no root namespace fallback. Does not prove exact kernel configuration or unshare applet absence. No mutation. Operator requests firmware-specific BusyBox compatibility. Official https://github.com/RMerl/asuswrt-merlin.ng, target definitions https://github.com/RMerl/asuswrt-merlin.ng/blob/main/release/src-rt/target.mak and 3006.102.9 release history https://github.com/Asuswrt-Merlin/asuswrt-merlin.ng/blob/main/Changelog-3006.txt located; main is not the exact installed source revision and exact BusyBox configuration retrieval unsuccessful. Prefer direct native `/bin/busybox` output (version and compiled applets, no applet invocation intended) over generic Linux lists. Await operator's export, preserve sanitized inventory/version as firmware-specific compatibility reference and distinguish shell builtins, applets, separate binaries and kernel capabilities; confirmed `command -v` unavailable per operator, ls/readlink work, namespace path absent. No Entware substitution, no kernel changes, no new CI. Reassess independent grammar and positive capture gate, no native marked admission.

## Actual Merlin BusyBox inventory and revised Entware policy (2026-11-29 BRT)
Operator supplied actual /bin/busybox output, 1945 bytes; sanitized parsed inventory has 157 distinct applets, BusyBox v1.25.1 (2026-09-23 15:42:31 EDT). Canonical full list and confirmed limits in [MERLIN_NATIVE_TOOLS.md](MERLIN_NATIVE_TOOLS.md), no raw log/identity. Operator explicitly welcomes Entware diagnostic package installs and challenges absolute independence when a runtime tool offers superior technical quality. Supersedes earlier categorical no mandatory Entware decision: native-first remains default, evaluate justified optional or required runtime dependencies individually with lifecycle/fail-closed/compatibility review before adoption, no silent installs or automatic live execution. No current runtime dependency adopted, no install performed. G5-P5 isolated calibration remains retired, no parent fallback; no evidence that userspace tools can restore missing kernel features. Next assess concrete G5 grammar and positive capture options (including Entware tcpdump as independent diagnostic candidate, not verified availability/install), prepare minimal scoped operator action if needed. No new CI; docs only. Previous exact b9811321 CI 46335344771 SUCCESS and artifact unchanged. Operator '.' still means offline continuation.

## G5-P6 — independent WAN capture positive control


## Entware executable validation — PASS
Actual 2128-character RDM export read directly. All eight recorded statuses zero: tcpdump_exit, ss_exit, conntrack_exit, strace_exit, stat_exit, stat_read_exit, timeout_exit, timeout_run_exit. tcpdump 4.99.7, libpcap 1.10.7 (64-bit time_t, compiled with TPACKET_V3), 64-bit executable. ss iproute2-ss4.4.0-11-entware; conntrack 1.4.8; strace 6.18 (no-m32-mpers); GNU stat and timeout 9.11. stat -c '%F %a' /tmp returned directory 777; timeout 2 /bin/busybox true exit0. Executable paths in preceding table verified. No active capture, socket enumeration, tracing, conntrack mutation or kernel TPACKET_V3 behavior established by version output. No new dependency adopted, no repeat verification. Operator reiterates use Entware as practical diagnostic resource whenever useful. Next separately scoped G5-P6 as documented in R4_TCP_CONTAINMENT.md. No raw log or shell identity committed.

Operator opt-in required by execution, not an automatic consequence of diagnostic tool installation. Scope: ppp0 only, fixed existing public diagnostic IPv6 target, one ordinary unmarked IPv6 echo request bound to ppp0 (intentionally WAN, no VPN or client traffic generated), two tcpdump subscriptions non-promiscuous with direction request/reply and exact address/type filters, max one matching record each, snaplen 64, 15s timeout INT with 2s kill escalation, no packet output or pcap file. Logs contain only stderr diagnostics/statistics; private fresh tmp directory, exact cleanup after children finish. No firewall/RPDB/mark changes, no native marked connection, no package/service changes. Actual ping6 help checked for -I/-c before capture, no command -v. Upstream tcpdump semantics https://man7.org/linux/man-pages/man8/tcpdump.8.html; exact -Q support and timeout behavior on ASUS not yet proven. Readiness is positive listening message and running timeout wrapper, not atomic guarantee capture still alive; filter may match unrelated concurrent traffic to same public endpoint, no per-attempt ICMP ID correlation. Intended positive control only, not exact attribution or no-leak/continuity proof. Direct IPv6 header offset excludes extension headers. If either process fails or no readiness, no ping; after both start, wait bounded by timeout. Return both capture counters/status and ping status. A PASS requires ready=1, ping_exit=0, both capture exits 0, one captured each and no reported kernel drops. If not, record limitations and no automatic rerun. This is WAN ICMP control, NOT positive TCP/WireGuard egress proof or permission for marked pilot. Next evaluate WGC positive control without repeating retired mark-zero bound TCP test, and separate grammar gate. No native writer/CLI or new CI.

```sh
(
  target=2606:4700:4700::1111
  help=$(/bin/busybox ping6 --help 2>&1)
  case "$help" in *-I*) ;; *) echo 'p6=ping6_interface_option_unverified'; exit 1 ;; esac
  case "$help" in *-c*) ;; *) echo 'p6=ping6_count_option_unverified'; exit 1 ;; esac
  umask 077
  work=/tmp/nexus-g5p6-$$
  /bin/busybox mkdir "$work" || exit 1
  /opt/libexec/timeout-coreutils -s INT -k 2 15 /opt/bin/tcpdump -p -nn -i ppp0 -Q out -s 64 -c 1 "ip6 and icmp6 and dst host $target and ip6[40] = 128" >/dev/null 2>"$work/out" &
  out=$!
  /opt/libexec/timeout-coreutils -s INT -k 2 15 /opt/bin/tcpdump -p -nn -i ppp0 -Q in -s 64 -c 1 "ip6 and icmp6 and src host $target and ip6[40] = 129" >/dev/null 2>"$work/in" &
  inpid=$!
  ready=0
  for attempt in 1 2 3 4 5; do
    if /bin/busybox grep -q 'listening on ppp0' "$work/out" && /bin/busybox grep -q 'listening on ppp0' "$work/in" && kill -0 "$out" 2>/dev/null && kill -0 "$inpid" 2>/dev/null; then
      ready=1
      break
    fi
    /bin/busybox sleep 1
  done
  printf 'capture_ready=%s\n' "$ready"
  if [ "$ready" -eq 1 ]; then
    /opt/libexec/timeout-coreutils -k 2 5 /bin/busybox ping6 -I ppp0 -c 1 "$target" >/dev/null 2>&1
    printf 'ping_exit=%s\n' "$?"
  else
    echo 'ping=not_run'
  fi
  wait "$out"
  printf 'out_exit=%s\n' "$?"
  /bin/busybox cat "$work/out"
  wait "$inpid"
  printf 'in_exit=%s\n' "$?"
  /bin/busybox cat "$work/in"
  /bin/busybox rm "$work/out" "$work/in"
  /bin/busybox rmdir "$work"
)
```

## G5-P6 physical result — PARTIAL PASS
Actual RDM export read directly: capture_ready=1; ping_exit=124; outgoing exit0, 1 captured/1 received by filter/0 dropped; incoming exit124, 0 captured/0 received by filter/0 dropped. Both tcpdump instances listened on ppp0, LINUX_SLL (Linux cooked v1), snaplen64. Positive outgoing ICMPv6 matching observation; no reply observed within window; inbound capture remains inconclusive. No exact per-attempt ICMP ID correlation, no proof packet reached target or kernel/remote reason for timeout. Zero reported drops not proof of no loss elsewhere. Do not rerun same ICMP probe or treat timeout as tcpdump failure. Verified bounded timeouts in this scope. No raw packet, address of client, prompt or account data retained. G5-P5 remains retired, marked native admission closed. No new CI.

## G5-P6B — WAN TCP positive control
Distinct control for TCP handshake instead of repeating unanswered ICMP. One operator opt-in ordinary unmarked HTTPS HEAD request to fixed public Cloudflare endpoint via WAN ppp0 only, curl -q disables user config, no proxy, IPv6, explicit interface syntax if!ppp0, fixed local port 49387, fixed DNS resolution, no redirect or retries, normal TLS verification, discard response. Native curl existence/version not yet confirmed; verify exact path via BusyBox which, stop if unavailable/non-native; actual flag compatibility remains unverified. Documentation https://curl.se/docs/manpage.html and https://man7.org/linux/man-pages/man7/pcap-filter.7.html. Two independent tcpdump direction filters, exact target/local and remote ports, direct IPv6 TCP SYN and SYN-ACK only, snaplen80, one match each, no promiscuity, stdout discarded, no pcap. Bounded 20s plus 2s kill timeout; curl max7s and outer9s. Readiness not atomic, fixed port may already be in use, possible unrelated same tuple traffic, direct IPv6 header excludes extensions, no packet continuity or absence-of-leak proof. Positive handshake evidence requires both captures ready and one each with no reported drops; curl may fail later at TLS/HTTP and still give handshake evidence; if no match or unsupported option stop, do not retry. No native marked admission, WGC/production route or firewall mutation, installs or namespace fallback. No application content retained. This tests ordinary WAN only, not WGC or custom native observer. Return all status/stderr.

```sh
(
  target=2606:4700:4700::1111
  port=49387
  curlbin=$(/bin/busybox which curl) || { echo 'p6b=curl_unavailable'; exit 1; }
  case "$curlbin" in /bin/curl|/sbin/curl|/usr/bin/curl|/usr/sbin/curl) ;; *) echo 'p6b=native_curl_unverified'; exit 1 ;; esac
  "$curlbin" -q --version || exit 1

  umask 077
  work=/tmp/nexus-g5p6b-$$
  /bin/busybox mkdir "$work" || exit 1

  /opt/libexec/timeout-coreutils -s INT -k 2 20 /opt/bin/tcpdump -p -nn -i ppp0 -Q out -s 80 -c 1 "ip6 and ip6[6] = 6 and dst host $target and tcp src port $port and tcp dst port 443 and (ip6[53] & 0x12 = 0x02)" >/dev/null 2>"$work/out" &
  out=$!
  /opt/libexec/timeout-coreutils -s INT -k 2 20 /opt/bin/tcpdump -p -nn -i ppp0 -Q in -s 80 -c 1 "ip6 and ip6[6] = 6 and src host $target and tcp src port 443 and tcp dst port $port and (ip6[53] & 0x12 = 0x12)" >/dev/null 2>"$work/in" &
  inpid=$!

  ready=0
  for attempt in 1 2 3 4 5; do
    if /bin/busybox grep -q 'listening on ppp0' "$work/out" && /bin/busybox grep -q 'listening on ppp0' "$work/in" && kill -0 "$out" 2>/dev/null && kill -0 "$inpid" 2>/dev/null; then
      ready=1
      break
    fi
    /bin/busybox sleep 1
  done
  printf 'capture_ready=%s\n' "$ready"
  if [ "$ready" -eq 1 ]; then
    /opt/libexec/timeout-coreutils -k 2 9 "$curlbin" -q -6 --http1.1 --noproxy '*' --interface 'if!ppp0' --local-port "$port" --resolve "one.one.one.one:443:[$target]" --connect-timeout 4 --max-time 7 -sS -I -o /dev/null https://one.one.one.one/
    printf 'curl_exit=%s\n' "$?"
  else
    echo 'curl=not_run'
  fi
  wait "$out"
  printf 'out_exit=%s\n' "$?"
  /bin/busybox cat "$work/out"
  wait "$inpid"
  printf 'in_exit=%s\n' "$?"
  /bin/busybox cat "$work/in"
  /bin/busybox rm "$work/out" "$work/in"
  /bin/busybox rmdir "$work"
)
```

## G5-P6C — comparative WAN connectivity


## G5-P6B — inconclusive TCP control
Actual operator RDM output: native curl 8.17.0 (arm-buildroot-linux-gnueabi), libcurl 8.17.0/OpenSSL 3.5.8, IPv6 feature, capture_ready=1. curl error 28 after 3092 ms (failed to connect to one.one.one.one:443); out_exit=124, in_exit=124; both ppp0 LINUX_SLL cooked v1, snaplen80, zero captured/received by filter/dropped. No evidence of matched outgoing SYN or incoming SYN-ACK. Does not establish absence of all TCP traffic, filter defect, server fault or ISP restriction. Fixed source port, bind, route, target and filter remain potential contributors. Native curl resolution gate succeeded; exact resolved path was not printed. No packet contents or private raw log committed. User explicitly requests comparative Google and Cloudflare targets, citing possible local routing differences in Brazil. No CI or code changes.

Google Public DNS IPv6 2001:4860:4860::8888 (https://developers.google.com/speed/public-dns/docs/using), HTTPS dns.google (https://developers.google.com/speed/public-dns/docs/doh/); Cloudflare 2606:4700:4700::1111 (https://developers.cloudflare.com/1.1.1.1/ip-addresses/), one.one.one.one. RFC 4443 and RFC 4890 distinguish ICMPv6 protocol requirements and network filtering from empirical echo reachability. Do not equate an unanswered ping with nonfunctional IPv6. User requests both providers in diagnostic comparisons; avoid single-provider assumptions and document route/provider-specific outcomes. This paired test is justified by new comparison dimension, not repeating P6/P6B unchanged. Read ordinary and interface-constrained routes independently; probes only explicitly ppp0-bound, no unbound active fallback. Remove prior capture filters and fixed source port as possible confounders; compare connectivity only, not wire egress proof. Native executable lookup via verified BusyBox which and closed path allowlist. Two echo requests and one HTTPS HEAD per provider, TLS validation unchanged, no DNS dependency (pinned host/address), no proxy, no redirect, response discarded, bounded individual timeouts. Ordinary route-get output may contain source addresses; sanitize summaries, never commit raw. Any result, including HTTP non-200 after successful connection, must be interpreted by layer; time_connect/TLS timings and status separate. Exact provider HTTPS listener availability and local routing not presumed. No firewall or route writes, captures, native marked admission, package changes or namespace fallback. Operator opts in by executing:

```sh
(
  ipbin=$(/bin/busybox which ip) || exit 1
  curlbin=$(/bin/busybox which curl) || exit 1
  case "$ipbin" in /bin/ip|/sbin/ip|/usr/bin/ip|/usr/sbin/ip) ;; *) echo 'native_ip_unverified'; exit 1 ;; esac
  case "$curlbin" in /bin/curl|/sbin/curl|/usr/bin/curl|/usr/sbin/curl) ;; *) echo 'native_curl_unverified'; exit 1 ;; esac

  for provider in cloudflare google; do
    case "$provider" in
      cloudflare) target=2606:4700:4700::1111; host=one.one.one.one ;;
      google) target=2001:4860:4860::8888; host=dns.google ;;
    esac
    echo "=== $provider / $target ==="

    echo '--- ordinary route lookup ---'
    "$ipbin" -6 route get "$target"
    printf 'route_exit=%s\n' "$?"

    echo '--- ppp0 route lookup ---'
    "$ipbin" -6 route get "$target" oif ppp0
    printf 'bound_route_exit=%s\n' "$?"

    echo '--- ICMPv6 / ppp0 ---'
    /opt/libexec/timeout-coreutils -k 2 7 /bin/busybox ping6 -I ppp0 -c 2 "$target"
    printf 'ping_exit=%s\n' "$?"

    echo '--- HTTPS / ppp0 ---'
    /opt/libexec/timeout-coreutils -k 2 9 "$curlbin" -q -6 --http1.1 --noproxy '*' --interface 'if!ppp0' --resolve "$host:443:[$target]" --connect-timeout 4 --max-time 7 -sS -I -o /dev/null -w 'http=%{http_code} tcp=%{time_connect}s tls=%{time_appconnect}s\n' "https://$host/"
    printf 'curl_exit=%s\n' "$?"
  done
)
```

## G5-P6C — comparative WAN result and AiProtection hypothesis
Actual operator RDM inspected: Cloudflare and Google both ordinary and ppp0-bound route-get exit0; same RA gateway, ppp0 and global WAN source (redacted), metric1024. Both ICMP attempts exit124; curl28 after 3068/3087ms respectively, HTTP000, TCP/TLS time0. No matched positive WAN TCP evidence. Route lookup success is not connectivity. Prior fixed-port/capture filter removed; failure persists. Operator screenshot AiProtection master and all three modules ON; 152 historical malicious-site protection events, 0 Two-Way IPS, 0 infected-device prevention, 1 security assessment warning (cause unknown). Counts do not attribute these probes, do not infer no interference. ASUS documentation https://www.asus.com/br/support/faq/1008719/ describes inbound malicious packet and suspicious outbound detection plus event details; exact router-origin IPv6 hook behavior not established. Keep protections enabled while isolating source/routing. User-reported Diversion removal and prior policy unchanged. Similar community report https://www.snbforums.com/threads/router-cant-reach-ipv6-despite-clients-having-full-connectivity.95058/ (2025-06-26) described PPPoE router-origin failures with working clients and successful br0 IPv6 source ping on different model/firmware; hypothesis only, not evidence for this router. No raw WAN/LAN addresses or terminal identity in Git.

## G5-P6D — router-owned LAN source comparison
Compare router-owned global address on br0 (not any client IP) with previous ppp0-source results. Require unique non-temporary non-deprecated/non-tentative global address in 2000::/3 from actual br0 listing; reject ambiguous selection. Verify source-specific route selects ppp0 before each active diagnostic. Bind source address explicitly using ping6 -I address and curl 8.17 host!address syntax; actual BusyBox address binding and curl option support to be verified. Source-only bind and route lookup do not prove actual egress or prevent concurrent routing changes. No fallback or use of client address, no interface or policy mutation, no capture. Keep AiProtection enabled. If unavailable/refusal, return output rather than repeat. Two bounded ICMP and one HTTPS HEAD per provider, no proxy, pinned host, normal TLS verification, no response payload saved. Router addresses in terminal only, sanitize before Git. Positive result suggests source-dependent behavior; cannot prove ISP or security product cause. Consider client WAN control and narrowly scoped A/B protection test only if needed later, preserve user approval and restore original configuration. No new CI or runtime dependency.

```sh
(
  ipbin=$(/bin/busybox which ip) || exit 1
  curlbin=$(/bin/busybox which curl) || exit 1
  case "$ipbin" in /bin/ip|/sbin/ip|/usr/bin/ip|/usr/sbin/ip) ;; *) exit 1 ;; esac
  case "$curlbin" in /bin/curl|/sbin/curl|/usr/bin/curl|/usr/sbin/curl) ;; *) exit 1 ;; esac

  echo '=== ROUTER IPv6 ADDRESSES ==='
  "$ipbin" -6 addr show dev ppp0 || exit 1
  lan=$("$ipbin" -6 addr show dev br0 scope global) || exit 1
  printf '%s\n' "$lan"

  src=$(printf '%s\n' "$lan" | /bin/busybox awk '$1=="inet6" && $2 ~ /^[23][0-9a-fA-F]*:/ && $0 !~ /tentative|dadfailed|deprecated|temporary/ {split($2,a,"/"); n++; s=a[1]} END {if(n==1) print s; else exit 1}') || { echo 'unique_br0_source_unavailable'; exit 1; }

  for provider in cloudflare google; do
    case "$provider" in
      cloudflare) target=2606:4700:4700::1111; host=one.one.one.one ;;
      google) target=2001:4860:4860::8888; host=dns.google ;;
    esac
    echo "=== $provider / br0 source ==="
    route=$("$ipbin" -6 route get "$target" from "$src") || { echo 'source_route_failed'; continue; }
    printf '%s\n' "$route"
    case " $route " in *" dev ppp0 "*) ;; *) echo 'source_route_not_ppp0'; continue ;; esac
    /opt/libexec/timeout-coreutils -k 2 7 /bin/busybox ping6 -I "$src" -c 2 "$target"
    printf 'ping_exit=%s\n' "$?"
    /opt/libexec/timeout-coreutils -k 2 9 "$curlbin" -q -6 --http1.1 --noproxy '*' --interface "host!$src" --resolve "$host:443:[$target]" --connect-timeout 4 --max-time 7 -sS -I -o /dev/null -w 'http=%{http_code} tcp=%{time_connect}s tls=%{time_appconnect}s\n' "https://$host/"
    printf 'curl_exit=%s\n' "$?"
  done
)
```

## G5-P6D — alternate router source result
Actual mounted RDM attachment read directly (3173 characters). ppp0 UP, global dynamic /64 address and link-local address, MTU1492; br0 UP, one global /64 address, different prefix, MTU1500. No private/public operator address values committed. Both source-specific route-get calls selected ppp0 via the same RA gateway but printed the WAN address as src despite supplied br0 from address. This is an observation of native route output, not proof of actual packet rewrite or failure of source binding. ping6 explicitly displayed br0 source and both attempts timed out with status124. curl status28 after 3057ms and 3094ms; HTTP000, time_connect/time_appconnect zero. No positive connectivity or packet evidence, source-only curl binding not independently confirmed on wire. Do not conclude that AiProtection, ISP or kernel is responsible. No repeat of identical router tests. Keep protections on; no changes to routes, firewall, VPN or packages. No CI/code changes.

## G5-P6E — independent LAN client control
Distinguish forwarded IPv6 from router-local IPv6 before attempting further variants or security feature A/B. Operator uses a Windows client already connected to this ASUS LAN and already routed directly via ISP WAN (not selected in VPN Director for tunnel, no local VPN/proxy). Do not change routing, disable protections or switch an existing VPN policy for this step; if none available report that limitation. Execute in PowerShell on Windows, not ASUS SSH. Two ICMP echo requests and one HTTPS HEAD to each of the same public endpoints; IPv6 explicitly selected, fixed host/address via curl resolve, no proxy, default certificate validation, bounded timeout, no response saved. Report client path status with output. A successful client control demonstrates reachable service via that client, not actual WAN interface wire proof or causal diagnosis; failure may reflect client-specific conditions or broader IPv6 problems. No output addresses or private terminal details stored in Git. No additional physical test unless separately scoped.

```powershell
ping.exe -6 -n 2 -w 1500 2606:4700:4700::1111
curl.exe -q -6 --noproxy "*" --connect-timeout 4 --max-time 7 --resolve "one.one.one.one:443:[2606:4700:4700::1111]" -sS -I -o NUL -w "http=%{http_code} tcp=%{time_connect}s tls=%{time_appconnect}s\n" https://one.one.one.one/
ping.exe -6 -n 2 -w 1500 2001:4860:4860::8888
curl.exe -q -6 --noproxy "*" --connect-timeout 4 --max-time 7 --resolve "dns.google:443:[2001:4860:4860::8888]" -sS -I -o NUL -w "http=%{http_code} tcp=%{time_connect}s tls=%{time_appconnect}s\n" https://dns.google/
```

## G5-P6E — Windows client result
Actual screenshot supplied by operator: Cloudflare and Google IPv6 ping each 2 sent/0 received/100% lost, curl error28 at 4012ms and 4008ms respectively, HTTP000, TCP/TLS timings zero. User has not separately confirmed client was outside VPN Director and local VPN; do not infer direct-WAN egress from screenshot alone. If confirmed, failures reproduced on router and forwarded client, so not restricted to router-origin traffic. No evidence yet of general IPv6 outage, AiProtection causality or ISP fault. No raw screenshot, host identity, IPs or unrelated background UI recorded. Operator requested one-line PowerShell blocks for easy paste/execution. Do not repeat pinned-address tests unchanged.

## G5-P6F — client dual-stack comparison
Read only Windows global-unicast IPv6 address metadata and default route; avoid printing global address values. Compare ordinary public web services over IPv4 and IPv6 using normal DNS (not previous pinned DNS-service endpoints), fixed short connect/overall timeouts, no proxy or saved response, normal TLS. Report whether client already uses direct ISP WAN, not selected in VPN Director or local VPN. No policy changes to make client eligible. Route/metadata and DNS-based tests are diagnostic, not actual wire proof; failures may reflect DNS, connection, TLS, client policy or broader connectivity, interpret curl status and timings. Keep AiProtection enabled for now. If both families fail, broaden connectivity investigation; if IPv4 succeeds but IPv6 fails, investigate native IPv6 path (including ISP and router policy), consider scoped A/B only after review and explicit operator action. No repeated prior probes, no marked admission, no production mutation. Exact one-line PowerShell:

```powershell
Write-Host "=== IPv6 GLOBAL ==="; Get-NetIPAddress -AddressFamily IPv6 | Where-Object { $_.IPAddress -match '^[23][0-9a-fA-F]{3}:' } | Format-Table InterfaceAlias,PrefixLength,AddressState -AutoSize; Write-Host "=== IPv6 DEFAULT ROUTE ==="; Get-NetRoute -AddressFamily IPv6 -DestinationPrefix "::/0" | Format-Table InterfaceAlias,NextHop,RouteMetric -AutoSize; foreach ($site in @("www.google.com","www.cloudflare.com")) { foreach ($family in @("-4","-6")) { Write-Host "`n=== $site $family ==="; curl.exe -q $family --noproxy "*" --connect-timeout 4 --max-time 7 -sS -I -o NUL -w "http=%{http_code} tcp=%{time_connect}s tls=%{time_appconnect}s\n" "https://$site/"; Write-Host "curl_exit=$LASTEXITCODE" } }
```

## G5-P6F — dual-stack client and ASUS GUI evidence
Actual three operator screenshots: Ethernet global IPv6 /64 and /128 Preferred, default ::/0 via link-local router gateway metric256. Google IPv4 HTTP200 curl0 TCP0.104720s TLS0.630362s, Cloudflare IPv4 HTTP200 curl0 TCP0.124760s TLS0.293964s. IPv6 both curl28 (4015/4002ms), HTTP000 TCP/TLS0. No proof of actual client egress path; direct ISP WAN/not VPN Director/local VPN remains unconfirmed. GUI firmware 3006.102.9; Native/PPP, DHCP-PD, Accept Default Route, Release prefix on exit, automatic DNS and RA enabled, stateless, WAN prefix64, LAN prefix length56 displayed, separate global WAN/LAN prefixes, link-local WAN gateway, PPPoE connected, dual WAN OFF. Windows /64 is consistent with a delegated /56 subnet, not a contradiction. GUI Lease time Renewing and Lease expires Expired of uncertain scope; do not infer DHCPv6-PD expiration. No raw addresses, SSID or screenshot committed. ASUS https://www.asus.com/support/faq/113990/ recommends Native for PPPoE; https://www.asus.com/global/support/faq/1008719/ suggests disabling AiProtection features temporarily for access troubleshooting. No obvious configuration defect established, no causal attribution to ISP/Merlin/AiProtection. No CI/code changes.

## G5-P6G — AiProtection controlled comparison
Operator-only, separately scoped opt-in. Previous ON baseline recorded. Confirm same Windows client direct ISP WAN with no local VPN or VPN Director tunnel; if not confirmed, do not interpret result as direct WAN. Via ASUS web GUI turn only AiProtection master OFF briefly; keep IPv6 firewall, VPN, DNS and all other settings unchanged, no WAN reconnect or reboot. Wait for GUI change applied; run following one-line PowerShell only, no unrelated browsing during reduced security. Immediately restore master ON and verify all three originally enabled modules ON even if test errors. If testing is interrupted, restoration takes priority. If OFF test works, repeat same line after ON restoration to evaluate reversibility (service restarts and transient changes are confounders). If OFF fails, restore and stop; do not disable additional protections. A temporary toggle is a real security configuration change, not authorization for permanent disabling. Do not infer direct DPI causation from single successful test; no capture, native marked admission or route changes. If failure persists, examine DHCPv6-PD/RA lifetimes and ISP/WAN status next, scoped reconnect only if justified and approved. Return OFF results and restoration status, ON repeat only if useful. No new CI.

```powershell
foreach ($site in @("www.google.com","www.cloudflare.com")) { Write-Host "`n=== $site IPv6 ==="; curl.exe -q -6 --noproxy "*" --connect-timeout 4 --max-time 7 -sS -I -o NUL -w "http=%{http_code} tcp=%{time_connect}s tls=%{time_appconnect}s\n" "https://$site/"; Write-Host "curl_exit=$LASTEXITCODE" }
```

## G5-P6G — AiProtection OFF result
Operator confirms computer outside VPN, corresponding VPN Director rule disabled in actual GUI screenshot. Four visible rules, only PS5 enabled; five WireGuard client instances active, OpenVPN instances disabled. No inference of actual packet path solely from GUI. Operator states AiProtection disabled during test: Google/Cloudflare IPv6 curl28 after 4014/4007ms, HTTP000 TCP/TLS0 both. No observed improvement relative to ON baseline. AiProtection less likely explanation; not definitive exclusion of all persistent hooks/state. Restore master and all three originally enabled modules now; restoration not yet confirmed. No further protection disabling, no tunnel stop/reboot. No raw screenshot, address, device label or private identifier in Git. Native IPv6 connectivity remains blocked on tested targets; cause unresolved.

## G5-P6H — passive IPv6 policy and lifetime review
Before reconnecting PPPoE or touching WireGuard, collect actual current ppp0/br0 address lifetimes, complete IPv6 RPDB and route tables, IPv6 loaded-table inventory and read-only rule listings, plus filter counters (no zeroing). Consult canonical native inventory first. Native ip/ip6tables paths checked via verified BusyBox which; `table all`, filter listing counters and specific grep flags may have firmware-specific limitations, report actual errors without guessing. Only query tables listed in proc inventory, cannot exclude concurrent changes; no deliberate module loading. Counters are cumulative, do not attribute a particular drop to the earlier probes. Route listing is not reachability evidence. Raw output may include private addresses; sanitize derived evidence before Git, never commit raw. No active probe, capture, policy or service change. Restore AiProtection before this step. Operator executes exact block:

```sh
(
  ipbin=$(/bin/busybox which ip) || exit 1
  fw=$(/bin/busybox which ip6tables) || exit 1
  case "$ipbin" in /bin/ip|/sbin/ip|/usr/bin/ip|/usr/sbin/ip) ;; *) echo 'native_ip_unverified'; exit 1 ;; esac
  case "$fw" in /bin/ip6tables|/sbin/ip6tables|/usr/bin/ip6tables|/usr/sbin/ip6tables) ;; *) echo 'native_ip6tables_unverified'; exit 1 ;; esac

  echo '=== IPv6 ADDRESS LIFETIMES ==='
  "$ipbin" -6 addr show dev ppp0
  "$ipbin" -6 addr show dev br0
  echo '=== IPv6 POLICY RULES ==='
  "$ipbin" -6 rule show
  echo '=== IPv6 ROUTES ==='
  "$ipbin" -6 route show table all
  printf 'routes_exit=%s\n' "$?"
  echo '=== LOADED IPv6 TABLES ==='
  tables=$(/bin/busybox cat /proc/net/ip6_tables_names) || exit 1
  printf '%s\n' "$tables"
  for table in filter mangle raw nat security; do
    if printf '%s\n' "$tables" | /bin/busybox grep -qx "$table"; then
      echo "=== $table RULES ==="
      "$fw" -t "$table" -S
      printf 'listing_exit=%s\n' "$?"
      if [ "$table" = filter ]; then
        echo '=== FILTER COUNTERS ==='
        "$fw" -t filter -L -n -v -x
        printf 'counters_exit=%s\n' "$?"
      fi
    fi
  done
)
```

Review for unexpected active routing rules, route/source/expiry inconsistencies, stale legacy overlays or relevant filter rules/counters. Do not infer causation from table presence alone. If no actionable discrepancy, consider separately scoped WAN session reconnect with explicit operator approval and pre/post evidence; no automatic action or further blind probe. No new CI/code, marked admission remains closed.

## G5-P6H — passive policy/lifetime review result
Actual mounted RDM and saved WAN HTML inspected directly. ppp0 UP/LOWER_UP MTU1492, global dynamic /64 valid_lft258369s preferred_lft171969s; br0 UP MTU1500 global /64 valid/preferred forever in kernel. Main IPv6 default via link-local gateway on ppp0 proto ra metric1024 expires968s. RPDB exactly priority0 local and32766 main; five WGC-specific route tables present, not selected by any listed explicit RPDB rule; repeated identical WGC local tunnel addresses observed, no causal claim. routes_exit0. Loaded IPv6 nat/raw/mangle/filter, no security listed; all four listing_exit0 and counters_exit0. Filter OUTPUT ACCEPT, two dport53 DNS jumps, OUTPUT policy766 packets; FORWARD DROP default, explicit br0->ppp0 ACCEPT297 packets/28868 bytes, established/related0, invalid drop0, final drop0, ICMP_V60 and WGCF jump0. INPUT final drop0. Native filter ICMP_V6 accepts echo req/reply and error types, INPUT local ICMP chain permits RA and other listed types. Raw policies ACCEPT/no rules; mangle ACCEPT and ten WGC ingress/egress low-bit marking rows as earlier observed, no native OUTPUT mark row; nat WGC masquerades plus ULA-only WAN masquerade. No recognized NXG/pilot overlay in listing. Counters cumulative and snapshot not atomic; not per-probe attribution, no proof of wire delivery or complete absence of other hooks. No obvious explanation in observed policy; no basis to alter firewall. WAN HTML selected PPPoE, WAN enabled/NAT enabled, UPnP disabled, MTU/MRU1492, PPP Echo interval6/max failures10, DNS privacy None, VPN+DHCP connection enabled. No change recommended to these fields. The GUI's earlier expired lease indication cannot establish expiry of WAN IPv6 address; kernel lifetimes are positive, delegated prefix lease itself not independently established. HTML contains account identifier; never commit raw HTML or credential/identifier values, nor raw RDM, addresses or domain filter lists. AiProtection restoration not independently confirmed. No code/CI changes.

## G5-P6I — WAN session reconnect
A new intervention, not another identical probe. Operator may choose to disconnect/reconnect WAN using Network Map > Internet status > Internet Connection OFF then ON, with local LAN GUI access and no sensitive ongoing activities; no reboot, no PPPoE credential or MTU/DNS/IPv6/VPN/firewall changes. Restore AiProtection master and original modules ON first. Warn whole-house internet interruptions, SSH remote session may drop and all WireGuard sessions may need to reestablish. No automatic restoration claim; verify connected WAN and original VPN status, allow normal reconnection. If WAN fails to reconnect, stop and report; no automatic repeat or extra config changes. After Connected, collect the short router read-only block and repeat the existing one-line Windows ordinary dual-stack controls on same already-direct client. Compare IPv6 valid/default route and client results against P6F/H. Positive post-reconnect reachability suggests session/transient state dependency but does not identify ISP vs router cause. If no improvement, stop blind retries, consider upstream support and targeted evidence; do not disable more protections or marked gate. No packet capture or marked connection in this scope. Operator opts in via GUI action.

```sh
(
  ipbin=$(/bin/busybox which ip) || exit 1
  case "$ipbin" in /bin/ip|/sbin/ip|/usr/bin/ip|/usr/sbin/ip) ;; *) exit 1 ;; esac
  echo '=== POST-RECONNECT IPv6 ==='
  "$ipbin" -6 addr show dev ppp0
  "$ipbin" -6 addr show dev br0
  "$ipbin" -6 route show table main
  "$ipbin" -6 rule show
)
```

```powershell
foreach ($site in @("www.google.com","www.cloudflare.com")) { foreach ($family in @("-4","-6")) { Write-Host "`n=== $site $family ==="; curl.exe -q $family --noproxy "*" --connect-timeout 4 --max-time 7 -sS -I -o NUL -w "http=%{http_code} tcp=%{time_connect}s tls=%{time_appconnect}s\n" "https://$site/"; Write-Host "curl_exit=$LASTEXITCODE" } }
```

## G5-P6I — WAN reconnect result
Actual mounted RDM read directly and Windows screenshot inspected. After reconnect ppp0 UP/LOWER_UP index45 MTU1492 with a different global dynamic address in the same WAN /64, valid_lft259145 preferred_lft172745 seconds; br0 UP index27 MTU1500, changed global /64 LAN subnet, valid/preferred forever. Same link-local RA gateway/default via ppp0, RPDB0 local/32766 main only. Five WGC connected-route entries present; does not independently prove all tunnel handshakes. Windows Google IPv4 HTTP200 curl0 TCP0.170435 TLS0.282608; Cloudflare IPv4 HTTP200 curl0 TCP0.165808 TLS0.235164. IPv6 both curl28 at4000/4005ms respectively HTTP000 TCP/TLS0. WAN reconnection and refreshed prefixes did not fix reachability. No inference of ISP causality, restoration of AiProtection or actual VPN handshakes solely from these files. No raw public/private addresses or identifiers committed. No repeat reconnect or security toggle; native IPv6 remains physical blocker. No CI or code changes.

## G5-P6J — paired LAN/WAN observation
One new diagnostic dimension rather than another blind probe: simultaneously observe matching IPv6 headers on br0 and ppp0 during the already-direct Windows client's bounded requests to two previously tested public endpoints. Operator opt-in only, prepare both windows first, launch router block then run Windows line only upon READY. Non-promiscuous tcpdump, numeric output, no payload printing (-X/-A), no pcap; snaplen96, max24 matching packets per interface, timeout40s INT plus2s kill. Both directions, no fixed source port/flags/direct IPv6 offset filter, to reduce earlier capture confounders. Header summaries can expose client IPv6 address/port; do not commit raw. Private temporary diagnostic logs removed on normal completion; no recursive deletion, no router policy changes. Readiness and time window are not atomic; capture may end early due to count limit, unrelated matching traffic possible, correlate actual tuples/ICMP identifiers/timing where present. Status124 expected if count not reached, interpret lines and capture counters rather than status alone. Interface observation does not prove physical transmission or complete packet visibility (offload, capture placement, filter behavior, dropped records); no response observed is not proof no response exists anywhere. If LAN request observed but WAN not, investigate forwarding/visibility; if both show correlated requests and no replies, prioritize upstream/provider evidence; if WAN replies but no LAN replies, investigate return forwarding/visibility. Do not infer causality from one absence. Keep AiProtection restored, no VPN or WAN restart, no marked admission, no further repeat without new evidence. If upstream suspected, provide operator concise ISP ticket and optional direct ONT control only with separate approval. No new CI.

```sh
(
  umask 077
  work=/tmp/nexus-g5p6j-$$
  /bin/busybox mkdir "$work" || exit 1
  filter='ip6 and (host 2606:4700:4700::1111 or host 2001:4860:4860::8888) and (icmp6 or tcp port 443)'
  for iface in br0 ppp0; do
    /opt/libexec/timeout-coreutils -s INT -k 2 40 /opt/bin/tcpdump -p -nn -l -i "$iface" -s 96 -c 24 "$filter" >"$work/$iface" 2>&1 &
    case "$iface" in br0) lanpid=$! ;; ppp0) wanpid=$! ;; esac
  done
  ready=0
  for attempt in 1 2 3 4 5; do
    if /bin/busybox grep -q 'listening on br0' "$work/br0" && /bin/busybox grep -q 'listening on ppp0' "$work/ppp0" && kill -0 "$lanpid" 2>/dev/null && kill -0 "$wanpid" 2>/dev/null; then
      ready=1
      break
    fi
    /bin/busybox sleep 1
  done
  if [ "$ready" -eq 1 ]; then
    echo 'READY: execute Windows probe now'
  else
    echo 'NOT READY: do not execute Windows probe'
  fi
  wait "$lanpid"
  printf 'br0_exit=%s\n' "$?"
  /bin/busybox cat "$work/br0"
  wait "$wanpid"
  printf 'ppp0_exit=%s\n' "$?"
  /bin/busybox cat "$work/ppp0"
  /bin/busybox rm "$work/br0" "$work/ppp0"
  /bin/busybox rmdir "$work"
)
```

```powershell
Write-Host "=== CLOUDFLARE ==="; ping.exe -6 -n 1 -w 1500 2606:4700:4700::1111; curl.exe -q -6 --noproxy "*" --connect-timeout 4 --max-time 7 --resolve "one.one.one.one:443:[2606:4700:4700::1111]" -sS -I -o NUL https://one.one.one.one/; Write-Host "=== GOOGLE ==="; ping.exe -6 -n 1 -w 1500 2001:4860:4860::8888; curl.exe -q -6 --noproxy "*" --connect-timeout 4 --max-time 7 --resolve "dns.google:443:[2001:4860:4860::8888]" -sS -I -o NUL https://dns.google/
```

## G5-P6J — paired interface observation result
Actual mounted RDM export RT-AX88U_Pro-5EE0(20261130-033049).local read directly. READY emitted. br0 EN10MB (Ethernet), ppp0 LINUX_SLL (Linux cooked v1), snaplen96. Both timeout124 as expected for capture count not reached; each 8 captured, 8 received by filter, 0 kernel drops reported. Cloudflare: one ICMPv6 echo request and three SYN observations of same TCP attempt including retransmissions; Google: same pattern. All eight LAN records have corresponding WAN records, same client global source, destination, ICMP id/seq or TCP source/destination port and initial sequence, length and displayed options. WAN timestamps follow LAN by 116–205 microseconds for these observations (not a latency benchmark). No matching incoming replies observed on either interface. Strong evidence of client forwarding to PPP capture point with no source rewrite for these packets, not proof of physical delivery, complete capture visibility, remote receipt, absence of errors from other addresses excluded by filter, or specific ISP defect. Zero reported kernel drops is not end-to-end loss measurement. Both captures ended normally via bounded timeout. No raw output, client addresses/ports, account or host identity committed. Positive ordinary forwarded IPv6 ICMP/TCP visibility on both capture points; not independent positive inbound control, native AF_PACKET active proof, WGC egress, or permission for marked pilot.

## Physical blocker and next decision
Do not repeat identical pings/captures, WAN reconnect, namespace attempts or protection toggles. Prior P6C–I evidence establishes failures across router/client and two providers, IPv4 success, valid addresses/RA, no explicit additional IPv6 RPDB, no improvement OFF AiProtection or WAN reconnect. G5-P6J shifts priority to PPP/upstream/return-path investigation, without conclusively locating failure beyond PPP capture boundary. Recommend operator contact ISP: IPv6 PPPoE Native, separate WAN /64 and delegated /56, valid route/addresses, IPv4 working, two public IPv6 destinations no ICMP or TCP responses, paired client packet observations at LAN and PPP with no matching inbound. Request checks of IPv6 session/BNG forwarding, delegated prefix return route, source validation and upstream connectivity. Do not send public repo private configuration or raw account credentials. Direct ONT/provider CPE comparison only if topology permits and separately scoped, not mandatory. Restore original protections if not already done. Native marked pilot interlock stays closed; no code or CI changes. Existing offline candidate remains reachable. Future physical work after confirmed native IPv6 recovery should use two-provider controls and independently validate inbound visibility; do not treat current failure as Nexus leak prevention evidence.

## G5-P6K — ONU inspection (read-only, pending)
Operator reports ISP ONU is Parks Fiberlink 101 and has administrative access; prefers local diagnosis before contacting ISP. Official product page https://www.parkssolutions.com.br/onu-gpon-fiberlink101 confirms GPON, one GE Ethernet port, bridge/router PPPoE modes, two access levels and web management. Official support folder https://suporte.parks.com.br/support/solutions/folders/8000085064 lists model-specific PPPoE IPv6 and firewall documentation. Actual installed firmware, bridge configuration, VLANs and optical status not yet observed. PPPoE established at ASUS suggests a bridged service, not proof of all ONU configuration. A transparent L2 bridge normally forwards the same PPPoE session EtherType for IPv4/IPv6; ONU-specific filtering, firmware or provisioning remains possible but not established. Request screenshots of Status/device/optical information, Network > WAN/WAN Connection (existing entries and selected connection, mode/VLAN), Security (if available), without Apply/Save. Hide passwords, subscriber account, GPON serial/LOID/PLOAM, MACs and public addresses. No changes to ONU, VLAN, GPON authentication, remote provisioning, firmware, security, reboot/reset, or OLT. Do not access operator infrastructure. If local inspection inconclusive, consider independent direct PPPoE client comparison only with separate scoped operator approval and restoration plan; no simultaneous sessions or unnecessary credential disclosure. Native WAN IPv6 blocker persists; physical marked admission closed; offline candidate unchanged; no new CI.

## G5-P6K — ONU backup inspection (verified, read-only)
Operator provided Fiberlink101 config.bin and screenshot of WAN creation form. Actual local binary 5132 bytes, signature FiberLink101, payload type0, big-endian 60-byte payload header, single zlib block 5036 compressed bytes/47671 decompressed bytes; header and compressed-data CRC32 both match, exact end of file, XML parsed. Format corroboration https://github.com/mkst/zte-config-utility/blob/master/zcu/compression.py. Never commit original or decoded XML, auth data, addresses, subscriber/device identifiers. Actual WANC single row DEFAULT_BRIDGE Enable1 WANCType0 ConnType4 IPMode1 HideListView1 VLANID0 IsNAT1 IsForward1 IsDefGW1; single WANCPPP row MTU/MRU1492, username/password empty, EnablePassThrough0. DevIPv6Ctrl Enable1 AcceptDad1, L3Forwarding6 zero static routes, PrefixCfg zero rows, FWIP zero rows, FWCustom 15 rows (enum semantics not verified), DHCP6SHostCfg ServerEnable1, DHCP6SPool Enable0. Do not infer actual bridge data-plane filtering or PPP mode from numeric enum/flags without exact firmware evidence. DEFAULT_BRIDGE name, no PPP credentials and actual ASUS PPPoE are consistent with bridge service; HideListView suggests hidden entry. Screenshot Connection Name Create WAN Connection, Type Route, IP Version IPv4: new-connection defaults, not evidence of actual active service being IPv4-only. Do not create or edit WAN or restore modified backup. Native IPv6 control enabled globally in saved config, not proof of bridge forwarding. Next inspect ONU Status WAN Connection/device/optical and Security read-only, plus whether dropdown contains existing entries; exact firmware and live OMCI/OLT service not established by saved backup. If needed inspect underlying ASUS Ethernet PPPoE traffic separately, no broad capture or operator provisioning edits. Native WAN blocker unchanged, no CI/code changes, no marked admission.

## G5-P6K — ONU GUI review and confirmed bridge mode
Operator explicitly confirms Parks Fiberlink 101 operates as bridge and ASUS terminates PPPoE. Inspected all 12 PNGs in operator ZIP directly. Device hardware V1.0, software and bootloader SFUV1.1.7. GPON authentication success, optical input -17.2 dBm, output +1.9 dBm, optical temperature31C; Ethernet LAN1 up 1000Mbps full duplex, cumulative RX/TX errors and discards zero. Snapshot does not prove GPON data-plane health or physical delivery. IPv4 DHCP server disabled; IPv6 DHCP server checked (no allocated addresses), local link-local /64 shown; LAN1 IPv6 Port Service DHCPv6 and RA both checked; Prefix Management empty. Firewall Low, Anti-Hacking Protection unchecked. Service Control shows enabled WAN IPv4 permit HTTP/TELNET, blank source bounds; interface explicitly references remote access, not evidence of transit IPv6 blocking or public reachability. TR-069 configured, periodic inform checked, no management addresses or credentials retained. No actual WAN status entry, OLT profile, runtime bridge forwarding rules or numeric IPMode semantics established by these prints. PPPoE session payload carries IPv4 and IPv6 (RFC2516/RFC5072); transparent bridge normally does not route/filter by inner IP family, although implementation/provisioning defects remain possible. Official Parks model https://www.parkssolutions.com.br/onu-gpon-fiberlink101 and bridge guide https://atendimentoparks.freshdesk.com/support/solutions/articles/8000066109--revisar-configurando-onu-fiberlink-101-em-bridge-via-parks-easy. Do not change ONU's local IPv6 services/firewall/management or hidden WAN config on this evidence. No raw images, backup, secrets, serial, MAC or management addresses published. No new CI/code.

## G5-P6L — proposed independent PPPoE termination control
Operator opt-in only: if operator already has local PPPoE credentials and service uses ordinary untagged Ethernet (verify existing ASUS WAN VLAN configuration; do not change ONU or guess VLAN), disconnect ASUS WAN Ethernet from ONU, retain original cabling and local management, connect Windows Ethernet directly to ONU, keep Windows firewall enabled/public profile, use Windows broadband PPPoE connection with existing authorized credentials entered locally. No concurrent PPPoE sessions, no credential sharing, no reset or changes to ONU/OLT. Whole-house connectivity interruption; restore ASUS WAN cable and verify normal WAN/VPN recovery after disconnecting Windows PPPoE. Inspect actual PPP adapter global IPv6 and default route before any IPv6 reachability conclusion; Windows may not negotiate the same IPv6 address/prefix facilities as router, so lack of usable global address/route is inconclusive; no changes to registry or security to force it. Compare ordinary IPv4/IPv6 Google and Cloudflare HTTPS using earlier one-line PowerShell P6F control. If direct PPPoE fails to establish, stop and restore. If IPv6 works directly, prioritize ASUS PPPoE/data plane or differing session parameters; if it fails with usable IPv6 and IPv4 succeeds, prioritize shared ONU/upstream path but cannot separate ONU from ISP. Alternative known-good router PPPoE control if available; no repeated tests or physical change without operator choice. Native marked admission remains closed; no further blind probes. Restore AiProtection if not already restored.

## G5-P6L — independent termination deferred: ISP MAC binding
Operator reports ISP binds ASUS WAN MAC to subscription, making direct Windows PPPoE impractical. Do not clone MAC, alter WAN identity, disconnect cables or start parallel PPPoE sessions. The earlier independent termination option is deferred, not executed. Actual ASUS Firewall screenshot: master Yes, DoS No, respond incoming WAN ICMP echo requests No, IPv4 inbound rules No, IPv6 firewall Yes. Incoming echo-request toggle does not disable ordinary outgoing ping replies; prior actual policy and P6J observation show forwarding to ppp0. No basis to disable firewall. Do not publish MAC, SSID or screenshots. No new CI.

## G5-P6M — lower PPPoE interface observation (optional operator opt-in)
New observation boundary: below ppp0, on the Ethernet/VLAN netdevice carrying current PPPoE session. Discover a single actual session device from /proc/net/pppoe without printing peer MAC/session ID; expected kernel format Id Address Device, actual availability/format unverified. Stop if ambiguous, absent, same ppp0 or missing sysfs netdevice. No guessed interface names. Use verified native awk and Entware tcpdump/timeout. The libpcap pppoes qualifier adjusts subsequent offsets to inner protocol (https://linux.die.net/man/7/pcap-filter). Filter only established PPPoE IPv6 traffic to/from two public test addresses and ICMPv6/TCP443, excludes PPP authentication and unrelated traffic; no raw hex/payload dump or pcap. Nonpromiscuous, snaplen112, max24 records, 40s timeout INT plus2s kill. Run Windows probe only once listening banner visible. Status124 can be expected on timeout. No actual capture support on lower interface proven; VLAN encapsulation/offload and capture position may hide traffic, absence is inconclusive. Positive observations extend evidence beyond ppp0 to underlying Linux netdevice, not proof of optical/physical transmission or ISP fault. Not same-run ppp0 comparison; correlate client attempts within this window. If no evidence or unsupported, stop rather than loop. No settings, MAC changes, ONU changes, installs or firewall changes. Original protection state should be restored. Native marked admission blocked; offline candidate preserved.

```sh
(
  dev=$(/bin/busybox awk 'NR>1 {if(NF!=3) bad=1; n++; d=$3} END {if(n==1 && !bad) print d; else exit 1}' /proc/net/pppoe) || { echo 'pppoe_device_unverified'; exit 1; }
  [ -n "$dev" ] && [ "$dev" != ppp0 ] && [ -d "/sys/class/net/$dev" ] || exit 1
  printf 'PPPoE lower interface: %s\n' "$dev"
  /opt/libexec/timeout-coreutils -s INT -k 2 40 /opt/bin/tcpdump -p -nn -l -i "$dev" -s 112 -c 24 'pppoes and ip6 and (host 2606:4700:4700::1111 or host 2001:4860:4860::8888) and (icmp6 or tcp port 443)'
  printf 'capture_exit=%s\n' "$?"
)
```

```powershell
Write-Host "=== CLOUDFLARE ==="; ping.exe -6 -n 1 -w 1500 2606:4700:4700::1111; curl.exe -q -6 --noproxy "*" --connect-timeout 4 --max-time 7 --resolve "one.one.one.one:443:[2606:4700:4700::1111]" -sS -I -o NUL https://one.one.one.one/; Write-Host "=== GOOGLE ==="; ping.exe -6 -n 1 -w 1500 2001:4860:4860::8888; curl.exe -q -6 --noproxy "*" --connect-timeout 4 --max-time 7 --resolve "dns.google:443:[2001:4860:4860::8888]" -sS -I -o NUL https://dns.google/
```

## G5-P6M — lower PPPoE observation result
Actual RDM read directly: unique lower device eth0, EN10MB, snaplen112; eight captured/eight filter/zero reported kernel drops, exit124 expected. Two ICMPv6 echo requests and six TCP SYN records including retransmissions, PPPoE session encapsulation displayed, both Cloudflare/Google targets, no matching replies. This is a separate observation window from P6J, not same-packet correlation across all three interfaces. Extends positive outbound evidence to lower Ethernet netdevice; not physical wire/optical delivery proof or complete receive visibility. No raw packet addresses, ports, MAC, session ID or log published. Operator requests SNBForums research and suspects ASUS.

## G5-P6N — Broadcom acceleration hypothesis (read-only first)
Research 2026-11-30: https://www.snbforums.com/threads/beta-asuswrt-merlin-386-4-beta-is-now-available.76258/page-6 describes older AX88U Trend Micro/Flow Cache packet-processing issue, mitigated by disabling Flow Cache but not Runner alone; different firmware and symptoms, not proof. https://www.snbforums.com/threads/i-dont-have-nat-acceleration-asus-rt-ax82u.78622/ developer explains Flow Cache and second-level Runner/Archer; https://www.snbforums.com/threads/throughput-bandwidth-of-asuswrt-merlin-supported-routers.95723/ developer shows fc status/enable/disable utility. https://www.snbforums.com/threads/ax88u-pro-need-adaptive-qos-advice-for-5-adults-on-a-300-300-isp.95307/ same model discussion mentions fc controls, not IPv6 defect. https://www.snbforums.com/threads/rt-ax86u-pro-3006-102-8-missing-tcp-mss-clamping-on-pppoe-wan-after-firmware-upgrade.97588/ PPPoE MSS report, different symptoms; small ICMP and TCP SYN failures make MSS less likely. Official changelog https://github.com/Asuswrt-Merlin/asuswrt-merlin.ng/blob/main/Changelog-3006.txt and https://www.snbforums.com/threads/asuswrt-merlin-3006-102-10-beta-is-now-available.98344/ show upcoming beta GPL update for WiFi6, no identified explicit matching fix; 102.9 hardware AQM excludes PPPoE. No verified exact regression or solution. Do not upgrade/downgrade/reset or write NVRAM. First inspect native fc status and individual nonsecret flags; command availability and actual semantics on this firmware pending, blank values not equivalent to zero. GUI System Info HW acceleration optional. If enabled, consider separately scoped short runtime-only disable/restore comparison with operator, exact original state recorded, no persistent force flags or commit, verify restoration; could affect throughput/flows, not yet authorized/executed. If already disabled, no toggle. Keep security and VPN unchanged. No further blind probes. Native WAN blocker and marked admission remain closed; no CI/code changes.

```sh
(
  echo '=== FLOW CACHE ==='
  fcbin=$(/bin/busybox which fc) || { echo 'fc_unavailable'; exit 1; }
  case "$fcbin" in /bin/fc|/sbin/fc|/usr/bin/fc|/usr/sbin/fc) ;; *) echo 'fc_path_unverified'; exit 1 ;; esac
  printf 'fc_path=%s\n' "$fcbin"
  "$fcbin" status
  printf 'fc_status_exit=%s\n' "$?"
  echo '=== CONFIGURATION FLAGS (READ ONLY) ==='
  for key in fc_disable fc_disable_force runner_disable runner_disable_force qos_enable qos_type; do
    printf '%s=' "$key"
    nvram get "$key"
  done
)
```

## G5-P6N — actual acceleration status
Operator RDM and saved System Information HTML read directly. Native /bin/fc status exit0; Flow Cache IPv6 learning Enabled, multicast IPv4/IPv6 Enabled, HW Acceleration Enabled, L2 & L3 mode, unicast learning Enabled max16383 active251, multicast learning Enabled max1152 active0. NVRAM fc_disable=0, runner_disable=0, qos_enable=1, qos_type=1; fc_disable_force and runner_disable_force returned empty (not zero). GUI confirms Runner Enabled and Flow Cache Enabled, BCM4912 B53 ARMv8 four cores 2000MHz, firmware3006.102.9 build Sep23 2026. This establishes current activation, not causal defect. No raw HTML/log or identifying information retained. Developer documents fc disable/enable in https://www.snbforums.com/threads/throughput-bandwidth-of-asuswrt-merlin-supported-routers.95723/ and older AX88U flow-cache workaround https://www.snbforums.com/threads/thread-1-386-1_alpha-build-s-testing-available-build-s.67101/page-13 ; older symptoms not identical.

## G5-P6O — scoped runtime Flow Cache A/B
Operator opt-in only. Use local SSH and Windows already outside VPN, prepare both windows, avoid heavy transfers. Temporarily run `/bin/fc disable; /bin/fc status` (no nvram write/commit, no independent runner toggle, no QoS/security/VPN or ONU changes). Verify actual status shows unicast learning disabled before starting Windows probe; hardware/runner status may remain enabled or change as a consequence, record rather than assume. If disable fails or state unclear, skip probe and restore. Execute same two ordinary IPv6 HTTPS controls as P6F/G on Windows, then immediately `/bin/fc enable; /bin/fc status` even on failure; verify original learning/hardware state and GUI Runner/Flow Cache state, report discrepancy, don't blindly repeat. If SSH drops, restoration is priority on reconnect. Runtime change may flush flows, briefly disrupt connections or reduce throughput; no assertion of persistent state or exact restoration before observation. If OFF succeeds, repeat same Windows test once with FC restored ON to test reversibility; if OFF fails, no repeat, no additional accelerator toggle without separate review. This isolates FC learning/runtime operation, not every Broadcom component or firmware defect. Native WAN remains blocker; no marked admission, no CI/code changes.

```powershell
foreach ($site in @("www.google.com","www.cloudflare.com")) { Write-Host "`n=== $site IPv6 ==="; curl.exe -q -6 --noproxy "*" --connect-timeout 4 --max-time 7 -sS -I -o NUL -w "http=%{http_code} tcp=%{time_connect}s tls=%{time_appconnect}s\n" "https://$site/"; Write-Host "curl_exit=$LASTEXITCODE" }
```


## G5-P6O — actual Flow Cache learning comparison (negative)
Operator supplied RDM terminal export and Windows screenshot, inspected directly. `/bin/fc disable` reported BLOG learning disabled; unicast and multicast learning Disabled, unicast active145, multicast active0; IPv6 Learning, IPv4/IPv6 multicast acceleration and HW Acceleration remained Enabled, L2/L3 mode. Same two ordinary IPv6 HTTPS tests on Windows outside VPN as planned: Google curl exit28, 4009ms; Cloudflare exit28, 4008ms; both HTTP000, TCP/TLS times 0. Operator then ran `/bin/fc enable`; BLOG learning enabled, unicast/multicast learning Enabled, unicast active5, multicast active0, IPv6 Learning and HW Acceleration Enabled, L2/L3 mode. No post-restore GUI screenshot, no evidence of full hardware bypass or exact state of every flow during Windows tests. Runtime learning OFF did not restore IPv6; deprioritize that hypothesis without excluding all acceleration/firmware behavior. No repeat ON probe required on negative comparison. Do not repeat failed test, toggle Runner independently, flush flows, alter security/QoS/VPN, NVRAM, firmware, ONU, MAC or reconnect without separate evidence and scoped operator approval. Native WAN IPv6 blocker persists; prior ppp0 and lower eth0 observations support outbound path to software capture points, not wire delivery or causal attribution. Next decision: review remaining independent evidence, prioritize ISP IPv6 PPPoE/BNG forwarding and return-route checks or a separately approved independent termination comparison if feasible; operator prefers local diagnosis, direct comparison deferred by MAC binding. No new physical procedure, code or CI. Exact `work/g5-integrated` b9811321b0e822739de54242dded8d3af76fab1b read back, CI 46335344771 completed success, all 12 jobs success, artifact 15340041776 available/non-expired, ZIP digest fb808a82c997ec240af136d053583ca10a3434ca0343639ffc088f464d6b035b (archive not downloaded). Main prior cda77eff6a249826053db8193be0854aa4fa4d35 verified; candidate remains separate. No raw logs, prompts or device identifiers committed.


## G5-P6P — PREPARED first-hop IPv6 peer control
Operator asks continue diagnosing quickly and remembers Severino (operator nickname for Entware, which supplies tcpdump). New test dimension: exact live link-local default gateway on ppp0 rather than public endpoints. RFC5072 (https://www.rfc-editor.org/rfc/rfc5072.html) IPv6 over PPP and RFC4443 (https://www.rfc-editor.org/rfc/rfc4443.html) echo semantics. Operator executes one bounded test only; no configuration changes, no additional packages or acceleration/security changes. Discover unique default via fe80::/10 on ppp0 and unique lower PPPoE device; if ambiguous stop. Two nonpromiscuous filtered ICMPv6 captures, exact peer address, at most12 records each, 20s timeout plus2s kill, three echo requests bound to ppp0 only after both ready. Temporary private text output removed after report. No credential frames or packet payload dump. Positive peer reply proves limited bidirectional ICMPv6 visibility with peer at that instant, not global forwarding or delegation; RA from peer is independent inbound control if observed; no RA in a short window is inconclusive. Echo silence alone cannot distinguish peer filtering/rate limits, link, capture or firmware issues. Reply at lower but absent ppp0 raises local processing question without proving driver fault. If both captures show reply and ping fails, investigate local receive path. Do not repeat blindly. No marked admission, no CI/code. Base 18cdab10475f88b8b610586da6b57b32af7f4e06; candidate b9811321 preserved. Pending operator evidence.

```sh
(
  ipbin=$(/bin/busybox which ip) || exit 1
  case "$ipbin" in /bin/ip|/sbin/ip|/usr/bin/ip|/usr/sbin/ip) ;; *) exit 1 ;; esac
  routes=$("$ipbin" -6 route show table main) || exit 1
  gw=$(printf '%s\n' "$routes" | /bin/busybox awk '$1=="default" && $2=="via" && $3 ~ /^fe[89ab][0-9a-fA-F]*:/ && $4=="dev" && $5=="ppp0" {n++; g=$3} END {if(n==1) print g; else exit 1}') || { echo 'gateway_unverified'; exit 1; }
  dev=$(/bin/busybox awk 'NR>1 {if(NF!=3) bad=1; n++; d=$3} END {if(n==1 && !bad) print d; else exit 1}' /proc/net/pppoe) || exit 1
  [ -n "$dev" ] && [ "$dev" != ppp0 ] && [ -d "/sys/class/net/$dev" ] || exit 1
  echo "=== GATEWAY $gw / LOWER $dev ==="
  umask 077
  w=/tmp/nexus-p6p-$$
  /bin/busybox mkdir "$w" || exit 1
  /opt/libexec/timeout-coreutils -s INT -k 2 20 /opt/bin/tcpdump -p -nn -l -i ppp0 -s 96 -c 12 "ip6 and icmp6 and host $gw" >"$w/ppp" 2>&1 &
  a=$!
  /opt/libexec/timeout-coreutils -s INT -k 2 20 /opt/bin/tcpdump -p -nn -l -i "$dev" -s 112 -c 12 "pppoes and ip6 and icmp6 and host $gw" >"$w/lower" 2>&1 &
  b=$!
  ready=0
  for i in 1 2 3 4 5; do
    if /bin/busybox grep -q 'listening on' "$w/ppp" && /bin/busybox grep -q 'listening on' "$w/lower" && kill -0 "$a" 2>/dev/null && kill -0 "$b" 2>/dev/null; then ready=1; break; fi
    /bin/busybox sleep 1
  done
  echo "capture_ready=$ready"
  if [ "$ready" -eq 1 ]; then
    /opt/libexec/timeout-coreutils -k 2 7 /bin/busybox ping6 -I ppp0 -c 3 "$gw"
    echo "ping_exit=$?"
  fi
  wait "$a"; echo "ppp_capture_exit=$?"
  wait "$b"; echo "lower_capture_exit=$?"
  echo '=== PPP0 ==='; /bin/busybox cat "$w/ppp"
  echo '=== LOWER ==='; /bin/busybox cat "$w/lower"
  /bin/busybox rm "$w/ppp" "$w/lower"
  /bin/busybox rmdir "$w"
)
```


## G5-P6P — PASS, positive inbound link-local control
Actual mounted RDM read directly. Unique live RA gateway link-local on ppp0; actual lower PPPoE eth0. capture_ready=1; ping_exit=0, 3 transmitted/3 received, zero loss, RTT min/avg/max 4.103/5.600/7.757 ms. Both captures exit124 (expected timeout), each 6 captured/6 received by filter/0 kernel drops, three requests and three replies matching ICMP id, sequence, endpoints and lengths across interfaces. PPPoE encapsulation in both directions at eth0; ping received replies. No RA observed. Positive ordinary inbound IPv6 visibility at ppp0 and eth0, bidirectional link-local communication to ISP peer, not global forwarding, return routing, complete hardware bypass, marked TCP/WGC or native AF_PACKET acceptance. Global-address-dependent router and ISP behavior remain possible. No raw log, addresses or session ID in Git. Severino is Entware, not tcpdump. Nexus 07 export reviewed for operator decisions and chronology; no raw export committed. Operator prefers local diagnosis rather than contacting ISP; MAC binding precludes straightforward independent termination. Candidate b9811321 unchanged, marked admission closed.

## G5-P6Q — PREPARED, global-destination first-hop forwarding control
New dimension: UDP traceroute6 hop limit 1, one probe per existing public IPv6 reference target, native interface binding ppp0, bounded tcpdump on ppp0. Verify actual help for -n/-m/-q/-w/-i; skip if absent, no unbound fallback. BusyBox upstream IPv6 ping TTL bug https://lists.busybox.net/pipermail/busybox/2025-May/091478.html; avoid assuming ping6 -t works on this firmware. Native traceroute6 applet inventoried, actual flags/semantics not proven. RFC4443 https://www.rfc-editor.org/rfc/rfc4443.html specifies Time Exceeded on hop limit exhausted during forwarding subject to error suppression/rate limiting. Verify outgoing UDP global source, hop limit 1, matched quoted tuple in returned ICMPv6 error. Filter outbound UDP to two references and ICMPv6 type1/3 (may include unrelated ICMP errors; correlate only actual probe). Nonpromiscuous snaplen192, max16 records, timeout20s, temporary private text removed. Matched response proves first-hop handling/return for this packet, not onward Internet forwarding or full delegated prefix routing. Silence with valid outbound evidence is inconclusive; peer filtering/rate limit/source validation/return path remain possible. Unsupported flags or invalid source/hop limit: stop, no blind repeat or package installation. No configuration change, no marked admission or code/CI. Operator executes only. Base c2753a389fe976e36cfdf2da51e38aeec60ff40c.

```sh
(
  help=$(/bin/busybox traceroute6 --help 2>&1)
  printf '%s\n' "$help"
  for flag in -n -m -q -w -i; do
    case "$help" in *"$flag"*) ;; *) echo "option_unverified=$flag"; exit 1 ;; esac
  done
  umask 077
  w=/tmp/nexus-p6q-$$
  /bin/busybox mkdir "$w" || exit 1
  /opt/libexec/timeout-coreutils -s INT -k 2 20 /opt/bin/tcpdump -p -nn -v -l -i ppp0 -s 192 -c 16 'ip6 and ((udp and (dst host 2606:4700:4700::1111 or dst host 2001:4860:4860::8888)) or (icmp6 and (ip6[40] = 3 or ip6[40] = 1)))' >"$w/capture" 2>&1 &
  p=$!
  ready=0
  for i in 1 2 3 4 5; do
    if /bin/busybox grep -q 'listening on ppp0' "$w/capture" && kill -0 "$p" 2>/dev/null; then ready=1; break; fi
    /bin/busybox sleep 1
  done
  echo "capture_ready=$ready"
  if [ "$ready" -eq 1 ]; then
    for target in 2606:4700:4700::1111 2001:4860:4860::8888; do
      echo "=== FIRST HOP $target ==="
      /opt/libexec/timeout-coreutils -k 2 5 /bin/busybox traceroute6 -n -m 1 -q 1 -w 2 -i ppp0 "$target"
      echo "trace_exit=$?"
    done
  fi
  wait "$p"; echo "capture_exit=$?"
  /bin/busybox cat "$w/capture"
  /bin/busybox rm "$w/capture"
  /bin/busybox rmdir "$w"
)
```


## G5-P6Q — PASS, global WAN source first-hop response
Actual mounted 3413-byte RDM read directly. BusyBox v1.25.1 traceroute6 help confirms -n/-m/-q/-w/-i, UDP default base port33434, optional -s source. Both one-hop probes returned the same globally addressed ISP first hop, Cloudflare 4.085ms, Google 1.901ms, exit0 both. ppp0 capture exit124 expected; 4 captured/4 received by filter/0 reported kernel drops. Each outgoing UDP uses same global WAN source, hlim1, destination port33434, good displayed UDP checksum; each corresponding incoming ICMPv6 Time Exceeded in transit quotes the respective target, outer destination same WAN source, hlim64, good displayed checksum, timings align with traceroute. Output does not expose full quoted UDP tuple; do not claim exact full tuple independent verification. This proves positive global-source IPv6 return from first hop for these errors and first-hop processing, not end-to-end forwarding, delegated LAN prefix return, marked TCP or generic Internet reachability. No raw addresses/log committed. Native flags and actual hlim1 verified. Nexus07 ZIP main Markdown actually reopened; 56 operator turn containers, including BusyBox inventory correction, Entware nickname/policy, two-provider preference, CI concurrency, direct Windows WAN path and ISP MAC binding. No line-by-line audit of all historical tool outputs. Candidate b9811321 unchanged.

## G5-P6R — PREPARED bounded multi-hop WAN trace
New dimension extends beyond verified first hop. Same native traceroute6 flags and ppp0 binding, up to12 hops, one UDP probe per hop per existing reference, 2s wait, outer30s plus2s kill for each. No capture needed for this topology-oriented comparison; trace output is evidence of responding hops, not proof of exact data-plane path, absent hop forwarding failure or application reachability. Stop at bound, no blind repeated traces. Optional complementary Windows direct-WAN ICMPv6 tracert comparison (different protocol and source, not controlled A/B); execute only if still outside VPN/local proxy policy. No configuration, protection, routing, MAC, packages, firmware or PPP changes. No marked admission or CI/code. Operator execution only. Base 7cd4e229b88f4760bfad71385886069db16a5aac.

```sh
(
  for target in 2606:4700:4700::1111 2001:4860:4860::8888; do
    echo "=== IPv6 PATH $target ==="
    /opt/libexec/timeout-coreutils -k 2 30 /bin/busybox traceroute6 -n -m 12 -q 1 -w 2 -i ppp0 "$target"
    echo "trace_exit=$?"
  done
)
```

```powershell
foreach ($target in @("2606:4700:4700::1111","2001:4860:4860::8888")) { Write-Host "`n=== IPv6 PATH $target ==="; tracert.exe -6 -d -h 12 -w 1000 $target }
```


## G5-P6R — matched external path, end-to-end native IPv6 still FAIL
Actual mounted RDM terminal export RT-AX88U_Pro-5EE0(20261130-043832).local and PowerShell screenshot inspected. ASUS native UDP traceroute6 ppp0-bound, Google and Cloudflare each show identical three external responding IPv6 addresses in public ISP allocation, then stars hops4–12; neither destination reached, trace_exit0 indicates command completion not reachability. Cloudflare first three RTTs 4.027/1.090/7.249ms, Google 4.225/1.237/7.831ms. Windows direct-WAN ICMPv6 tracert each shows local ASUS first hop then the exact same three external IPv6 responders in same order, all three samples received at each of hops1–4, silence hops5–12. External RTTs 2–11ms. No new capture in P6R; source/interface attribution relies on prepared binding and operator direct-WAN context; no same-flow proof. Earlier P6P/P6Q already showed positive inbound peer/global WAN-source visibility, P6R adds successful ICMP error return along delegated-client path. Two protocols and two destinations converge on same observed boundary; previous fixed-endpoint and normal HTTPS timeouts support real loss of end-to-end connectivity, not merely traceroute filtering. Silent hops alone cannot identify exact drop location, last responder may be healthy, source address of response does not prove ownership/physical topology of box. Public allocation 2804:20ec::/32 registered to SLIM NET TELECOM LTDA AS264521 per https://bgp.he.net/net/2804%3A20ec%3A%3A/32 and https://www.ipaddress.com/ipdb/ipv6-public/2804%3A20ec%3A%3A/32 ; all three external responders lie within this allocation. This is attribution of public address space, not proof of BGP fault, router identity or live route health. No raw RDM/screenshot, client prefix, account or exact hop addresses retained in Git. No reason on current evidence to downgrade/reset firmware, change ONU, toggle security or acceleration, clone MAC or repeat tests. Recommend operator escalate to ISP NOC with private trace outputs, ask to inspect IPv6 forwarding beyond common responding hop, default/full routes, transit/peering and return routing/source policy for WAN and delegated prefix; exact root cause requires ISP-side evidence. Operator prefers local diagnosis; now local investigation has reached practical evidence boundary, no claim of ISP admission or ticket. Next gate after reported recovery: revalidate ordinary Google/Cloudflare IPv4/IPv6 HTTPS from direct client and ppp0-bound native IPv6 controls; review physical marked admission separately, not automatic. Candidate b9811321 unchanged, native marked admission closed, no code or CI.


## G5-P6R disposition — operator accepts degraded native WAN
2026-11-30: operator chooses to continue without depending on NOC or alternative transport. Native end-to-end dual-stack acceptance remains OPEN, deferred until ISP correction/change and separately verified recovery. IPv4-only Internet outside VPN during degradation is accepted; healthy VPN must retain coordinated IPv4+IPv6. See ARCHITECTURE.md and WORKING_AGREEMENT.md for the intended explicit policy, still pending implementation and validation. No physical configuration change, native marked admission or CI/code change. Historical diagnosis retained; last responding hop not proven faulty.
