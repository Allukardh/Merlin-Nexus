# R2 — one-shot marked TCP diagnostic

R2 explicitly authorized by operator 2026-11-28. Implementation commit `1eb2b3d09c20c0958c324cba821c76409fae5906`. Exact implementation CI PASS; this procedure is READY for the authorized physical test once the pinned destination checksum matches. See current handoff. Fixed target `[2606:4700:4700::1111]:443`, WGC1, mark `0x40000000`. No payload, DNS, unbound fallback, retries or controller. One TCP connection attempt can emit multiple packets. The binary does not own or edit routing rules. Reuse guarded R1 shell proof and removal. Scope limited to this experiment; no production. Keep shell alive until rollback confirmed. On STOP or missing completion, do not blindly retry or delete by priority alone. Exact selectors/guard retention matter. Native external concurrent changes or SIGKILL can invalidate proof; inspect and recover exact known rules before another test. No packet capture assumed.

## Physical wrapper — exact verified R2 candidate

Download the artifact from [Go CI run 46169661359](https://github.com/Allukardh/Merlin-Nexus/actions/runs/46169661359), artifact ID 15274434407, `nexus-linux-arm64-offline-preview`. Extract and transfer only `nexus` to `/tmp/nexus-r2-1eb2b3d/nexus`. Single pinned destination checksum and chmod included in wrapper. Run once, no repeat R1 standalone.

~~~sh
(
    # Exact candidate from the successful implementation CI.
    b=/tmp/nexus-r2-1eb2b3d/nexus
    expected=7507986524dc39bc405251d366f0e25d1d88f0d14b485774e1332d8da2b4edb6
    [ "${#expected}" -eq 64 ] || { echo 'STOP: pinned digest missing'; exit 1; }
    digest=$( /usr/bin/sha256sum "$b" ) || exit 1
    [ "${digest%% *}" = "$expected" ] || { echo 'STOP: binary digest mismatch'; exit 1; }
    chmod 700 "$b" || exit 1
    [ -x "$b" ] || { echo 'STOP: binary not executable'; exit 1; }
    echo 'R2 binary digest verified'
    target=2606:4700:4700::1111
    mark=0x40000000
    mask=$mark/0xffffffff
    baseline=$(ip -6 rule show) || exit 1
    normalized=$(printf '%s\n' "$baseline" | awk '{$1=$1; print}')
    [ "$normalized" = "$(printf '0: from all lookup local\n32766: from all lookup main')" ] || {
        echo 'STOP: IPv6 policy changed'; exit 1;
    }
    for fw in iptables ip6tables; do
        raw=$("$fw" -t mangle -S) || exit 1
        printf '%s\n' "$raw" | awk '
            /MARK|CONNMARK|--mark/ {
                if ($0 !~ /^-A (PREROUTING -i|POSTROUTING -o) wgc[1-5] -j MARK --set-xmark 0x1\/0x1$/) bad=1
            }
            END {exit bad}' || {
            echo "STOP: $fw mark policy changed"; exit 1;
        }
    done
    raw=$(wg show all fwmark) || exit 1
    printf '%s\n' "$raw" | awk 'NF!=2 || $1 !~ /^wgc[1-5]$/ || $2!="off" || seen[$1]++ {bad=1} END{exit (bad||NR!=5)}' || exit 1

    checkdev() {
        want=$1; shift
        raw=$(ip -6 route get "$target" "$@" 2>&1) || {
            echo "lookup failed: $raw"; return 1;
        }
        printf '%s\n' "$raw" | awk -v want="$want" '
            $1 ~ /^(unreachable|blackhole|prohibit|throw|local|multicast|anycast)$/ {bad=1}
            {for(i=1;i<NF;i++) {
                if($i=="dev"){n++; dev=$(i+1); if(dev!=want) bad=1}
                if($i=="nexthop") bad=1
            }}
            END {print "selected_device=" dev, "expected=" want; exit !(n==1&&!bad)}'
    }
    blocked() {
        raw=$(ip -6 route get "$target" mark "$mark" 2>&1)
        rc=$?
        printf 'guard_exit=%s\n' "$rc"
        [ "$rc" -ne 0 ] && printf '%s\n' "$raw" | grep -Ei 'permission denied|operation not permitted|administratively prohibited'
    }
    guard=0
    lookup=0
    cleanup() {
        rc=$?
        trap - EXIT HUP INT TERM
        echo '=== R2: rollback ==='
        if [ "$lookup" -eq 1 ]; then
            ip -6 rule del pref 10000 iif lo to "$target/128" fwmark "$mask" lookup wgc1 || {
                echo 'STOP: lookup removal failed; guard retained'; ip -6 rule show; exit 1;
            }
        fi
        if [ "$guard" -eq 1 ]; then
            ip -6 rule del pref 10001 iif lo to "$target/128" fwmark "$mask" prohibit || {
                echo 'STOP: guard removal failed'; ip -6 rule show; exit 1;
            }
        fi
        current=$(ip -6 rule show) || exit 1
        printf '%s\n' "$current"
        [ "$current" = "$baseline" ] || { echo 'STOP: baseline differs'; exit 1; }
        checkdev ppp0 mark 0 || exit 1
        echo 'R2: baseline restored'
        printf 'R2 exit=%s\n' "$rc"
        exit "$rc"
    }
    trap cleanup EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    trap 'exit 129' HUP

    echo '=== R2: baseline ==='
    checkdev ppp0 mark 0 || exit 1
    checkdev ppp0 mark "$mark" || exit 1

    echo '=== guard only ==='
    ip -6 rule add pref 10001 iif lo to "$target/128" fwmark "$mask" prohibit || exit 1
    guard=1
    blocked || exit 1
    checkdev ppp0 mark 0 || exit 1

    echo '=== guarded WGC1 lookup ==='
    ip -6 rule add pref 10000 iif lo to "$target/128" fwmark "$mask" lookup wgc1 || exit 1
    lookup=1
    ip -6 rule show || exit 1
    checkdev wgc1 mark "$mark" || exit 1
    checkdev wgc1 mark "$mark" oif wgc1 || exit 1
    checkdev ppp0 mark 0 || exit 1
    echo 'R2: route proof passed'
    "$b" r2-marked-tcp --confirm
    rc=$?
    printf 'r2_diagnostic_exit=%s\n' "$rc"
    exit "$rc"
)
~~~

## Interpret result

Require preflight_passed and postflight_passed, socket_options_verified, expected fixed target/interface/mark, and shell baseline restored. `connected` is TCP handshake evidence for marked bound socket under observed rules, not independent wire capture or forwarded client proof. `refused`/`timeout`/`connect_error`/`cancelled` are distinct diagnostic outcomes, not a proven path outage. Setup or preflight failure must not retry or widen selectors. `apply_enabled` and `forwarded_client_verified` must remain false. Review actual results before any next scope. No raw client addresses or private keys in Git.


## 2026-11-28 — R2 explicitly authorized; isolated implementation committed; CI/artifact gate outstanding
Operator explicitly authorized development and subsequent one-shot physical R2 within proposed scope. No need to ask again for same scope. Atomic implementation commit 1eb2b3d09c20c0958c324cba821c76409fae5906 accepted on main: cmd/nexus/main.go exposes r2-marked-tcp --confirm only (fixed parameters, no mutable command); new internal/probe/r2.go, r2_linux.go, r2_other.go, r2_test.go; internal/systemio/r2.go and r2_test.go. Fixed WGC1 and [2606:4700:4700::1111]:443, SO_MARK=0x40000000 and SO_BINDTODEVICE=wgc1, both read back before connect, explicit Linux amd64/arm64 ABI, non-supported platforms refuse. Literal tcp6, one DialContext call with 3-second timeout and 30-second overall context; no DNS, payload, retries, unbound fallback, rank/worker integration or policy writes by the binary. Dedicated exact passive native allowlist uses bounded existing diagnostic command runner. Preflight checks exact observed four IPv6 RPDB rows with the temporary pair, five native fwmarks off, exact native IPv6 mangle ACCEPT policies and ten low-bit MARK rules (refuses any extra chain/rule), three marked/unmarked route lookups and fresh policy recheck. Postflight repeats evidence after closing socket; mismatches block use. Structured results distinguish connected/refused/timeout/connect_error/cancelled/socket_setup_failed; options verified alone is not actual packet proof, timeout is not a health/down decision. Strict mangle/route formatting may reject native variants; do not weaken in field. Socket marking/binding, simulated lookups and snapshot checks do not serialize external firmware, prove mark behavior on skb after POSTROUTING, actual packet path, or client connectivity. No persistent config or changes to existing BoundTCP/rank.
Local targeted verification performed against byte-identical new R2 source/test files reconstructed from commit (git blob hashes checked for r2.go 3cbda6436a27bd9c29b9a3b1234c9d9d572a4de6, r2_linux.go da97d3dd8c32465b51d07c9b3ab709c8db024b3a, r2_other.go 110414b3e4174f445bea54e4940c3d998121263e, probe/r2_test.go bc28ebc937435ecfcad984c283bb2bc226baf20c, systemio/r2.go f5ee7410008a24ff8e5deacbb499040ea202766e, systemio/r2_test.go 7f59e6ac0cc6e2853d331de7bb67dcc98ca19fa3). Minimal local systemio dependency stub refuses all native command execution; fake runner/dial only, no network tests. Go 1.23.2 targeted go test -v ./... PASS (six top-level tests, six changed-policy subtests), go vet ./... PASS, go test -race ./... PASS both packages; CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go test -c ./internal/probe produced static AArch64 test ELF, not a release or router artifact. Does not validate full CLI integration or existing repo tests. Full repository clone in container failed DNS; GitHub workflow-runs connector returns empty (PR-filtered), combined statuses empty, public Actions/API web not accessible. Thus actual push CI status unknown, not failed or passed, no verified new artifact. Do not transfer or execute new code until exact commit Go CI success including race, static build/archive and artifact verification; use operator-provided run URL/ID if connector cannot discover push run. No router mutations or physical traffic this round. Old f6837fc preview lacks R2 command. Next: verify exact code CI and artifact, stage temporary candidate and one checksum; use prepared R2 wrapper in docs/R2_MARKED_TCP.md. Re-use already authorized R1 rule scope with one socket attempt and reverse cleanup, no separate repeat R1. Inspect actual postflight and rollback before interpreting. No production approval.


## 2026-11-28 — R2 full CI PASS; physical candidate admitted subject to destination checksum
Direct GitHub Actions API confirms 0 queued and 0 in-progress at inspection before CI policy change. Exact implementation 1eb2b3d09c20c0958c324cba821c76409fae5906 run 46169661359 completed success; job 141054968677 all steps success (vet, tests, race, plan, ARM64 static build, archive verifier/build identity, upload). R2 docs checkpoint 19a9b621fed4321849df105c995eceb38b2d42ef run 46169895912 also success. Exact implementation artifact 15274434407 nexus-linux-arm64-offline-preview, unexpired, uploaded ZIP size 1407801, ZIP digest b5ab9ee2f3a098cd53d8b3c4237144cd0ef7b3f1e87b58a45a452890fe3c1d8f, corroborated by upload log and API. CI verifier log binary SHA256 7507986524dc39bc405251d366f0e25d1d88f0d14b485774e1332d8da2b4edb6, 3473560 bytes, vcs.revision=1eb2b3d09c20c0958c324cba821c76409fae5906. Internal verifier archive hash 763159376add65c50258bcd4398a28ad430559ed0bb611b940c9011a4a4e05c4 is not the uploaded ZIP hash. No independent archive download/extraction here; trust exact successful CI verifier + API metadata and one pinned router destination hash. Select code commit artifact, not latest docs or workflow-only build; old f6837fc binary cannot run R2. Download exact run artifact, transfer only nexus to /tmp/nexus-r2-1eb2b3d/nexus. Execute the pinned wrapper in docs/R2_MARKED_TCP.md only once, already-authorized R2. Wrapper validates hash and restores executable mode before any policy change, includes R1-derived baseline, guard, route proof, one marked socket attempt, exact reverse cleanup. No separate R1 rerun or new authorization. Review actual JSON/rollback before deciding. No production, no router action performed by assistant.
CI efficiency: operator confirmed private Actions quota exhausted and temporarily made repository public, instructed fix/optimize after outstanding runs ended. A prior observation 27 queued and 21 running; R2 code run elapsed 60m42s including queue, internal/cycle normal 213.090s and race 1377.426s, rest of probe/systemio tests seconds. Repeated docs-only commits triggered full Go CI, an avoidable workflow design issue (not a quantified billing audit). Policy now proposed in same atomic checkpoint: push/pull_request paths-ignore only seven known root Markdown docs and docs/**/*.md; changes containing any nonignored file still trigger full CI, workflow_dispatch remains. Enable setup-go cache keyed by go.mod (no go.sum in tree), force -count=1 for both complete test suites so only compilation caching is intended; keep all existing steps, 25m race and 40m job timeouts, same artifact verifier. No concurrency cancellation, no test sharding or coverage reduction, no production code changes. Workflow edit itself triggers a single full run; new policy not yet measured or CI validated. Manual dispatch available if path filters skip an exceptional change, and if required PR checks are introduced in future revisit GitHub skipped-check semantics. Do not use newest workflow-only artifact in place of pinned R2. Group all continuity docs into one atomic commit; pure documented Markdown updates should not start full CI. Keep full exact-code CI for any new physical candidate. Profile cycle suite separately before any parallelization or changes; no assumptions about safe concurrency of simulator tests. User requested resume R2 after optimization; no need to delay physical proof for CI-only commit because prior exact implementation green and pinned. No additional traffic beyond existing authorization.


## 2026-11-28 — R2 physical PASS; R3 scoped comparative diagnostic proposed
Actual current operator attachment RT-AX88U_Pro-5EE0.local inspected directly, terminal output (not merely echoed commands) confirms pinned candidate SHA256 matched, chmod 700 and executable check passed, baseline marked and unmarked lookup ppp0, guard-only route exit 2 Permission denied, exact temporary RPDB pair present, both marked and marked+oif lookups selected wgc1, unmarked selected ppp0. Exact code 1eb2b3d09c20c0958c324cba821c76409fae5906 CI run 46169661359 artifact 15274434407 transferred to /tmp/nexus-r2-1eb2b3d/nexus, SHA256 7507986524dc39bc405251d366f0e25d1d88f0d14b485774e1332d8da2b4edb6 verified once on router. JSON: interface=wgc1 target=[2606:4700:4700::1111]:443 mark=0x40000000 preflight_passed=true dial_invoked=true socket_options_verified=true status=connected postflight_passed=true elapsed_us=74523 apply_enabled=false forwarded_client_verified=false. r2_diagnostic_exit=0; rollback printed exact two original rules (0 local, 32766 main), selected_device=ppp0 expected=ppp0, R2: baseline restored, R2 exit=0. R2 scope exhausted. Total 74.523 ms includes all checks, not TCP connect latency or RTT. Socket readback and successful TCP handshake with observed native rules strongly support local-path design; not independent wire-level egress proof, no forwarded client validation, no inference of all WGC/provider health. No code/CI change in this round. Pinned binary retained; do not repeat checksum or R2 absent change. New CI policy commit 6f5ea135388555f22e6bbd1d4cd6eef392314aa2 run 46178519451 was in_progress at review; no verdict yet. Record this evidence as one docs-only atomic commit (expect new filter not to trigger CI; verify actual status).
R3 proposed, not authorized by R2: one bounded comparative TCP/IPv6 diagnostic across ppp0 (unmarked, bound native WAN) and wgc1–5 (marked and bound), two fixed existing public endpoints [2606:4700:4700::1111]:443 and [2001:4860:4860::8888]:443, sequential, maximum 12 DialContext invocations, at most 3s per dial, no retries/DNS/application payload, separate connect duration and total diagnostic duration. Do not assume endpoint availability or classify failure as outage. Exact local-origin destination-scoped policy per tunnel/target using reviewed experiment mark, guard and selected native table, never two paths share active lookup for same mark+target concurrently; maintain ownership, collision recheck, exact reverse cleanup, restore baseline before moving on; no persistent config, client policy, or production writes. New code must not broaden R2 command or its fixed allowlist; separate explicit R3 diagnostic, strict closed input enumeration, validated rule and socket readback, pre/postflight and sanitized per-cell evidence. Stop on policy/setup/rollback/identity failure; a network timeout/refusal is observation, not a reason to fallback or retry. Prior successful R2 endpoint need not be repeated outside comparative matrix; no independent actual egress capture required for diagnostic admission, if native packet metadata tooling available scope a separate narrow verification (no payload recording, no installs). Firmware may change between snapshots and kernel mark behavior after postrouting is not established by socket readback. Reuse exact experimentally validated mark/mask; do not silently broaden mask or add unrelated firewall rules. Design review must choose bounded shell ownership and ensure socket closes before rule deletion; abrupt kill caveat retained. R3 physical scope needs operator explicit approval; offline design can advance without it; new code must pass exact CI/artifact admission before physical. R3 positive/negative evidence separate from ranking; no synthetic ICMP RTT/jitter/loss from TCP time; two target coverage versus whole default coverage remains separate (existing discovery coverage() gate and health.Family/tcpFamily reviewed, do not weaken full default or transaction semantics). Later pure target-specific table parser can consider longest prefix, negative/multipath and ambiguity, plus actual marked lookup; full global 2000::/3 coverage distinct from /0. Deferred dynamic actual service endpoints and shared cache remain priority. No new router commands this round, no production activation.
