# R2 — one-shot marked TCP diagnostic

R2 explicitly authorized by operator 2026-11-28. Implementation commit `1eb2b3d09c20c0958c324cba821c76409fae5906`. This procedure is PREPARED, not ready for physical execution until exact CI success and trusted artifact digest verified. See current handoff. Fixed target `[2606:4700:4700::1111]:443`, WGC1, mark `0x40000000`. No payload, DNS, unbound fallback, retries or controller. One TCP connection attempt can emit multiple packets. The binary does not own or edit routing rules. Reuse guarded R1 shell proof and removal. Scope limited to this experiment; no production. Keep shell alive until rollback confirmed. On STOP or missing completion, do not blindly retry or delete by priority alone. Exact selectors/guard retention matter. Native external concurrent changes or SIGKILL can invalidate proof; inspect and recover exact known rules before another test. No packet capture assumed.

## Physical wrapper template — do not execute with placeholders

Use verified binary in isolated RAM directory, chmod 700 after transfer. Replace path and trusted digest after actual CI artifact verification. Single destination checksum included in wrapper. No repeat R1 standalone.

~~~sh
(
    # Replace only with the independently verified exact CI artifact path/hash.
    # Unsubstituted placeholders intentionally stop before policy changes.
    b=/tmp/nexus-r2-VERIFIED/nexus
    expected=REPLACE_WITH_VERIFIED_BINARY_SHA256
    [ "${#expected}" -eq 64 ] || { echo 'STOP: pinned digest missing'; exit 1; }
    digest=$( /usr/bin/sha256sum "$b" ) || exit 1
    [ "${digest%% *}" = "$expected" ] || { echo 'STOP: binary digest mismatch'; exit 1; }
    [ -x "$b" ] || { echo 'STOP: binary not executable'; exit 1; }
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
