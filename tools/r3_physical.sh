#!/bin/sh
# Operator-side R3 wrapper; run once after exact CI and digest admission.
# No installation or production use. The only changes are temporary RPDB rules.
(
    [ "$#" -eq 2 ] || { echo 'usage: sh r3-physical.sh /tmp/nexus-r3-COMMIT/nexus SHA256'; exit 1; }
    b=$1
    expected=$2
    case "$b" in /tmp/nexus-r3-*/nexus) ;; *) echo 'STOP: unexpected binary path'; exit 1;; esac
    case "$expected" in *[!0123456789abcdef]*|'') echo 'STOP: invalid digest'; exit 1;; esac
    [ "${#expected}" -eq 64 ] || exit 1
    [ -f "$b" ] && [ ! -L "$b" ] || exit 1
    digest=$(/usr/bin/sha256sum "$b") || exit 1
    [ "${digest%% *}" = "$expected" ] || { echo 'STOP: binary digest mismatch'; exit 1; }
    chmod 700 "$b" || exit 1
    [ -x "$b" ] || exit 1
    echo 'R3 binary digest verified'
    mark=0x40000000
    mask=$mark/0xffffffff
    baseline=$(printf '0: from all lookup local\n32766: from all lookup main')
    check_baseline() {
        raw=$(ip -6 rule show) || return 1
        [ "$(printf '%s\n' "$raw" | awk '{$1=$1; print}')" = "$baseline" ]
    }
    audit() {
        for fw in iptables ip6tables; do
            raw=$("$fw" -t mangle -S) || return 1
            printf '%s\n' "$raw" | awk '
                /MARK|CONNMARK|--mark/ {
                    if ($0 !~ /^-A (PREROUTING -i|POSTROUTING -o) wgc[1-5] -j MARK --set-xmark 0x1\/0x1$/) bad=1
                }
                END {exit bad}' || return 1
        done
        raw=$(wg show all fwmark) || return 1
        printf '%s\n' "$raw" | awk '
            NF!=2 || $1 !~ /^wgc[1-5]$/ || $2!="off" || seen[$1]++ {bad=1}
            END{exit (bad||NR!=5)}'
    }
    checkdev() {
        want=$1; shift
        raw=$(ip -6 route get "$target" "$@" 2>&1) || { echo 'STOP: route lookup failed'; return 1; }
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
    uptime_sec() {
        awk '{split($1,a,"."); if(a[1] !~ /^[0-9]+$/) exit 1; print a[1]}' /proc/uptime
    }
    start=$(uptime_sec) || exit 1
    [ -n "$start" ] || exit 1
    deadline=$((start+180))
    cells=0
    cell() (
        dev=$1; endpoint=$2
        case "$endpoint" in
            cloudflare) target=2606:4700:4700::1111 ;;
            google) target=2001:4860:4860::8888 ;;
            *) exit 1 ;;
        esac
        echo "=== R3 cell $dev $endpoint ==="
        check_baseline && audit || { echo 'STOP: native policy changed'; exit 1; }
        checkdev ppp0 mark 0 || exit 1
        if [ "$dev" = ppp0 ]; then
            checkdev ppp0 mark 0 oif ppp0 || exit 1
            "$b" r3-cell --confirm "$dev" "$endpoint" || exit 1
            check_baseline && checkdev ppp0 mark 0 || { echo 'STOP: WAN baseline changed'; exit 1; }
            echo 'R3 cell baseline restored'
            exit 0
        fi
        case "$dev" in wgc[1-5]) ;; *) exit 1;; esac
        guard=0; lookup=0
        cleanup() {
            rc=$?
            trap - EXIT HUP INT TERM
            if [ "$lookup" -eq 1 ]; then
                ip -6 rule del pref 10000 iif lo to "$target/128" fwmark "$mask" lookup "$dev" || {
                    echo 'STOP: lookup removal failed; guard retained'; ip -6 rule show; exit 1;
                }
            fi
            if [ "$guard" -eq 1 ]; then
                ip -6 rule del pref 10001 iif lo to "$target/128" fwmark "$mask" prohibit || {
                    echo 'STOP: guard removal failed'; ip -6 rule show; exit 1;
                }
            fi
            check_baseline && checkdev ppp0 mark 0 || { echo 'STOP: baseline differs'; ip -6 rule show; exit 1; }
            echo 'R3 cell baseline restored'
            printf 'R3 cell exit=%s\n' "$rc"
            exit "$rc"
        }
        trap cleanup EXIT
        trap 'exit 130' INT
        trap 'exit 143' TERM
        trap 'exit 129' HUP
        checkdev ppp0 mark "$mark" || exit 1
        ip -6 rule add pref 10001 iif lo to "$target/128" fwmark "$mask" prohibit || exit 1
        guard=1
        blocked && checkdev ppp0 mark 0 || exit 1
        ip -6 rule add pref 10000 iif lo to "$target/128" fwmark "$mask" lookup "$dev" || exit 1
        lookup=1
        checkdev "$dev" mark "$mark" && checkdev "$dev" mark "$mark" oif "$dev" && checkdev ppp0 mark 0 || exit 1
        # Foreground command: socket is closed and process has exited before cleanup.
        "$b" r3-cell --confirm "$dev" "$endpoint"
        exit "$?"
    )
    # Never run a second batch or change firmware settings concurrently.
    for dev in ppp0 wgc1 wgc2 wgc3 wgc4 wgc5; do
        for endpoint in cloudflare google; do
            now=$(uptime_sec) || exit 1
            [ -n "$now" ] && [ "$now" -lt "$deadline" ] || { echo 'STOP: batch time budget reached'; exit 1; }
            cell "$dev" "$endpoint" || { echo "STOP: R3 cell failed: $dev $endpoint"; exit 1; }
            cells=$((cells+1))
        done
    done
    check_baseline || { echo 'STOP: final baseline differs'; exit 1; }
    ip -6 rule show || exit 1
    printf 'R3 complete cells=%s\n' "$cells"
    echo 'R3 baseline restored'
)
