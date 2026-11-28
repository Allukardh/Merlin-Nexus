# R4 — IPv6 measurement evidence

R3 passed. R4-A is passive only and requires no new active-traffic scope. Investigate WAN separately; no production changes or automatic outage classification. Preserve R3 candidate and recorded evidence.

## R4-A: passive WAN inspection

~~~sh
(
    echo '=== R4-A: WAN IPv6 passive ==='
    raw=$(ip -6 rule show) || exit 1
    [ "$(printf '%s\n' "$raw" | awk '{$1=$1;print}')" = "$(printf '0: from all lookup local\n32766: from all lookup main')" ] || {
        echo 'STOP: IPv6 policy differs from R3 baseline'
        exit 1
    }
    echo 'IPv6 native baseline OK'
    addr=$(ip -6 addr show dev ppp0) || exit 1
    printf '%s\n' "$addr" | awk '
        $1=="inet6" {
            n++; scope="unknown"; flags=""
            for(i=1;i<=NF;i++) {
                if($i=="scope" && i<NF) scope=$(i+1)
                if($i ~ /^(tentative|dadfailed|deprecated|temporary|dynamic|optimistic)$/) flags=flags " " $i
            }
            split($2,a,"/")
            cls=(a[1] ~ /^[23]/ ? "public-range" : a[1] ~ /^[fF][cCdD]/ ? "ULA" : a[1] ~ /^[fF][eE][89aAbB]/ ? "link-local" : "other")
            print "address_class=" cls, "scope=" scope, "prefixlen=" a[2], "flags=" flags
        }
        END {print "address_count=" n+0}'
    for target in 2606:4700:4700::1111 2001:4860:4860::8888; do
        raw=$(ip -6 route get "$target" mark 0 oif ppp0 2>&1)
        rc=$?
        printf 'target=%s route_exit=%s\n' "$target" "$rc"
        [ "$rc" -eq 0 ] || continue
        src=$(printf '%s\n' "$raw" | awk '{for(i=1;i<NF;i++) if($i=="src") print $(i+1)}')
        printf '%s\n' "$raw" | awk '
            {for(i=1;i<NF;i++) if($i=="dev") {n++;if($(i+1)!="ppp0") bad=1}}
            END {print "bound_ppp0=" (n==1&&!bad?"yes":"no")}'
        printf '%s\n' "$addr" | awk -v src="$src" '
            $1=="inet6" {split($2,a,"/"); if(src!="" && a[1]==src) n++}
            END {
                cls=(src==""?"missing":src ~ /^[23]/?"public-range":src ~ /^[fF][cCdD]/?"ULA":src ~ /^[fF][eE][89aAbB]/?"link-local":"other")
                print "selected_source_class=" cls, "source_on_ppp0=" (n==1?"yes":"no-or-ambiguous")
            }'
    done
    echo '=== WAN IPv6 kernel settings (read only) ==='
    for key in disable_ipv6 forwarding accept_ra; do
        path=/proc/sys/net/ipv6/conf/ppp0/$key
        if [ -r "$path" ]; then
            printf '%s=' "$key"
            cat "$path"
        else
            printf '%s=unavailable\n' "$key"
        fi
    done
    echo '=== IPv6 firewall structural summary ==='
    for table in filter raw; do
        raw=$(ip6tables -t "$table" -S 2>&1)
        rc=$?
        printf 'table=%s read_exit=%s\n' "$table" "$rc"
        [ "$rc" -eq 0 ] || continue
        printf '%s\n' "$raw" | awk '
            $1=="-P" {print "policy", $2, $3}
            $1=="-N" {print "chain", $2}
            $1=="-A" {
                chain=$2; action="none"; wan=0
                for(i=3;i<NF;i++) {
                    if($i=="-j"||$i=="-g") action=$(i+1)
                    if(($i=="-i"||$i=="-o")&&$(i+1)=="ppp0") wan=1
                }
                counts[chain,action,wan]++
            }
            END {for(k in counts) {split(k,a,SUBSEP); print "rules", a[1], "target=" a[2], "explicit_ppp0=" a[3], "count=" counts[k]}}'
    done
    echo 'R4-A complete: no packets, no policy changes'
)
~~~

The firewall outline only reports chain/policy/target counts and explicit ppp0 selectors. It does not establish effective rule matches or packet fate. Do not change IPv6 sysctls, routes, native VPN Director, firewall or WAN based on this output. Return the actual terminal export. No old attachments needed.


## 2026-11-28 — R3 physical PASS; WAN-specific uncertainty isolated
Actual mounted terminal file RT-AX88U_Pro-5EE0.local (8854 bytes) read directly; parsed 12 JSON reports and checked terminal lines, not inferred. Exact R3 binary hash verified; 12/12 dial_invoked, preflight_passed, socket_options_verified, postflight_passed all true; apply_enabled and forwarded_client_verified false throughout. 10 guarded tunnel cells guard_exit=2 Permission denied, marked and bound route matched selected WGC and unmarked ppp0 remained. Twelve cell baseline restored markers, ten tunnel cell exit=0; final exact native rules 0 local and 32766 main, R3 complete cells=12, R3 baseline restored, no STOP. R3 authorized scope exhausted. One sample per endpoint/path; durations in microseconds (Cloudflare, Google), status:
- ppp0 timeout 3000138, 3001285 (3s bound attempts, not latency).
- wgc1 connected 40450, 40462 (mean 40456).
- wgc2 connected 40482, 40507 (mean 40494.5).
- wgc3 connected 42737, 43019 (mean 42878).
- wgc4 connected 42564, 42036 (mean 42300).
- wgc5 connected 171403, 171807 (mean 171605).
Total diagnostic elapsed_us per same order: 3028241,3029282,76275,73404,74448,72584,69681,71615,72330,71699,199910,201044. Sum 7040513us excludes shell and inter-cell operations, not batch wall time. Median (elapsed minus connect) 29450us includes admin/socket overhead; not CPU or pure command time. Prior WGC5 Smart Routing USA and IPv4 ~170ms consistent, not causal proof or artificial score penalty. All WGC success supports marked bound local socket architecture; independent wire egress, forwarding and sustained service quality not proven. WAN has both ICMP loss from R0 and current TCP timeout despite route/socket proof; do not declare ISP outage, hard-down, quarantine or client failure. Native source/prefix/firewall or upstream path may contribute. Do not repeat R3 without a reason.
Next R4-A passive WAN source/policy/firewall structural inspection prepared in docs/R4_IPV6_EVIDENCE.md. Read only, no packets/mutations, sanitized addresses, no raw rule dump. It is an independent diagnostic branch, not prerequisite to building safe tunnel measurement model. Structural firewall summaries are not proof of effective verdicts; exact source textual matching is conservative. No client VPN changes. After results, continue offline R4 evidence model: distinguish target-specific prefix presence, actual marked route proof, socket proof, connected/refused/timeout/local failure, freshness, and independent per-protocol metrics. Preserve discovery.Routes.Coverage full-default semantics; do not promote 2000::/3 to ::/0. Design fail-closed target prefix evaluation with longest-prefix/negative/multipath/ambiguity and exact read evidence, separately scoped to measurement, not planner transaction eligibility. Never convert TCP connect duration into ICMP RTT/jitter/loss or convert single/dual target timeouts into automatic hard-down. No broadening of live CLI or production. Future service endpoint discovery/shared cache priorities unchanged. CI-only optimization and R3 CI green; this round docs only, one commit, no technical run required. No new physical mutation authorization requested.


## 2026-11-28 — R4-A physical passive PASS; R4-B offline evidence contract
Actual mounted R4-A terminal attachment read directly (6681 characters). Completion marker present, no STOP. Exact native IPv6 baseline OK. ppp0 two inet6 addresses: public-range scope global /64 dynamic, link-local scope link /10, no tentative/dadfailed/deprecated/optimistic flags reported in selected flag list. Both Cloudflare and Google route_exit=0, bound_ppp0=yes, selected_source_class=public-range, source_on_ppp0=yes. Per-interface sysctls disable_ipv6=0, forwarding=0, accept_ra=1; forwarding is not proof of forwarded-client connectivity and not a reason to change router-originated TCP settings. ip6tables filter and raw reads exit0. Filter defaults INPUT ACCEPT, OUTPUT ACCEPT, FORWARD DROP. OUTPUT two jumps OUTPUT_DNS; OUTPUT_DNS 16 logdrop_dns rules. INPUT includes ICMP_V6_LOCAL, ICMP_V6, WGCI and other native chains. Raw PREROUTING and OUTPUT ACCEPT, no appended rules reported. Structural counts do not reveal ordered predicates or actual packet fate; do not infer firewall innocence/guilt, ISP outage, or client reachability. R4-A no packets or policy mutations. WAN uncertainty remains isolated. No need to rerun R3 or R4-A. A later directed passive rule review or separately authorized narrowly scoped packet observation may help; no configuration changes and no new physical probe now.
R4-B new offline-only internal/measureproof package: TargetTable parses IPv6 destination prefixes and selects unique longest match, distinguishes candidate/no_match/negative_route/other_device/unknown, rejects unsupported matching attributes, source selectors, multipath, equal-length alternatives, malformed destination rows, expired/expiring or linkdown routes conservatively. Accepts observed Merlin split prefixes for individual targets without claiming full /0 coverage. Only current public-range 2000::/3 and known interfaces accepted; parser is not a complete Linux FIB emulator, table candidate is not route-get or packet proof. TCPObservation/AssessTCP require consistent environment identity, bounded freshness, expected mark, positive table candidate for exact target, route/socket/pre/postflight/baseline/dial evidence and known nonnegative elapsed. Connected duration separate from timeout/refusal, no RTT/jitter/loss/down mapping. Internal contract only, producer not wired, environment identity is caller-supplied placeholder contract not a verified fingerprint implementation; no existing rank, discovery coverage, transactions, live CLI or router changes. Tests for Merlin split, longest-prefix negative/other/ambiguity, read failure, local targets, freshness/identity/missing proof and distinct outcomes added. No claim of locally run tests; full CI exact commit pending. One atomic technical+docs commit under optimized CI. Next verify CI and design actual producer/identity binding before integration; no need to transfer an artifact for offline-only package. Preserve R3 homologated candidate. Deferred actual service endpoint discovery and cache remain future priority.
