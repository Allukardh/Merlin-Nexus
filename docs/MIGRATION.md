# Migration / rollback (design only; no commands for automatic execution)

Operator approved uninstall of AVP-vNext and MWG6. Before physical work capture external NVRAM/JFFS/USB backups, releases, manifests, hook blocks, crons, IPv4/IPv6 rules and native DNS/kill-switch baseline. AVP was paused historically; rediscover, never assume stale paths/IPs. Use original verified binary/maintenance kit for scoped removal, not blanket rm or flush. Disable both controllers, confirm no writer, remove only owned kernel objects and hooks, verify native rules and Diversion/amtm unchanged. Removing MWG6 can expose native IPv6 until Nexus ready; operator accepted availability-first but must know exposure. Keep recovery bundles off-router; do not remove known-good MWG6 until rollback and fallback plan ready. New controller refuses old active hooks/cron/ownership. Read-only first and single host before automatic start. Native kill switch unchanged unless demonstrated necessary; verify intentional WAN and recovery. Rollback restores last verified native/MWG6 configuration from backup and known-good releases, not unverified stale state.


## 2026-11-28 — F3-B reviewed; operator authorizes early legacy removal; M0 prepared
F3-B actual output: exit=2, 14 issues: one private/unknown issue, one legacy cron, two legacy firewall findings (ip6tables/filter and mangle), five potential mark conflicts --set-xmark 0x10000/0xf0000, five legacy hooks (firewall-start, wgclient-start, wgclient-stop, service-event-end, services-start). No attribution of the unknown issue or exact ownership from count alone. Operator explicitly requests removing AVP-vNext and MWG6 now, before Nexus activation; supersedes eventual-only timing. Native ISP IPv6 may resume for selected clients during the gap; no promise of leak protection or imminent production readiness. Preserve native Merlin, VPN Director, WGC/DNS/kill switch, amtm/Diversion/Entware and reference repos. Read actual legacy source: Allukardh/AVP-vNext cmd/avpctl/main.go implements lifecycle remove then restore-base (exact recorded owned rules under lock); Allukardh/Merlin-WireGuard-IPv6 tools/maintenance/uninstall.sh requires preflight exact five hooks and readable status, lifecycle disable --apply, remove --apply, lifecycle remove --apply, postchecks before purge. Script uses command -v unavailable in current shell, so plan direct original installed binaries only after M0 review; no blind run/purge. Backup externally first (NVRAM/JFFS/USB as applicable, legacy releases, hooks, native baseline; private, never upload); verify actual installed versions/status and no active writer. M0 read-only inventory and backup are next; removal/purge separate dependent steps with operator executing, no repeated approval for already authorized legacy retirement, but do not bypass safety or infer Nexus production approval. No router mutation in this turn; no code/CI change. F4 deferred until post-retirement F3 rerun and remaining issue investigation. Existing verified preview unchanged.

### M0 — read-only inventory and backup before legacy removal
Use existing LAN IPv4 SSH. Preserve off-router private backups of router settings and JFFS (including both addon roots and shared hook scripts), USB/Entware if not already backed up, native rule/DNS/kill-switch baseline; keep known-good release bundles. Do not send private backups or raw rule lists. Run:
```sh
(
    a=/jffs/addons/avp/current/avpctl
    m=/jffs/addons/merlin-wg-ipv6/current/mwg6
    echo '=== Merlin Nexus M0 ==='
    for b in "$a" "$m"; do
        if [ -x "$b" ]; then
            "$b" version
            printf 'version_exit=%s\n' "$?"
            "$b" lifecycle status
            printf 'lifecycle_exit=%s\n' "$?"
        else
            printf 'missing executable: %s\n' "$b"
        fi
    done
    if [ -x "$m" ]; then
        "$m" status >/dev/null 2>&1
        printf 'mwg6_status_exit=%s\n' "$?"
    fi
    if [ -x "$a" ]; then
        "$a" status
        printf 'avp_release_exit=%s\n' "$?"
    fi
    echo '=== M0 complete ==='
)
```
Review status before any mutation. If any status output contains private network details, redact those before sharing. Confirm backup and native IPv6 exposure during gap acceptable; if protected devices still require VPN IPv6, pause removal until an acceptable interim policy is selected. Do not run doctor from AVP (active probes). Do not execute purge or edit shared scripts manually.


## 2026-11-28 — M0 inventory PASS; M1/M2 prepared conditional on backup and interim IPv6 acceptance
Actual M0 operator log: AVP 0.6.0-dev ebefa532bb34 linux/arm64, built 2026-09-23; binary_ready=true, hook_installed=false, hook_exact=false, cron_present=false, cron_exact=false; current release 0.6.0-dev and previous 0.5.1-dev dec4dc3e1071. MWG6 0.2.0-dev 7c4a7c4961124ac0b01688f3bc110486aaa61b7b, BinaryReady=true, Enabled=true, all five known hooks Exists/Installed/Exact=true, status exit=0. All M0 commands returned 0. Operator did not separately confirm external backup or temporary native IPv6 acceptance in uploaded log. Source at exact deployed refs checked: AVP lifecycle already absent, restore-base clears recorded owned rules under control lock and resets state; MWG6 lifecycle disable, remove and lifecycle remove require --apply and use common lock. Prepared concise conditional M1/M2 sequence using installed Go binaries, no kit transfer, no duplicate AVP lifecycle removal while already absent. Execute only once operator has verified external backups (settings, JFFS/releases/shared hooks, USB as applicable) and accepts possible native ISP IPv6 during gap; local IPv4 SSH, no competing manual changes. No purge yet. Stop at first error; inspect evidence before retrying. Following successful removal, run existing Nexus doctor-summary to establish post-removal baseline, even if blocked; then review absence of legacy objects and residual paths before M3 scoped purge. No mutation yet, no code/CI changes, Nexus production closed.

### M1/M2 — controlled runtime retirement (conditional; prepared, not performed)
Only after backup and IPv6-gap acceptance. No manual hook editing, global flush, reboot or deletion of release trees.
~~~sh
(
    set -e
    a=/jffs/addons/avp/current/avpctl
    m=/jffs/addons/merlin-wg-ipv6/current/mwg6

    echo '=== M1: AVP restore native policy ==='
    "$a" restore-base --json
    echo 'M1 command PASS'

    echo '=== M2: MWG6 retirement ==='
    "$m" lifecycle disable --apply
    "$m" remove --apply
    "$m" lifecycle remove --apply
    echo 'M2 commands PASS'

    echo '=== Post-removal audit ==='
    rc=0
    /tmp/nexus-f1-f6837fc/nexus doctor-summary || rc=$?
    printf 'doctor_summary_exit=%s\n' "$rc"
)
~~~
M1/M2 command PASS labels are not yet independent absence verification. Preserve installed binaries until M3 review. Confirm actual network/client behavior after removal, do not share private IPs or backups. If backup or interim exposure acceptance missing, do not run.


## 2026-11-28 — M1/M2 PASS; F3 clean-baseline PASS; M3 residual inventory prepared
Operator actual M1/M2 log: AVP restore-base returned removed_rules=0, state_reset=true. MWG6 lifecycle disable returned Enabled=false and all five hooks still exact, remove --apply returned removed=true, lifecycle remove returned Enabled=false and all five hooks Exists=true Installed=false Exact=false. Both command PASS labels observed. Subsequent actual Nexus doctor-summary exit=0, schema 1, discovery_complete=true, native_audit_ready=true, selected_devices=2, tunnel_count=5, WAN4/WAN6 coverage true, state/journal absent, drift/forwarding not_observed, issue_count=0, checks_passed=true, packet_delivery_verified=false, apply_enabled=false. All 14 prior issues disappeared; exact cause of the previously redacted issue is not known. F3 passes its clean native audit scope, not packet/production acceptance. Usage elapsed_us=70385; self user_cpu_us=20171 system_cpu_us=3361 peak_rss_kib=4268; waited children user_cpu_us=15757 system_cpu_us=41571 peak_rss_kib=4268; observed=true cumulative_cpu_and_peak_rss=true. Total CPU 80860 us vs previous 127440; elapsed 46.1% lower in one before/after sample, no causal benchmark or runtime budget. No code/CI change; pinned preview unchanged. M3-A next: inventory only known legacy exclusive persistent/runtime paths, check named processes and remaining priority/chain/cron indicators, without printing raw network data; do not remove shared hooks or purge until inventory and external backup confirmed. Operator executed conditional retirement but backup availability and actual client connectivity remain not separately confirmed. No purge yet. M4 final audit after purge, F4 repeats thereafter; no active probes or Nexus apply authorized. Production closed.

### M3-A — residual inventory (prepared, not performed)
~~~sh
(
    echo '=== M3-A: residual legacy files ==='
    for p in /jffs/addons/avp /jffs/addons/merlin-wg-ipv6 /tmp/avp /tmp/mwg6 /tmp/.mwg6-control.lock; do
        if [ -e "$p" ] || [ -L "$p" ]; then
            ls -ld "$p"
            if [ -d "$p" ] && [ ! -L "$p" ]; then
                ls -la "$p"
            fi
        else
            printf 'absent: %s\n' "$p"
        fi
    done

    echo '=== Legacy process check ==='
    for name in avpctl mwg6; do
        pidof "$name"
        printf '%s pidof_exit=%s\n' "$name" "$?"
    done

    echo '=== Legacy kernel/cron indicators ==='
    rules=$(ip -6 rule show) || exit 1
    printf '%s\n' "$rules" | awk '/^[[:space:]]*1210[1-5]:/ {n++} END {print "reserved_ipv6_rules=" n+0}'
    for table in filter mangle; do
        rules=$(ip6tables -t "$table" -S) || exit 1
        printf '%s\n' "$rules" | awk -v t="$table" '/MWG6/ {n++} END {print t "_mwg6_references=" n+0}'
    done
    jobs=$(cru l) || exit 1
    printf '%s\n' "$jobs" | awk '/AVP-CYCLE|MWG6-SYNC/ {n++} END {print "legacy_cron_references=" n+0}'
    echo '=== M3-A complete ==='
)
~~~
No mutation. pidof exit 1 ordinarily means no match, 127 unavailable; review before purge. Do not assume no writer from pidof alone. Confirm external copies of both legacy roots/releases and shared hook backups; keep other addons and native settings intact. If legacy objects or unexpected contents remain, review; no automatic rm/flush. No need to repeat Nexus diagnostic until M4.


## 2026-11-28 — M3-A PASS; M3-B + M4 prepared, not performed
Actual M3-A operator log reviewed: /jffs/addons/avp contains only current/previous symlinks into its releases and releases directory; /jffs/addons/merlin-wg-ipv6 contains current symlink into its releases, releases and qa; /tmp/avp contains locks only; /tmp/.mwg6-control.lock is a regular file; /tmp/mwg6 absent. Top-level inventory matches known exclusive legacy components. pidof avpctl and mwg6 both exit=1, no matching process reported. reserved_ipv6_rules=0, filter_mwg6_references=0, mangle_mwg6_references=0, legacy_cron_references=0; M3-A complete. Combined with earlier successful scoped original removals and clean Nexus F3, no active legacy component found in performed checks. External backups and actual client stability still not separately confirmed; operator must have external backup before destructive purge. M3-B removes only the four explicitly inventoried legacy paths, with narrow no-symlink/physical directory and no nested mount guard; no glob deletion or shared hook editing. M4 same batch verifies path absence and runs existing Nexus doctor-summary. Do not rerun original uninstall or remove other addon/native paths. No active probes, new code/CI, Nexus apply or router mutation by assistant. After actual M4 and client stability evidence, prepare F4. Candidate f6837fc48594013ac6db5788474f4c499f35e749 unchanged.

### M3-B + M4 — final scoped purge and audit (prepared, not performed)
Only after external backups and stable client connectivity confirmed. Use local IPv4 SSH, no competing changes.
~~~sh
(
    set -e

    echo '=== M3-B: remove legacy files ==='

    for p in /jffs/addons/avp /jffs/addons/merlin-wg-ipv6 /tmp/avp; do
        [ -d "$p" ] && [ ! -L "$p" ] &&
        [ "$(cd -P "$p" && pwd -P)" = "$p" ] || exit 1
    done
    [ -f /tmp/.mwg6-control.lock ] &&
    [ ! -L /tmp/.mwg6-control.lock ] || exit 1

    awk '
        $5 ~ /^\/(jffs\/addons\/(avp|merlin-wg-ipv6)|tmp\/(avp|\.mwg6-control\.lock))(\/|$)/ {
            bad=1
        }
        END {exit bad}
    ' /proc/self/mountinfo || {
        echo 'M3-B: unexpected mount or mountinfo error; stop'
        exit 1
    }

    rm -rf /jffs/addons/avp \
           /jffs/addons/merlin-wg-ipv6 \
           /tmp/avp
    rm -f /tmp/.mwg6-control.lock

    for p in /jffs/addons/avp /jffs/addons/merlin-wg-ipv6 /tmp/avp /tmp/.mwg6-control.lock /tmp/mwg6; do
        [ ! -e "$p" ] && [ ! -L "$p" ] || exit 1
        printf 'absent: %s\n' "$p"
    done

    echo 'M3-B PASS'
    echo '=== M4: final Nexus audit ==='
    rc=0
    /tmp/nexus-f1-f6837fc/nexus doctor-summary || rc=$?
    printf 'doctor_summary_exit=%s\n' "$rc"
    exit "$rc"
)
~~~
Return output and network/Diversion operational status; do not interpret clean audit as packet-level or production proof. Stop on errors, no automatic rerun. No purge of shared paths.


## 2026-11-28 — M3-B/M4 PASS; legacy retirement completed; F4 prepared
Actual operator log: M3-B PASS; all five exact paths absent (/jffs/addons/avp, /jffs/addons/merlin-wg-ipv6, /tmp/avp, /tmp/.mwg6-control.lock, /tmp/mwg6). M4 doctor-summary exit=0; schema=1, discovery_complete=true, native_audit_ready=true, selected_devices=2, tunnel_count=5, wan4_coverage=true, wan6_coverage=true, state/journal absent, drift/forwarding not_observed, issue_count=0, checks_passed=true, packet_delivery_verified=false, apply_enabled=false. Usage elapsed_us=70303; self user_cpu_us=17320 system_cpu_us=6495 peak_rss_kib=4272; waited_children user_cpu_us=21602 system_cpu_us=33219 peak_rss_kib=4272; both observed=true, cumulative_cpu_and_peak_rss=true. CPU sum=78636 us; not simultaneous aggregate RSS. Prior clean sample 70385 us (82 us difference); two clean samples, not a distribution or causal benchmark. Legacy scoped runtime retirement and file purge verified; external backups and actual client connectivity/Diversion behavior not separately confirmed by operator log. Request operator confirmation alongside F4 result; do not claim client packet delivery. No need to repeat legacy checks, hash or transfer while same private RAM binary remains. Candidate f6837fc48594013ac6db5788474f4c499f35e749, run 46105777842, artifact 15248445613 unchanged. F4 prepared: five sequential host-check/doctor-summary pairs with 1s interval between pairs, one process at a time; report all output and individual exit codes; stop on nonzero or network concerns. Operator assent by execution; only if network stable. No active probes, apply, installation, cleanup or new CI/code. Compute ranges and medians for elapsed, self CPU, waited-child CPU and individual peak RSS after actual log; no speculative performance acceptance thresholds. Production closed. Next after F4 evidence: review physical-read-only acceptance and roadmap, prepare separately scoped next offline/physical steps; do not infer production approval.


## 2026-11-28 — F4 PASS (five pairs); M5-A hook-content review requested
Actual operator F4 log read and parsed: five host-check and five doctor-summary JSON records; all ten exit 0; F4 complete. All host samples metadata complete, arm64/Linux, 4 CPUs, eight native tools, proc/tmpfs/ubifs; no tested write semantics or tool behavior. All doctor summaries discovery_complete/native_audit_ready/checks_passed=true, selected_devices=2, tunnel_count=5, both WAN coverages true, state/journal absent, drift/forwarding not_observed, issue_count=0, packet_delivery_verified=false, apply_enabled=false. Exact candidate unchanged. Actual samples below, columns elapsed_us/self_cpu_us/waited_child_cpu_us/self_peak_rss_kib/child_peak_rss_kib/total_cpu_us:
- host: 218/4106/0/3676/0/4106; 211/3980/0/3696/0/3980; 214/3945/0/3688/0/3945; 210/4001/0/3688/0/4001; 216/3943/0/3688/0/3943.
- doctor: 67034/23851/54857/4576/4576/78708; 71207/23688/56648/4776/4776/80336; 69307/24304/56404/4848/4848/80708; 74906/25406/58068/5012/5012/83474; 71284/23982/57506/5036/4728/81488.
Min/median/max: host elapsed 210/214/218 us, self CPU 3943/3980/4106 us, self RSS 3676/3688/3696 KiB, child CPU/RSS zero. Doctor elapsed 67034/71207/74906 us; self CPU 23688/23982/25406 us; child CPU 54857/56648/58068 us; total CPU 78708/80708/83474 us; self RSS 4576/4848/5036 KiB; child RSS 4576/4776/5012 KiB. Cumulative CPU lifetime and individual peak RSS, not instantaneous load/aggregate memory. Small observational sample, not production workload, soak or packet proof. F0–F4 passive diagnostic batteries completed. No optimization justified solely from these results. Operator has not separately reported backups/client connectivity/Diversion status.
Operator noticed nine files in /jffs/scripts screenshot and requests review of contents and only necessary hooks retained. Screenshot shows wgclient-stop, wgclient-start, services-start, service-event-end, firewall-start all modified 13:22 on 2026-11-28 (during MWG6 removal); services-stop, service-event, dnsmasq.postconf, post-mount predate removal. Actual AVP historical baseline docs/MERLIN_HOOK_BASELINE.md (Allukardh/AVP-vNext main) from 2026-09-22 confirms four scripts: services-stop and post-mount amtm/Entware, service-event and dnsmasq.postconf Diversion; services-start absent then. Current content unknown; five recently modified hooks are potential empty/shebang-only remnants, not proven. M5-A read-only review all regular scripts and byte counts; redact secrets before sending. Do not delete or edit until actual contents reviewed; preserve any third-party/custom functional hooks and shared content. Only remove exact verified inert legacy remnants, with external backup, in later scoped operator batch. No router mutations or code/CI changes this turn; production closed. Next: review M5-A evidence, then prepare targeted cleanup if justified, and choose next Nexus engineering gate after this housekeeping.

### M5-A — inspect current hook contents (prepared, not performed)
~~~sh
(
    cd /jffs/scripts || exit 1
    for f in *; do
        [ -f "$f" ] || continue
        printf '\n=== %s ===\n' "$f"
        wc -c "$f"
        cat "$f"
        printf '\n'
    done
)
~~~
Do not delete anything yet; redact secrets before sharing. Preserve all necessary existing hooks; compare against historical baseline, never assume historical contents remain exact.


## 2026-11-28 — M5-A PASS; M5-B targeted empty-hook cleanup prepared
Operator explicitly reports Diversion and amtm OK. Actual M5-A console log inspected: all nine scripts listed, five (firewall-start, service-event-end, services-start, wgclient-start, wgclient-stop) each exactly 10 bytes and body #!/bin/sh with terminating newline only. Inert remnants, safe candidates for targeted removal after preserving external copy; no functional code to retain. Other four contain active expected historical integration: dnsmasq.postconf 74 bytes (Diversion post-conf), service-event 102 bytes (Diversion webui), post-mount 65 bytes (amtm mount-entware), services-stop 59 bytes (amtm rc.unslung stop). Preserve all four unchanged. Do not infer historical hash equality solely from visible content. Operator requested clean JFFS with only necessary hooks. M5-B proposed batch checks all five remain ordinary non-symlink files and exactly shebang-only, then deletes precisely these five and lists remaining hooks. No broad deletion, no alteration to four necessary scripts, no reboot. Copy the five files externally first if not covered by existing backup. Backup status not separately confirmed. After actual output, M5 can close; F0–F4 already PASS, no repeated diagnostic necessary absent changes to functional code. No router mutation by assistant, no code/CI change, production still closed. Next review M5-B result and continue next engineering gate.

### M5-B — remove only verified inert hook placeholders (prepared)
~~~sh
(
    set -e
    cd /jffs/scripts
    for f in firewall-start service-event-end services-start wgclient-start wgclient-stop; do
        [ -f "$f" ] && [ ! -L "$f" ] &&
        [ "$(wc -c < "$f")" -eq 10 ] &&
        [ "$(cat "$f")" = '#!/bin/sh' ] || {
            echo "STOP: $f changed"
            exit 1
        }
    done
    rm firewall-start service-event-end services-start wgclient-start wgclient-stop
    echo '=== M5-B: remaining hooks ==='
    ls -l
)
~~~


## 2026-11-28 — M5-B PASS; passive phase closed; R0 active measurement scope prepared
Actual M5-B console log confirms the five exact shebang-only files removed successfully and only four /jffs/scripts entries remain, all 0755: dnsmasq.postconf 74 bytes (Sep 18 18:09), post-mount 65 (Sep 18 18:06), service-event 102 (Sep 18 18:09), services-stop 59 (Nov 19 20:28). Sizes/modes/timestamps match the preceding inventory; no claim of fresh hash equality. Operator previously confirms Diversion and amtm OK; external backup status not independently confirmed. Scoped M0–M5 cleanup complete; F0–F4 passive diagnostics complete. No further cleanup, transfer, or repeat diagnostic needed. Exact candidate f6837fc48594013ac6db5788474f4c499f35e749 (CI 46105777842, artifact 15248445613) retained in /tmp/nexus-f1-f6837fc/nexus. No new code or CI. Next physical proposal R0, one active rank --profile balanced, separately approved by operator execution; read-only discovery plus bounded router-originated ICMP, no route/firewall/config/state writes or controller activation, no TCP corroboration. Source at exact candidate reviewed: cmd/nexus/main.go, internal/config/config.go and adaptive.go, internal/health/measure.go, internal/systemio/firmware.go, internal/probe/ping.go. Six paths (WAN plus observed five tunnels), two targets/family, three echo requests/target, sequential, at most 24 ping/ping6 calls and nominal 72 echo requests if all routes eligible; actual count may be lower, 1-second ping -W option, 3-minute cooperative parent context. Fixed targets 8.8.8.8, 1.1.1.1, 2001:4860:4860::8888, 2606:4700:4700::1111. Native route-get oif checks before interface-bound ICMP; failures/total loss unknown, no proof of forwarded clients or actual service quality. Rank uses older FirmwareRunner (not DiagnosticRunner's stricter output cap); no repeat or TCP until review. Run once only if network stable and operator assents, stop on concern. Return rank JSON/exit and shell elapsed seconds; redact any private identifiers on error. Review individual family/target evidence, handshake freshness and ranking before further tests. Service-aware actual endpoint discovery and shared cache remain priority research, not implemented or authorized by R0. Filesystem write semantics, live transaction/launcher/rollback/canary and production remain separate unresolved gates.
