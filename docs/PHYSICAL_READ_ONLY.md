# Physical read-only validation protocol — proposed, not authorized

Target: ASUS RT-AX88U Pro, Asuswrt-Merlin, existing network and legacy addons unchanged. This protocol is groundwork for a future explicitly approved physical diagnostic session, not an instruction to execute now. Green CI only proves simulated behavior and preview compilation.

## Admission before any physical activity

- Confirm the exact tested code SHA and CI artifact ID, archive digest and binary checksum from that artifact; do not use a pending build.
- Verify the operator's current router model/firmware, legacy controller status, available scratch space and maintenance constraints. Do not infer that old chat reports describe the current device.
- Obtain explicit approval for the limited physical scope and for any transfer of a preview binary. No installation, persistent copy to JFFS, cron/hook registration, controller start, legacy disable/removal, route/firewall/NVRAM writes or service restart.
- A later approved transfer may use an operator-selected isolated RAM scratch directory, not an existing Nexus state or journal path. Copying/chmod of a preview binary is a filesystem change, not a purely passive read; it must be separately within the approved scope. Verify checksum before execution. Avoid running any other executable from the artifact.
- Do not perform a filesystem write-semantics trial as part of the read-only session. Do not alter the network to make a diagnostic pass.

## Planned diagnostic order

| Stage | Observation | Evidence/limit |
| --- | --- | --- |
| Identity | nexus version | offline-preview, exact commit |
| Passive metadata | nexus host-check | architecture, CPU count, fixed native executable candidates, proc descriptor directory, filesystem type/read-only metadata for proc/runtime/persistent roles |
| Native discovery and audit | nexus doctor-summary | aggregate selected devices/tunnels, both WAN coverage flags, committed/journal status, legacy/collision issues count, route simulation status |
| Private detail only if needed | nexus doctor | full private diagnostic; keep local and redact before sharing |
| Repeat approved diagnostic | host-check and doctor-summary | record individual elapsed time, CPU and peak RSS; compare under similar load and note conditions |

Host-check performs no native commands or writes. Doctor-summary uses the existing bounded doctor inspection (30-second cooperative context), including native table inspection and route lookup simulations if committed state exists; no ping/rank or worker. Native firmware read commands may have incidental kernel effects (e.g. route lookup cache); no claim of zero kernel activity. Nonzero exit is useful blocked/incomplete evidence, not a reason to repair. Presence of MWG6/AVP references is a blocker for future coexistence, not permission to remove them. Raw doctor output may contain LAN addresses/rules/boot IDs, hook references or other private context; never publish unredacted output or NVRAM dumps. Summaries omit raw identities but still reveal coarse network/device counts and platform metadata.

## Measurement interpretation

Each diagnostic reports elapsed microseconds measured inside the command before output; CPU microseconds and peak RSS KiB for the process lifetime, plus waited-for child-process rusage. Linux children peak RSS is the largest waited child, not sum or concurrent total. Do not interpret elapsed/CPU as cycle latency or peak RSS as aggregate resident memory. Excludes launch overhead, final serialization and transport. A successful syscall reports observation, not performance acceptance. No production latency, CPU budget, memory budget or packet delivery is established by this diagnostic. Keep samples separate rather than reporting only best case. Compare physical measurement against workload and later controlled functional/canary budgets; no invented thresholds.

## Filesystem capability boundary

Metadata alone does not prove private export durability, hard-link publication, procfs descriptor anchoring, fsync semantics, mount persistence, capacity, or power-loss behavior. Host-check does not create anything. A separately approved isolated scratch-file test would be needed for actual write/link/fsync/remove checks, using a filesystem representative of the intended deployment and exact owned objects, never runtime/journal/native config paths. It would not prove power-loss durability or authorize production. Record failures; no fallback to unsafe overwrite or cleanup of unknown objects.

## Exit and stop criteria

Stop on unexpected target/commit, unsupported architecture, timeout, missing required metadata, inconsistent audit, any unplanned mutation or operator concern. Keep the existing network and legacy system untouched. No automatic retry loop, recovery, migration or apply. Retain only sanitized summary and exact artifact/command exit status; any local cleanup of an approved scratch transfer requires its own scoped permission. The next engineering step is to interpret real observations before proposing a further gate. Physical acceptance and production remain closed.


## First candidate verified on 2026-11-27 (BRT)

| Item | Exact verified value |
| --- | --- |
| Code SHA | 96bdc544ebf96c64cd80f274fc8460683687d42e |
| CI | 46093971606 (SUCCESS) |
| GitHub Actions artifact | 15242624356, nexus-linux-arm64-offline-preview |
| ZIP bytes | 1383049 |
| ZIP SHA-256 | 0cc2f4cc4f52c28cd2065a402d77ad64f11cc1bc7a394611112964d433b06470 |
| Binary bytes | 3408024 |
| Binary SHA-256 | dd865d5e5bb1437bcebe14abb00c85b08865c3faed6876fda07df217d0622f9e |
| ELF | ELF64 little endian, AArch64, EXEC, no dynamic/interpreter program headers |
| Go build info | go1.23.12, linux/arm64, CGO_ENABLED=0, GOARM64=v8.0, exact vcs.revision, vcs.modified=false |

The exact downloaded ZIP bytes, three members (nexus, nexus.sha256, commit.txt), binary digest, ELF and Go build info were verified in the engineering container without executing the binary. This is not an authenticity signature or physical acceptance. This candidate remains an offline preview. Artifact expiry is 2027-02-26 UTC according to GitHub metadata.

## Concrete scoped admission checklist

Before giving transfer or execution instructions, obtain the operator's current model/firmware, whether AVP/MWG6 or other controllers are active, and approval specifically for a temporary RAM-only preview transfer and read-only diagnostics. The following are proposed observations only, not a command batch to execute now:

1. Read native model/firmware and available /tmp space (no full NVRAM dump); confirm available scratch storage and architecture. No password, VPN keys, raw DHCP list or VPN Director contents needed.
2. Verify the downloaded archive on the workstation using the exact archive hash above and confirm all three members. The offline verifier in tools/verify_preview.py is being added; see STATUS for its CI. Keep the source candidate separate from the production release manager.
3. If separately approved, transfer only the verified binary into a newly created mode-0700 RAM scratch directory selected by the operator, with no reuse or overwrite; verify the binary hash on the router against the workstation's trusted digest before chmod/launch. If storage or checksum command is unavailable, stop rather than improvise a persistent install.
4. First run only version and host-check, record individual exit codes and sanitized output. Confirm the expected commit and architecture. Stop on missing metadata, unexpected target or errors, and interpret before continuing.
5. Only within the approved scope, run doctor-summary once. Legacy collisions or blocked checks are evidence, not instructions to remove anything. If appropriate after review, collect two further separate samples under comparable load. No rank or ping, background loops, live partial inspection, execution, export, state repair, hooks, services, or configuration changes.
6. Report version, host-check and doctor-summary outputs and exit codes only; retain full doctor privately unless specifically needed. Cleanup of only the scratch objects created by this session may be included in the explicit scope; never use broad cleanup or delete unknown objects.

The actual physical procedure and choice of transfer method must be matched to the operator's environment at admission. Do not execute a preview merely because CI is green. No transfer or physical operation has occurred.

## Diagnostic command isolation (CI pending)
The next preview separates inspect/doctor/doctor-summary from the active-probe runner. Exact native diagnostic argument grammar is enforced before subprocess lookup; each invocation is capped at 2 MiB of combined output and has a five-second deadline bounded by the parent context, with one-second WaitDelay for subprocess I/O cleanup. Failed or oversized output is discarded, never interpreted as partial success. The overall deadline is still cooperative, and this does not bound unrelated direct file I/O or prove that firmware utilities have no incidental effects. A refused or slow native command is an incomplete observation, not grounds to widen the allowlist or retry with rank. The previously verified 96bdc54 candidate predates this isolation; prefer a newly CI-approved, independently verified candidate for the actual approved physical session. No router access or transfer has been performed.

## Bounded local diagnostic inputs (CI pending)
The preview diagnostic file adapter reads only the exact VPN Director sources, known hooks and boot ID with independent byte caps and stable regular-file checks. State and journal reads retain existing private-file requirements and strict typed validation, now with bounded stable reads. A missing or replaced file, unexpected final symlink, unreadable file or byte-limit failure is not permission to repair, expand scope or substitute another data source (VPN Director fallback only for explicit initial primary absence). Native filesystem layout and proc pseudo-file compatibility still need physical observation. Per-file limits do not establish a hard elapsed-time deadline for local I/O, and the doctor report is not an atomic multi-file snapshot. No transfer or execution on the ASUS is authorized by this update.


## Current candidate verified on 2026-11-28 (BRT)

This supersedes the earlier candidate for the proposed physical admission, not for production deployment.

| Item | Exact verified value |
| --- | --- |
| Code SHA | f6837fc48594013ac6db5788474f4c499f35e749 |
| Version | 0.1.0-dev |
| CI | 46105777842 (SUCCESS; all checks, including race and archive verification) |
| GitHub artifact | 15248445613, nexus-linux-arm64-offline-preview |
| ZIP bytes | 1389790 |
| ZIP SHA-256 | 2612274d37c3fcb00d8e037999c4f02239aaae1cae5ce36258da7fb7087e0917 |
| Binary bytes | 3473560 |
| Binary SHA-256 | e66660d92a5a8577d72ab62e5d5170ee3ebbc4708dbdbc1313dddd42ef8d5b2e |
| ELF | ELF64 little endian, AArch64, EXEC, static; no INTERP/DYNAMIC segments |
| Go build info | go1.23.12, linux/arm64, CGO_ENABLED=0, GOARM64=v8.0, exact vcs.revision, vcs.modified=false |

Actual downloaded bytes verified independently using archive and binary SHA-256, exact ZIP entries, commit.txt, file/readelf and go version -m in the engineering container. No ARM64 binary execution. The test-only correction f6837fc resolved the previous private-directory fixture failure; isolated diagnostic commands, bounded local reads and private state/journal protections all passed cumulative CI. GitHub archive expiry 2027-02-26 UTC. Keep the trusted digest independently from the archive itself. This is an integrity/identity check, not a signature or hardware acceptance.

## F0/F1 staged admission (F0 authorized 2026-11-28; F1 scope outstanding)

F0 is limited to passive native observations from an already authorized SSH/terminal session. It does not require transferring any Nexus file, writing a log on the router, changing services or probing connectivity. The operator may separately save console output on the workstation. Narrow observations authorized for F0, to be executed by the operator in the next chat using [PHYSICAL_F0.md](PHYSICAL_F0.md):

- model: native nvram get productid and nvram get odmpid;
- firmware: native nvram get firmver, buildno, extendno (one fixed key at a time);
- machine/kernel: uname -m and uname -r;
- scratch space: df -k /tmp and, if available, stat -f -c %T /tmp; if RAM-backed filesystem identity is not established, do not assume it;
- checksum utility: command -v sha256sum; presence only, no execution of a downloaded binary;
- operator statement: whether MWG6, AVP or other adaptive controllers are currently enabled/installed, and whether the network is stable. Do not enumerate process arguments, dump NVRAM, VPN configuration or raw firewall rules. Do not infer current legacy status from previous conversations.

Record individual exit statuses and the narrow outputs, including unavailable observations. Empty optional odmpid may be reported as such. Do not guess missing firmware values. Do not proceed to F1 on unresolved model/architecture mismatch, insufficient storage, uncertain scratch filesystem, missing checksum utility or operator concerns. Storage must cover the exact binary plus separately assessed temporary overhead; no claim of a measured safe capacity before observing F0.

F1 is workstation-only verification followed by a separately approved transfer/identity step. The workstation can validate the exact ZIP against the pinned candidate using the CI-approved verifier:
```
python3 tools/verify_preview.py --archive nexus-f6837fc-preview.zip --commit f6837fc48594013ac6db5788474f4c499f35e749 --archive-sha256 2612274d37c3fcb00d8e037999c4f02239aaae1cae5ce36258da7fb7087e0917
```
The local filename is illustrative; the GitHub archive may be renamed on the workstation. Only after F0 is reviewed and explicit RAM transfer/identity execution scope is granted, choose the operator's actual transfer method and a new mode-0700 scratch directory on verified RAM storage; reject existing paths/overwrites, transfer only nexus, confirm exact binary hash, then permit execution of version only. Compare stage=offline-preview, version=0.1.0-dev and the complete expected commit above. Do not run host-check until the identity result is reviewed; F2/F3 remain separate gates. If a checksum or transfer fails, stop rather than retry into a different filesystem or change permissions on unrelated paths. No implicit cleanup authorization, no persistent install, no configuration writes and no automatic fallback. F0 and F1 are prepared, not performed on the ASUS.

## Operator approval update — 2026-11-28 BRT
Operator explicitly authorized starting the ASUS physical batteries and requested the new chat conduct them. F0 is approved, not performed; use docs/PHYSICAL_F0.md directly. No repeated F0 approval. F1 temporary transfer/identity execution remains separately scoped after F0 review. No live apply, migration, active probes, install or changes to native/legacy settings. Candidate frozen and exact actual ZIP and binary digests reconfirmed on 2026-11-28. Future service-aware target research recorded separately and deferred; no speculative tuning or delay of F0.


## 2026-11-28 — F1 PASS; first native ASUS execution; F2 prepared, approval pending
Operator supplied F1-D2 console evidence: mount=/tmp fs=tmpfs options=rw,relatime; F1 checksum PASS; actual nexus version JSON commit=f6837fc48594013ac6db5788474f4c499f35e749, stage=offline-preview, version=0.1.0-dev; version_exit=0. The exact SHA-256 gate and chmod 700 succeeded; first native ARM64 execution confirmed, no Entware used. Prior df mount-column rejection resolved by mountinfo. Existing private scratch /tmp/nexus-f1-f6837fc/nexus retained. No transfer, hash repetition, cleanup, install, active probes or legacy changes needed. No code change or new CI; pinned run 46105777842 and artifact 15248445613 unchanged. F1 proves binary identity and launch, not routing, resource acceptance or production. Next F2 only: separately scoped read-only host-check (no native subprocess commands, no file writes per documented contract), use existing verified binary, collect JSON and individual exit code; review before F3 doctor-summary. Operator's prior authorization was version-only; F2 requires explicit operator assent, no repeat F1 approval. Proposed operator command: `/tmp/nexus-f1-f6837fc/nexus host-check; printf 'host_check_exit=%s\n' "$?"`. Stop if network concerns or binary/path changed. Production closed.


## 2026-11-28 — F2 PASS; first host-check physical sample; F3 prepared
Operator executed existing verified /tmp/nexus-f1-f6837fc/nexus host-check and supplied complete JSON and host_check_exit=0. Host schema 1, linux, binary/kernel arm64, expected_arm64=true, cpu_count=4. All eight executable candidates found (ip,wg,nvram,iptables,ip6tables,cru,ping,ping6). All three filesystem roles observed: proc=proc, runtime=tmpfs, persistent=ubifs, each read_only=false; proc_descriptor_directory_observed=true, all_metadata_observed=true. Correct boundaries filesystem_write_semantics_tested=false, native_tool_behavior_tested=false, apply_enabled=false. Usage sample elapsed_us=1359; self observed user_cpu_us=3569 system_cpu_us=1784 peak_rss_kib=3664; waited_children observed user/system/peak RSS all zero; cumulative_cpu_and_peak_rss=true. CPU/RSS are process lifetime cumulative/peak, elapsed is internal diagnostic before output; not directly comparable windows, not aggregate memory or production cycle timing. One sample only, no performance budget or packet proof. No Entware used, no code/CI change, no configuration mutation indicated. Candidate f6837fc48594013ac6db5788474f4c499f35e749, run 46105777842, artifact 15248445613 unchanged. Next F3 only: operator assent for one read-only doctor-summary invocation on existing verified binary; native read commands with bounded context and possible incidental route lookup effects; no rank/ping, apply, writes, install, legacy change or cleanup. Command `/tmp/nexus-f1-f6837fc/nexus doctor-summary; printf 'doctor_summary_exit=%s\n' "$?"`. Review JSON and exit code, including nonzero as evidence; no automatic repair or repeat until reviewed. No full doctor output requested. F4 repeats only after F3 review. Production closed.


## 2026-11-28 — F3 executed; discovery PASS, native audit BLOCKED; F3-B prepared
Operator supplied actual doctor-summary log, schema 1, discovery_complete=true, native_audit_ready=false, selected_devices=2, tunnel_count=5, WAN4/WAN6 coverage true, state/journal absent, drift/forwarding not_observed, issue_count=14, checks_passed=false, packet_delivery_verified=false, apply_enabled=false, exit=2. Physical usage elapsed_us=130612, self user_cpu_us=17032 system_cpu_us=9171 peak_rss_kib=4540, waited children user_cpu_us=20085 system_cpu_us=81152 peak_rss_kib=4540, observed=true, cumulative_cpu_and_peak_rss=true. Total cumulative CPU 127440 us (self 26203, children 101237); process/child peaks not summed; elapsed internal only, one blocked audit sample, not production timing or packet proof. Exact candidate unchanged. Source internal/doctor/doctor.go and internal/preflight/audit.go reviewed at f6837fc: top-level issues aggregate native audit and known legacy hooks, possible other issues. Cannot attribute the 14 to MWG6 or native incompatibility from summary alone. F3-B proposed separate read-only doctor invocation, same binary, console filter emits top-level issue categories, fixed legacy hook/table names and numeric mark operation operands only; raw detail not shared, no file written, no repair or legacy change. Unknown issues redacted for subsequent targeted review. F4 postponed until audit findings interpreted. Operator assent by execution. No new code/CI or active probes. Production closed.

### F3-B command (prepared, not performed)
```sh
(
    /tmp/nexus-f1-f6837fc/nexus doctor
    printf 'doctor_exit=%s\n' "$?"
) | awk '
    /^  "issues": \[/ {inside=1; next}
    inside && /^  \]/ {inside=0; next}
    inside {
        n++
        if (/potential native mark conflict:/) {
            printf "issue_%d: potential native mark conflict", n
            for(i=1;i<NF;i++) {
                if ($i ~ /^--(set-mark|set-xmark|or-mark|xor-mark|and-mark|nfmask|ctmask|mask)$/) {
                    v=$(i+1)
                    sub(/",?$/, "", v)
                    if(v ~ /^(0[xX][0-9a-fA-F]+|[0-9]+)(\/(0[xX][0-9a-fA-F]+|[0-9]+))?$/)
                        printf " %s %s", $i, v
                }
                if ($i ~ /^--(restore-mark|save-mark)$/)
                    printf " %s", $i
            }
            printf "\n"
        } else if (/^    "(legacy cron remains|legacy (hook reference|firewall objects remain): [A-Za-z0-9_\/-]+|hook inspection failed: [A-Za-z0-9_-]+|firewall inspection unavailable: [A-Za-z0-9_\/-]+|cron inspection unavailable|no connected IPv[46] LAN prefix|managed host outside verified LAN|incomplete discovery)"[,]?$/) {
            print "issue_" n ": " $0
        } else {
            print "issue_" n ": other (private detail omitted)"
        }
    }
    /^doctor_exit=[0-9]+$/ {
        print "issues_seen=" n+0
        print
    }
'
```


## 2026-11-28 — M3-B/M4 PASS; legacy retirement completed; F4 prepared
Actual operator log: M3-B PASS; all five exact paths absent (/jffs/addons/avp, /jffs/addons/merlin-wg-ipv6, /tmp/avp, /tmp/.mwg6-control.lock, /tmp/mwg6). M4 doctor-summary exit=0; schema=1, discovery_complete=true, native_audit_ready=true, selected_devices=2, tunnel_count=5, wan4_coverage=true, wan6_coverage=true, state/journal absent, drift/forwarding not_observed, issue_count=0, checks_passed=true, packet_delivery_verified=false, apply_enabled=false. Usage elapsed_us=70303; self user_cpu_us=17320 system_cpu_us=6495 peak_rss_kib=4272; waited_children user_cpu_us=21602 system_cpu_us=33219 peak_rss_kib=4272; both observed=true, cumulative_cpu_and_peak_rss=true. CPU sum=78636 us; not simultaneous aggregate RSS. Prior clean sample 70385 us (82 us difference); two clean samples, not a distribution or causal benchmark. Legacy scoped runtime retirement and file purge verified; external backups and actual client connectivity/Diversion behavior not separately confirmed by operator log. Request operator confirmation alongside F4 result; do not claim client packet delivery. No need to repeat legacy checks, hash or transfer while same private RAM binary remains. Candidate f6837fc48594013ac6db5788474f4c499f35e749, run 46105777842, artifact 15248445613 unchanged. F4 prepared: five sequential host-check/doctor-summary pairs with 1s interval between pairs, one process at a time; report all output and individual exit codes; stop on nonzero or network concerns. Operator assent by execution; only if network stable. No active probes, apply, installation, cleanup or new CI/code. Compute ranges and medians for elapsed, self CPU, waited-child CPU and individual peak RSS after actual log; no speculative performance acceptance thresholds. Production closed. Next after F4 evidence: review physical-read-only acceptance and roadmap, prepare separately scoped next offline/physical steps; do not infer production approval.

### F4 — repeated passive diagnostic measurements (prepared, not performed)
Run if network stable; no reboot or transfer needed. Five pairs are a small observational sample, not a soak or control-cycle benchmark. No parallel commands, no output file on router, no active probes.
~~~sh
(
    b=/tmp/nexus-f1-f6837fc/nexus
    i=1
    while [ "$i" -le 5 ]; do
        printf '\n=== F4 sample %s: host-check ===\n' "$i"
        rc=0
        "$b" host-check || rc=$?
        printf 'host_check_exit=%s\n' "$rc"
        [ "$rc" -eq 0 ] || exit "$rc"

        printf '\n=== F4 sample %s: doctor-summary ===\n' "$i"
        rc=0
        "$b" doctor-summary || rc=$?
        printf 'doctor_summary_exit=%s\n' "$rc"
        [ "$rc" -eq 0 ] || exit "$rc"

        i=$((i + 1))
        [ "$i" -gt 5 ] || sleep 1
    done
    echo '=== F4 complete ==='
)
~~~
Return full console output and confirm normal network/Diversion behavior, external recovery backups available. Stop manually if network concerns; do not repeat a failed sample automatically. No production claim from this battery.


## 2026-11-28 — F4 PASS (five pairs); M5-A hook-content review requested
Actual operator F4 log read and parsed: five host-check and five doctor-summary JSON records; all ten exit 0; F4 complete. All host samples metadata complete, arm64/Linux, 4 CPUs, eight native tools, proc/tmpfs/ubifs; no tested write semantics or tool behavior. All doctor summaries discovery_complete/native_audit_ready/checks_passed=true, selected_devices=2, tunnel_count=5, both WAN coverages true, state/journal absent, drift/forwarding not_observed, issue_count=0, packet_delivery_verified=false, apply_enabled=false. Exact candidate unchanged. Actual samples below, columns elapsed_us/self_cpu_us/waited_child_cpu_us/self_peak_rss_kib/child_peak_rss_kib/total_cpu_us:
- host: 218/4106/0/3676/0/4106; 211/3980/0/3696/0/3980; 214/3945/0/3688/0/3945; 210/4001/0/3688/0/4001; 216/3943/0/3688/0/3943.
- doctor: 67034/23851/54857/4576/4576/78708; 71207/23688/56648/4776/4776/80336; 69307/24304/56404/4848/4848/80708; 74906/25406/58068/5012/5012/83474; 71284/23982/57506/5036/4728/81488.
Min/median/max: host elapsed 210/214/218 us, self CPU 3943/3980/4106 us, self RSS 3676/3688/3696 KiB, child CPU/RSS zero. Doctor elapsed 67034/71207/74906 us; self CPU 23688/23982/25406 us; child CPU 54857/56648/58068 us; total CPU 78708/80708/83474 us; self RSS 4576/4848/5036 KiB; child RSS 4576/4776/5012 KiB. Cumulative CPU lifetime and individual peak RSS, not instantaneous load/aggregate memory. Small observational sample, not production workload, soak or packet proof. F0–F4 passive diagnostic batteries completed. No optimization justified solely from these results. Operator has not separately reported backups/client connectivity/Diversion status.
Operator noticed nine files in /jffs/scripts screenshot and requests review of contents and only necessary hooks retained. Screenshot shows wgclient-stop, wgclient-start, services-start, service-event-end, firewall-start all modified 13:22 on 2026-11-28 (during MWG6 removal); services-stop, service-event, dnsmasq.postconf, post-mount predate removal. Actual AVP historical baseline docs/MERLIN_HOOK_BASELINE.md (Allukardh/AVP-vNext main) from 2026-09-22 confirms four scripts: services-stop and post-mount amtm/Entware, service-event and dnsmasq.postconf Diversion; services-start absent then. Current content unknown; five recently modified hooks are potential empty/shebang-only remnants, not proven. M5-A read-only review all regular scripts and byte counts; redact secrets before sending. Do not delete or edit until actual contents reviewed; preserve any third-party/custom functional hooks and shared content. Only remove exact verified inert legacy remnants, with external backup, in later scoped operator batch. No router mutations or code/CI changes this turn; production closed. Next: review M5-A evidence, then prepare targeted cleanup if justified, and choose next Nexus engineering gate after this housekeeping.


## 2026-11-28 — M5-B PASS; passive phase closed; R0 active measurement scope prepared
Actual M5-B console log confirms the five exact shebang-only files removed successfully and only four /jffs/scripts entries remain, all 0755: dnsmasq.postconf 74 bytes (Sep 18 18:09), post-mount 65 (Sep 18 18:06), service-event 102 (Sep 18 18:09), services-stop 59 (Nov 19 20:28). Sizes/modes/timestamps match the preceding inventory; no claim of fresh hash equality. Operator previously confirms Diversion and amtm OK; external backup status not independently confirmed. Scoped M0–M5 cleanup complete; F0–F4 passive diagnostics complete. No further cleanup, transfer, or repeat diagnostic needed. Exact candidate f6837fc48594013ac6db5788474f4c499f35e749 (CI 46105777842, artifact 15248445613) retained in /tmp/nexus-f1-f6837fc/nexus. No new code or CI. Next physical proposal R0, one active rank --profile balanced, separately approved by operator execution; read-only discovery plus bounded router-originated ICMP, no route/firewall/config/state writes or controller activation, no TCP corroboration. Source at exact candidate reviewed: cmd/nexus/main.go, internal/config/config.go and adaptive.go, internal/health/measure.go, internal/systemio/firmware.go, internal/probe/ping.go. Six paths (WAN plus observed five tunnels), two targets/family, three echo requests/target, sequential, at most 24 ping/ping6 calls and nominal 72 echo requests if all routes eligible; actual count may be lower, 1-second ping -W option, 3-minute cooperative parent context. Fixed targets 8.8.8.8, 1.1.1.1, 2001:4860:4860::8888, 2606:4700:4700::1111. Native route-get oif checks before interface-bound ICMP; failures/total loss unknown, no proof of forwarded clients or actual service quality. Rank uses older FirmwareRunner (not DiagnosticRunner's stricter output cap); no repeat or TCP until review. Run once only if network stable and operator assents, stop on concern. Return rank JSON/exit and shell elapsed seconds; redact any private identifiers on error. Review individual family/target evidence, handshake freshness and ranking before further tests. Service-aware actual endpoint discovery and shared cache remain priority research, not implemented or authorized by R0. Filesystem write semantics, live transaction/launcher/rollback/canary and production remain separate unresolved gates.

### R0 — first active path-quality observation (proposed, not executed)
This is outside F0–F4 passive scope. Operator assent by execution, stable network only. One run of existing binary; no corroborate, no worker, no repeat.
~~~sh
(
    start=$(date +%s)
    /tmp/nexus-f1-f6837fc/nexus rank --profile balanced
    rc=$?
    end=$(date +%s)
    printf 'rank_exit=%s\nelapsed_seconds=%s\n' "$rc" "$((end - start))"
    exit "$rc"
)
~~~
Shell elapsed uses wall-clock seconds and is coarse; not CPU/RSS measurement. If failure, stop and review; do not interpret zero exit as proof all paths up. No active game/service endpoint discovery yet.


## 2026-11-28 — R0 executed; IPv4 evidence complete, dual-stack classification blocked; R0-B prepared
Actual operator log parsed: start 1795883772, finish 1795883804, shell elapsed_seconds=32, rank_exit=0, apply_enabled=false. All six IPv4 paths health=up with two verified route lookups and parseable ICMP target observations. Values path/avg_ms/jitter_ms/loss_pct/handshake_age_sec: wan/52.014/1.212/0/-; wgc1/51.432/2.431/0/112; wgc2/55.925/0.369/16.5/32 (one target reported 33% loss, other zero); wgc3/55.564/1.142/0/25; wgc4/53.891/3.723/0/28; wgc5/170.239/0.919/0/145. Jitter is max-min RTT spread, not standardized packet delay variation. WAN IPv6 ppp0 both target route checks passed but both 100% ICMP loss; health unknown, all_icmp_lost=true. All five WGC IPv6 families health unknown, issue=route coverage not established, targets=null; no IPv6 probe sent on tunnels. Zero RTT/loss in unmeasured metrics are not observed zero. All six unified ranking entries unknown/score=0 (not a tie among healthy paths). One sample, no profile adjustment, no device egress or packet proof. 14 target calls evidenced (12 v4, 2 v6), nominal up to 42 requests, not packet capture. No mutation or TCP corroboration.
Source exact f6837fc internal/discovery/discovery.go coverage recognizes only default, exact /0 or paired /1; tunnel IPv6 coverage false does not make ObservationComplete false. Thus earlier clean doctor-summary is consistent with R0: main WAN route coverage and successful reads, not tunnel full coverage or reachability. Historical Allukardh/Merlin-WireGuard-IPv6 docs/VALIDATION.md records actual wgc1 routes ::/3, 2000::/4, 3000::/4, fc00::/7 and a DNS host route, plus IPv6 HTTPS success despite ICMPv6 failure in earlier tests using temporary source rule. Historical evidence, not current state. Likely Merlin split prefixes cover public 2000::/3 without /0 or paired /1; must inspect current tables first. Do not broaden default coverage or treat all IPv6 addresses as covered by global unicast pair, do not add routes or change kill switch/IPv6/NVRAM. Need distinct coverage semantics and audit all consumers before code change if confirmed; prove target-specific lookup and global coverage, exceptions/negative routes/ambiguity, retain unknown safety. Separately investigate router-originated source/ICMP compatibility after passive route evidence; no repeat rank, TCP or route manipulation yet. R0-B passive command below filters actual broad prefix shape, route type/device and global/link-local address counts only, no host IPs/keys/raw rule lists; operator may also confirm whether ordinary non-VPN client IPv6 works. No code/CI change; exact candidate retained. Deferred dynamic endpoint study unchanged. Production closed.

### R0-B — inspect native IPv6 coverage (prepared)
~~~sh
(
    for t in main wgc1 wgc2 wgc3 wgc4 wgc5; do
        printf '\n=== IPv6 table %s ===\n' "$t"
        raw=$(ip -6 route show table "$t") || exit 1
        printf '%s\n' "$raw" | awk '
            NF {
                p=$1; kind="unicast"; j=1
                if ($1 ~ /^(unreachable|blackhole|prohibit|throw|local|unicast|multicast|anycast)$/) {
                    kind=$1; p=$2; j=2
                }
                if (p=="default" || p ~ /\/[0-4]$/) {
                    dev="none"
                    for(i=j+1;i<NF;i++)
                        if($i=="dev") {
                            if($(i+1) ~ /^(wgc[1-5]|ppp[0-9]+|br[0-9]+|eth[0-9]+|lo)$/)
                                dev=$(i+1)
                            else dev="other"
                        }
                    print "prefix=" p, "type=" kind, "dev=" dev
                    broad++
                } else other++
            }
            END {print "broad_routes=" broad+0, "other_routes=" other+0}
        '
    done

    for dev in ppp0 wgc1 wgc2 wgc3 wgc4 wgc5; do
        printf '\n=== IPv6 addresses %s ===\n' "$dev"
        raw=$(ip -6 addr show dev "$dev") || exit 1
        printf '%s\n' "$raw" | awk '
            $1=="inet6" {
                for(i=2;i<NF;i++)
                    if($i=="scope") {
                        if($(i+1)=="global") g++
                        if($(i+1)=="link") l++
                    }
            }
            END {print "global_scope_addresses=" g+0, "link_scope_addresses=" l+0}
        '
    done
    echo '=== R0-B complete ==='
)
~~~
Global scope includes ULA, not proof of public routability. Prefix filter only observes broad shape; more-specific exceptions not assessed. No probes/writes. Review output before choosing exact code or source-binding study.


## 2026-11-28 — R0-B PASS; IPv6 split route mismatch confirmed; R0-C proposed
Actual R0-B console attachment read directly: main IPv6 default unicast dev ppp0, 1 broad/27 other routes. Each wgc1–5 has exactly the three reported broad unicast prefixes ::/3, 2000::/4, 3000::/4 on its own interface, with 2 additional unclassified routes each. All six interfaces report one scope-global IPv6 address; ppp0 one scope-link, WGCs zero. Scope-global is not proof of public connectivity. R0-B complete. Confirmed physical mismatch: current discovery.coverage recognizes only full default or paired /1, not Merlin's public 2000::/3 union; this caused R0 to skip tunnel IPv6. No evidence yet that native bound ICMP works or all more-specific routes are compatible. Operator screenshots show current mapping wgc1 BR#130, wgc2 BR#134, wgc3 BR#138, wgc4 BR#43, wgc5 BR#47; all five have provider IPv6 badges. BR#47 has Smart Routing icon and provider page describes US physical hosting; plausible explanation for high observed latency, not exact endpoint geography proof. Two VPN Director devices enabled (notebook, PS5); two TV rules disabled. Account identifiers, client addresses and screenshots not stored in Git. Config labels alone do not verify AllowedIPs or tunnel behavior. Operator explains Remote Desktop Manager overwrites same export filename for each batch; do not rely on earlier attachment availability or request filename/history changes. Record sanitized evidence immediately, preserve exact logs externally only if operator chooses; never claim raw logs archived when only summaries stored.
Reviewed exact current internal/discovery/discovery.go, internal/health/measure.go and measure_test.go; do not simply set Coverage=true for split public routes globally, since shared health/control consumers and full default semantics need separate review. Plan distinct public-route coverage evidence restricted to IPv6 target domain, maintain exact per-target bound lookup, conservative handling of negative/ambiguous routes and specific exceptions; full default/ownership gates unchanged. No code change yet because native lookup/source/ICMP behavior and shared consumers must be resolved. R0-C proposed one bounded native diagnostic: for each ppp0/wgc1–5, both existing IPv6 targets, route get oif, report device and source class only, if exactly one matching dev and nonnegative route then one native ping6 echo; print parsed packet loss/RTT summary and exit status, no private source addresses. At most 12 echoes; no TCP, no routes added, no config writes, no repeated rank. Execute only with operator assent and stable network. Failed lookup/probe remains unknown; no automatic retry. Review to decide rank-only coverage/measurement change and tests before widening shared policy. Native IPv6 client connectivity still not explicitly confirmed. Existing candidate unchanged, production closed. Service-aware future research unchanged.

### R0-C — native IPv6 target-specific diagnostic (proposed)
~~~sh
(
    for dev in ppp0 wgc1 wgc2 wgc3 wgc4 wgc5; do
        for target in 2001:4860:4860::8888 2606:4700:4700::1111; do
            printf '\n=== %s -> %s ===\n' "$dev" "$target"
            raw=$(ip -6 route get "$target" oif "$dev" 2>&1)
            rc=$?
            printf 'route_exit=%s\n' "$rc"
            [ "$rc" -eq 0 ] || continue

            printf '%s\n' "$raw" | awk -v want="$dev" '
                $1 ~ /^(unreachable|blackhole|prohibit|throw|local|multicast|anycast)$/ {bad=1}
                {
                    for(i=1;i<NF;i++) {
                        if($i=="dev") {
                            n++
                            if($(i+1)!=want) bad=1
                        }
                        if($i=="nexthop") bad=1
                        if($i=="src") {
                            s=tolower($(i+1))
                            scope=(s ~ /^[23]/ ? "public-range" : s ~ /^f[cd]/ ? "ULA" : s ~ /^fe[89ab]/ ? "link-local" : "other")
                        }
                    }
                }
                END {
                    print "bound_route=" (n==1 && !bad ? "yes" : "no"), "source_class=" (scope=="" ? "not-reported" : scope)
                    exit !(n==1 && !bad)
                }' || continue

            raw=$(ping6 -I "$dev" -c 1 -W 1 "$target" 2>&1)
            rc=$?
            printf 'ping6_exit=%s\n' "$rc"
            printf '%s\n' "$raw" | awk '
                /packet loss|round-trip|^rtt/ {print; n++}
                END {if(!n) print "no_parseable_summary"}'
        done
    done
    echo '=== R0-C complete ==='
)
~~~
One echo per target only, not a latency benchmark. No raw source/addresses or route rows recorded. Stop on network concerns. If ping6 prints no summary, examine specific error privately before further probes. This does not prove forwarded-client delivery.


## 2026-11-28 — R0-C complete; bound IPv6 lookup blocked; R0-D prepared
Actual latest R0-C terminal attachment inspected: ppp0 both target route_exit=0, bound_route=yes, source_class=public-range; each ping6_exit=1 with one transmitted, zero received, 100% loss. All ten wgc1–5/target route lookups exit=2; no tunnel pings sent. R0-C complete. Thus split-prefix coverage mismatch is confirmed but correcting it alone cannot enable tunnel measurement. Exact lookup errors omitted by prior collector; no proof of cause. Historical MWG6 source-policy experiment is context, not permission to install rules now. Current operator explicitly confirms BR#47 (wgc5) uses Smart Routing via USA, screenshot tooltip corroborates; plausible latency explanation, not reason for hardcoded penalty. No private screenshot/account data stored. Reviewed current health/tcp.go: optional TCP corroboration also requires same route-get oif and won't resolve unproven binding; do not run yet. R0-D passive query tests explicit source lookup and source+oif for one existing public target, native policy-rule selector counts and duplicate assigned IPv6 sources (no raw addresses). Report actual lookup error category; no ping, TCP, policy additions, route writes or network changes. If source-only lookup picks wrong device, do not treat as valid. Source+oif success would still require separately verified binding/socket behavior, not proof of forwarded traffic. Native IPv6 client connectivity not separately confirmed. Exact preview unchanged, no code/CI changes; production closed. Earlier F0–F4 and legacy cleanup remain complete. Next after R0-D: decide bounded measurement design and separate public coverage semantics, preserve full default/transaction guarantees. Do not weaken unknown handling or invent source binding proof.

### R0-D — passive IPv6 source/policy lookup (prepared)
~~~sh
(
    target=2606:4700:4700::1111
    echo '=== IPv6 policy rule summary ==='
    rules=$(ip -6 rule show) || exit 1
    printf '%s\n' "$rules" | awk '
        {n++; for(i=1;i<NF;i++) {
            if($i=="from" && $(i+1)!="all") s++
            if($i=="fwmark") m++
            if($i=="oif") o++
            if($i=="lookup" && $(i+1) ~ /^wgc[1-5]$/) w++
        }}
        END {print "rules=" n+0, "source_selectors=" s+0, "mark_selectors=" m+0, "oif_selectors=" o+0, "named_wgc_lookups=" w+0}'
    seen=''
    for dev in ppp0 wgc1 wgc2 wgc3 wgc4 wgc5; do
        printf '\n=== %s ===\n' "$dev"
        raw=$(ip -6 addr show dev "$dev") || exit 1
        srcs=$(printf '%s\n' "$raw" | awk '$1=="inet6" && /scope global/ && !/tentative|dadfailed|deprecated/ {split($2,a,"/"); print a[1]}')
        set -- $srcs
        printf 'usable_scope_global=%s\n' "$#"
        [ "$#" -eq 1 ] || continue
        src=$1
        case " $seen " in
            *" $src "*) echo 'source_repeated=yes' ;;
            *) echo 'source_repeated=no' ;;
        esac
        seen="$seen $src"
        for mode in oif source source_oif; do
            case "$mode" in
                oif) raw=$(ip -6 route get "$target" oif "$dev" 2>&1); rc=$? ;;
                source) raw=$(ip -6 route get "$target" from "$src" 2>&1); rc=$? ;;
                source_oif) raw=$(ip -6 route get "$target" from "$src" oif "$dev" 2>&1); rc=$? ;;
            esac
            printf '%s exit=%s ' "$mode" "$rc"
            printf '%s\n' "$raw" | awk -v want="$dev" -v rc="$rc" '
                {line=tolower($0)
                 if(line ~ /network is unreachable|no route to host/) e="unreachable"
                 else if(line ~ /invalid argument/) e="invalid-argument"
                 else if(line ~ /permission denied|operation not permitted/) e="permission"
                 else if(line ~ /not supported/) e="unsupported"
                 for(i=1;i<NF;i++) if($i=="dev"){n++; if($(i+1)!=want) bad=1}
                 if($1 ~ /^(unreachable|blackhole|prohibit|throw|local)$/) bad=1
                }
                END {if(rc!=0) print "error=" (e==""?"other":e)
                     else print "matching_device=" (n==1&&!bad?"yes":"no")}'
        done
    done
    echo '=== R0-D complete ==='
)
~~~
No packets sent by explicit test commands; route lookup can have incidental kernel effects. Source duplicate comparison is literal text from same native tool, not proof of unique addresses. Source selector counts not full policy interpretation.


## 2026-11-28 — R0-D complete; local IPv6 probe policy design required; R1 scope proposed
Actual latest R0-D console attachment read directly: two IPv6 policy rules, source_selectors=0, mark_selectors=0, oif_selectors=0, named_wgc_lookups=0. Each of ppp0 and wgc1–5 has one usable scope-global source by the collector. ppp0 all three lookups (oif, source, source_oif) exit 0 matching_device=yes. All five WGCs oif exit=2 error=unreachable; source and source_oif exit=0 matching_device=no for each. Repeated source textual check: wgc1=no (first occurrence), wgc2–5=yes; no raw addresses or proof of exact binary address identity retained. Source-only and source+oif cannot be accepted as tunnel proof. The absence of observed WGC-selecting policy and the native lookup failures are consistent with tables not reachable by the current local probe selectors; exact rule identities and output interface on mismatches were not collected. Do not claim WAN leakage from a route simulation or conclude provider outage. Existing probe/tcp_linux.go uses SO_BINDTODEVICE, no SO_MARK; current tcp.go also requires route proof. No repeat R0 or unbound socket workaround.
Proposed architecture (not implemented): separate public IPv6 coverage (2000::/3 and target-specific proof; don't weaken full default/transaction gates) from local-origin probe selection. Investigate per-socket SO_MARK plus interface binding, with distinct collision-audited measurement mark and policy rules limited to local origin, exact target(s), selected native table and fail-closed terminal guard before native main fallback; no global source selector, no forwarded client overlay, NAT, firewall flush, changes to WGC AllowedIPs or native DNS. Linux supports socket marks and local-origin/oif selectors in general, actual Asus kernel/iproute support unverified. Evaluate whether native command supports required selector/action syntax and lookup simulation; no assumption that SO_BINDTODEVICE alone proves egress. One path/target first, exact preflight and reversible rule pair, block fallback first, install lookup second, prove correct marked lookup and unchanged unmarked lookup, remove lookup then guard, verify exact baseline and no residual. Audit actual priorities, reserved marks, native/mangle OUTPUT and possible collisions, ownership and concurrency; no fixed mark or priority chosen yet. Ensure bounded lifetime, interruption/rollback and no packets until explicitly scoped active test. Do not install any rules before separate operator approval; R1 scope proposal only, no commands issued. Next operator decision: authorize temporary local-only policy proof on WGC1 for one existing IPv6 target, route lookups only, no traffic or persistent changes; if approved prepare exact audited commands and rollback, review before socket probe and code integration. Ask ordinary unselected client's native IPv6 functionality as independent evidence if available. No new code or CI, pinned physical preview unchanged; all legacy cleanup and F0–F4 complete, service-aware research priority retained, production closed.


## 2026-11-28 — R0-E post-reboot differential complete; R1 authorization pending
Operator performed normal reboot and supplied actual R0-E terminal log. Uptime at observation 6 minutes; load averages 0.04/0.19/0.11. wg show interfaces lists wgc1–5 (presence only, not verified handshake or packet delivery). Exact IPv6 RPDB rows: 0: from all lookup local; 32766: from all lookup main. For 2606:4700:4700::1111, ppp0 bound lookup exit=0 selected_device=ppp0; all five wgcN bound lookups exit=2 with RTNETLINK answers: Network is unreachable. Same observed behavior as pre-reboot. /jffs/scripts still lists only dnsmasq.postconf, post-mount, service-event, services-stop. R0-E complete. Volatile legacy residue hypothesis substantially weakened; not exhaustive exclusion of persistent state, native service readiness or other causes. No additional route changes or active probes. Operator reports retransfer of same preview to original RAM path and log shows chmod 700; checksum/identity of retransferred bytes not yet verified this boot; perform one pinned destination SHA-256 before next Nexus execution (no need for this shell-only R1). Prior candidate and CI unchanged. Post-reboot client connectivity, tunnel connectivity and amtm/Diversion operational confirmation outstanding. Next: obtain R1-specific authorization (not implied by reboot or log), prepare narrowly scoped passive collision/selector preflight, temporary local-only marked IPv6 route lookup and exact rollback for WGC1/one target; no traffic, no persistent changes, no actual rule installation until prerequisites proven. No new code/CI, production closed. No repeat F0–F4 or full rank.


## 2026-11-28 — R1 explicitly authorized; R1-A passive collision preflight prepared
Operator explicitly confirms network, VPNs, Diversion and amtm OK after reboot and authorizes R1 within prior scope: temporary local-only IPv6 routing proof for WGC1 and one existing target, no active traffic, remove exact temporary rules afterwards. Authorization is sufficient for this bounded proof, not active packet probes, production installation, persistent hooks, broad route modifications or a daemon. First R1-A passive preflight collects current IPv4/IPv6 policy rules, mangle MARK/CONNMARK and mark-match statements, native WireGuard fwmarks, target-specific routing table shape and ip rule/route-get help to verify selector/action syntax. No addresses/keys from WireGuard configuration; do not upload full NVRAM or VPN config. Exact mark/mask and priority not chosen until actual output reviewed; no blind reservation or changes based on historical marks. If preflight cannot establish collision-free scope or firmware support, stop before insertion. Design: exact local-origin + destination + mark, terminal guard first and lookup second, exact removal in reverse order with rollback, prove baseline and marked route lookup; no packets. Existing RAM preview not invoked, checksum deferred to first actual binary execution. No repeat passive F0–F4, no code change, no new CI. Production gate closed.


## 2026-11-28 — R1-A PASS for observed scope; R1-B/C reversible route simulation prepared
Actual R1-A attachment read directly (5924 characters). IPv4 RPDB priorities 0,20 (table 8437),11210/11211 (two selected clients lookup wgc1), two 12215 prohibit rules,32766,32767; no mark selectors observed. IPv6 RPDB exactly local priority 0 and main 32766. Both mangle tables show five PREROUTING and five POSTROUTING WGC rules each setting only bit 0x1/0x1, built-in ACCEPT policies, no other mark operations in filtered output. All five WG fwmarks off. WGC1 table prefixes ::/3, 2000::/4, 3000::/4, fc00::/7 and one specific DNS host route, all wgc1. Native ip help advertises fwmark/mask, iif/oif, pref, lookup and route get mark/oif; prohibit action not explicitly in help but normal iproute2 action and observed IPv4 policy. Must physically prove. Chosen experimental full-mask mark 0x40000000/0xffffffff and priorities 10000 (lookup) /10001 (prohibit) absent in observed rules, distinct from bit 0x1; not permanent mark allocation or exhaustive collision proof. Restrict to iif lo, exact IPv6 target /128. No socket traffic. R1-B/C use one operator shell batch with exact baseline verification, guard first, verify marked blocked and unmarked WAN, lookup second, verify marked WGC1 both with and without oif, unmarked WAN; trap cleanup removes lookup before guard, verifies original rule list and WAN route. If lookup removal fails leave guard, report rather than widening removal; no flush, no broad deletes. SIGKILL/power failure not covered by shell trap; reboot clears temporary rules, never use persistent startup. No claim of actual socket binding/packet delivery or all possible mark producers. Check current rules/mark observations unchanged before addition; stop on unsupported syntax or changed evidence. No new code/CI, no binary invocation. Explicit R1 authorization already received, no repeat request. Next inspect actual result and cleanup, separately scope actual marked socket traffic.

### R1-B/C — temporary local route proof (prepared)
~~~sh
(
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
        echo '=== R1-C: rollback ==='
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
        echo 'R1-C: baseline restored'
        printf 'R1-B exit=%s\n' "$rc"
        exit "$rc"
    }
    trap cleanup EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    trap 'exit 129' HUP

    echo '=== R1-B: baseline ==='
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
    echo 'R1-B: route proof passed'
)
~~~


## 2026-11-28 — R1-B/C PASS; R2 single marked socket proof proposed
Actual current operator terminal attachment opened directly. R1-B baseline: mark 0 and experimental 0x40000000 each selected ppp0. Guard only: exit 2, RTNETLINK answers: Permission denied, unmarked selected ppp0. Both temporary RPDB rows actually rendered as 10000: from all to 2606:4700:4700::1111 fwmark 0x40000000 iif lo lookup wgc1; 10001: same selectors prohibit. Marked route without oif and with oif wgc1 both selected wgc1, unmarked selected ppp0. R1-B route proof passed. R1-C printed exact original two RPDB rows (0 local, 32766 main), unmarked selected ppp0, baseline restored, R1-B exit=0. No active packets requested, no persistent changes, no new code or CI; route simulation proof only, not actual socket egress or provider reachability. R1 scope completed and exhausted. Candidate f6837fc retained, retransfer checksum before next invocation still needed. Post-reboot addons/network confirmed previously.
Next R2 proposed: offline engineering of separate one-shot marked TCP diagnostic for fixed WGC1, existing IPv6 target 2606:4700:4700::1111 port 443, exact experiment mark 0x40000000, one bounded connection attempt, no DNS/application payload, no retries, no unbound fallback or rank/controller integration. TCP connection attempt may emit SYN/retransmissions and close packets, not exactly one packet. Reuse reviewed temporary local-only destination/mark rule pair with baseline/guard/route proofs, exact cleanup on exit; new physical execution requires operator's explicit R2 consent, not implied by R1. Require exact observed policy shape (full-mask mark canonical output), fresh marked route and unmarked WAN before socket creation; native Go Linux socket SO_MARK and SO_BINDTODEVICE set and read back before connect, sanitize results, distinguish local setup error, timeout, refusal and connection, never treat isolated TCP failure as path outage. Avoid using previous TCPDown inference or changing existing BoundTCP behavior; no worker/plan/production writer. Evaluate actual mangle OUTPUT and mark transformations; existing POSTROUTING bit 0x1 may change skb mark, so full-mask policy and route proof do not guarantee actual egress in every condition. Consider independent narrowly filtered interface metadata/counters if available and separately scoped; counters alone cannot attribute packets, no payload recording or Entware install. One actual connection is not evidence of forwarded client behavior. Offline implementation/test/CI and exact artifact verification must precede physical socket test; do not rerun unchanged R1 separately. No new binary or implementation in this turn. Deferred public-prefix coverage semantics and service-aware measurement preserved. Production closed. Operator can continue same log export filename; prior expired attachments not required.


## 2026-11-28 — R2 explicitly authorized; isolated implementation committed; CI/artifact gate outstanding
Operator explicitly authorized development and subsequent one-shot physical R2 within proposed scope. No need to ask again for same scope. Atomic implementation commit 1eb2b3d09c20c0958c324cba821c76409fae5906 accepted on main: cmd/nexus/main.go exposes r2-marked-tcp --confirm only (fixed parameters, no mutable command); new internal/probe/r2.go, r2_linux.go, r2_other.go, r2_test.go; internal/systemio/r2.go and r2_test.go. Fixed WGC1 and [2606:4700:4700::1111]:443, SO_MARK=0x40000000 and SO_BINDTODEVICE=wgc1, both read back before connect, explicit Linux amd64/arm64 ABI, non-supported platforms refuse. Literal tcp6, one DialContext call with 3-second timeout and 30-second overall context; no DNS, payload, retries, unbound fallback, rank/worker integration or policy writes by the binary. Dedicated exact passive native allowlist uses bounded existing diagnostic command runner. Preflight checks exact observed four IPv6 RPDB rows with the temporary pair, five native fwmarks off, exact native IPv6 mangle ACCEPT policies and ten low-bit MARK rules (refuses any extra chain/rule), three marked/unmarked route lookups and fresh policy recheck. Postflight repeats evidence after closing socket; mismatches block use. Structured results distinguish connected/refused/timeout/connect_error/cancelled/socket_setup_failed; options verified alone is not actual packet proof, timeout is not a health/down decision. Strict mangle/route formatting may reject native variants; do not weaken in field. Socket marking/binding, simulated lookups and snapshot checks do not serialize external firmware, prove mark behavior on skb after POSTROUTING, actual packet path, or client connectivity. No persistent config or changes to existing BoundTCP/rank.
Local targeted verification performed against byte-identical new R2 source/test files reconstructed from commit (git blob hashes checked for r2.go 3cbda6436a27bd9c29b9a3b1234c9d9d572a4de6, r2_linux.go da97d3dd8c32465b51d07c9b3ab709c8db024b3a, r2_other.go 110414b3e4174f445bea54e4940c3d998121263e, probe/r2_test.go bc28ebc937435ecfcad984c283bb2bc226baf20c, systemio/r2.go f5ee7410008a24ff8e5deacbb499040ea202766e, systemio/r2_test.go 7f59e6ac0cc6e2853d331de7bb67dcc98ca19fa3). Minimal local systemio dependency stub refuses all native command execution; fake runner/dial only, no network tests. Go 1.23.2 targeted go test -v ./... PASS (six top-level tests, six changed-policy subtests), go vet ./... PASS, go test -race ./... PASS both packages; CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go test -c ./internal/probe produced static AArch64 test ELF, not a release or router artifact. Does not validate full CLI integration or existing repo tests. Full repository clone in container failed DNS; GitHub workflow-runs connector returns empty (PR-filtered), combined statuses empty, public Actions/API web not accessible. Thus actual push CI status unknown, not failed or passed, no verified new artifact. Do not transfer or execute new code until exact commit Go CI success including race, static build/archive and artifact verification; use operator-provided run URL/ID if connector cannot discover push run. No router mutations or physical traffic this round. Old f6837fc preview lacks R2 command. Next: verify exact code CI and artifact, stage temporary candidate and one checksum; use prepared R2 wrapper in docs/R2_MARKED_TCP.md. Re-use already authorized R1 rule scope with one socket attempt and reverse cleanup, no separate repeat R1. Inspect actual postflight and rollback before interpreting. No production approval.


## 2026-11-28 — R2 full CI PASS; physical candidate admitted subject to destination checksum
Direct GitHub Actions API confirms 0 queued and 0 in-progress at inspection before CI policy change. Exact implementation 1eb2b3d09c20c0958c324cba821c76409fae5906 run 46169661359 completed success; job 141054968677 all steps success (vet, tests, race, plan, ARM64 static build, archive verifier/build identity, upload). R2 docs checkpoint 19a9b621fed4321849df105c995eceb38b2d42ef run 46169895912 also success. Exact implementation artifact 15274434407 nexus-linux-arm64-offline-preview, unexpired, uploaded ZIP size 1407801, ZIP digest b5ab9ee2f3a098cd53d8b3c4237144cd0ef7b3f1e87b58a45a452890fe3c1d8f, corroborated by upload log and API. CI verifier log binary SHA256 7507986524dc39bc405251d366f0e25d1d88f0d14b485774e1332d8da2b4edb6, 3473560 bytes, vcs.revision=1eb2b3d09c20c0958c324cba821c76409fae5906. Internal verifier archive hash 763159376add65c50258bcd4398a28ad430559ed0bb611b940c9011a4a4e05c4 is not the uploaded ZIP hash. No independent archive download/extraction here; trust exact successful CI verifier + API metadata and one pinned router destination hash. Select code commit artifact, not latest docs or workflow-only build; old f6837fc binary cannot run R2. Download exact run artifact, transfer only nexus to /tmp/nexus-r2-1eb2b3d/nexus. Execute the pinned wrapper in docs/R2_MARKED_TCP.md only once, already-authorized R2. Wrapper validates hash and restores executable mode before any policy change, includes R1-derived baseline, guard, route proof, one marked socket attempt, exact reverse cleanup. No separate R1 rerun or new authorization. Review actual JSON/rollback before deciding. No production, no router action performed by assistant.
CI efficiency: operator confirmed private Actions quota exhausted and temporarily made repository public, instructed fix/optimize after outstanding runs ended. A prior observation 27 queued and 21 running; R2 code run elapsed 60m42s including queue, internal/cycle normal 213.090s and race 1377.426s, rest of probe/systemio tests seconds. Repeated docs-only commits triggered full Go CI, an avoidable workflow design issue (not a quantified billing audit). Policy now proposed in same atomic checkpoint: push/pull_request paths-ignore only seven known root Markdown docs and docs/**/*.md; changes containing any nonignored file still trigger full CI, workflow_dispatch remains. Enable setup-go cache keyed by go.mod (no go.sum in tree), force -count=1 for both complete test suites so only compilation caching is intended; keep all existing steps, 25m race and 40m job timeouts, same artifact verifier. No concurrency cancellation, no test sharding or coverage reduction, no production code changes. Workflow edit itself triggers a single full run; new policy not yet measured or CI validated. Manual dispatch available if path filters skip an exceptional change, and if required PR checks are introduced in future revisit GitHub skipped-check semantics. Do not use newest workflow-only artifact in place of pinned R2. Group all continuity docs into one atomic commit; pure documented Markdown updates should not start full CI. Keep full exact-code CI for any new physical candidate. Profile cycle suite separately before any parallelization or changes; no assumptions about safe concurrency of simulator tests. User requested resume R2 after optimization; no need to delay physical proof for CI-only commit because prior exact implementation green and pinned. No additional traffic beyond existing authorization.


## 2026-11-28 — R2 physical PASS; R3 scoped comparative diagnostic proposed
Actual current operator attachment RT-AX88U_Pro-5EE0.local inspected directly, terminal output (not merely echoed commands) confirms pinned candidate SHA256 matched, chmod 700 and executable check passed, baseline marked and unmarked lookup ppp0, guard-only route exit 2 Permission denied, exact temporary RPDB pair present, both marked and marked+oif lookups selected wgc1, unmarked selected ppp0. Exact code 1eb2b3d09c20c0958c324cba821c76409fae5906 CI run 46169661359 artifact 15274434407 transferred to /tmp/nexus-r2-1eb2b3d/nexus, SHA256 7507986524dc39bc405251d366f0e25d1d88f0d14b485774e1332d8da2b4edb6 verified once on router. JSON: interface=wgc1 target=[2606:4700:4700::1111]:443 mark=0x40000000 preflight_passed=true dial_invoked=true socket_options_verified=true status=connected postflight_passed=true elapsed_us=74523 apply_enabled=false forwarded_client_verified=false. r2_diagnostic_exit=0; rollback printed exact two original rules (0 local, 32766 main), selected_device=ppp0 expected=ppp0, R2: baseline restored, R2 exit=0. R2 scope exhausted. Total 74.523 ms includes all checks, not TCP connect latency or RTT. Socket readback and successful TCP handshake with observed native rules strongly support local-path design; not independent wire-level egress proof, no forwarded client validation, no inference of all WGC/provider health. No code/CI change in this round. Pinned binary retained; do not repeat checksum or R2 absent change. New CI policy commit 6f5ea135388555f22e6bbd1d4cd6eef392314aa2 run 46178519451 was in_progress at review; no verdict yet. Record this evidence as one docs-only atomic commit (expect new filter not to trigger CI; verify actual status).
R3 proposed, not authorized by R2: one bounded comparative TCP/IPv6 diagnostic across ppp0 (unmarked, bound native WAN) and wgc1–5 (marked and bound), two fixed existing public endpoints [2606:4700:4700::1111]:443 and [2001:4860:4860::8888]:443, sequential, maximum 12 DialContext invocations, at most 3s per dial, no retries/DNS/application payload, separate connect duration and total diagnostic duration. Do not assume endpoint availability or classify failure as outage. Exact local-origin destination-scoped policy per tunnel/target using reviewed experiment mark, guard and selected native table, never two paths share active lookup for same mark+target concurrently; maintain ownership, collision recheck, exact reverse cleanup, restore baseline before moving on; no persistent config, client policy, or production writes. New code must not broaden R2 command or its fixed allowlist; separate explicit R3 diagnostic, strict closed input enumeration, validated rule and socket readback, pre/postflight and sanitized per-cell evidence. Stop on policy/setup/rollback/identity failure; a network timeout/refusal is observation, not a reason to fallback or retry. Prior successful R2 endpoint need not be repeated outside comparative matrix; no independent actual egress capture required for diagnostic admission, if native packet metadata tooling available scope a separate narrow verification (no payload recording, no installs). Firmware may change between snapshots and kernel mark behavior after postrouting is not established by socket readback. Reuse exact experimentally validated mark/mask; do not silently broaden mask or add unrelated firewall rules. Design review must choose bounded shell ownership and ensure socket closes before rule deletion; abrupt kill caveat retained. R3 physical scope needs operator explicit approval; offline design can advance without it; new code must pass exact CI/artifact admission before physical. R3 positive/negative evidence separate from ranking; no synthetic ICMP RTT/jitter/loss from TCP time; two target coverage versus whole default coverage remains separate (existing discovery coverage() gate and health.Family/tcpFamily reviewed, do not weaken full default or transaction semantics). Later pure target-specific table parser can consider longest prefix, negative/multipath and ambiguity, plus actual marked lookup; full global 2000::/3 coverage distinct from /0. Deferred dynamic actual service endpoints and shared cache remain priority. No new router commands this round, no production activation.


## 2026-11-28 — R3 authorized; implementation prepared for full CI
Operator explicitly authorizes proposed R3 development and bounded comparative physical test. No repeat approval required. New separate command `nexus r3-cell --confirm IFACE cloudflare|google` accepts only ppp0/wgc1–5 and the two fixed literal endpoints, port 443. R2 and existing rank/controller untouched. R3Runner is passive exact grammar with existing bounded native execution. WAN requires exact original two-rule RPDB and mark 0 with explicit ppp0 binding/readback. WGC requires the exact four-row local destination/mark RPDB for the chosen target/interface; native IPv6 mangle and five fwmarks verified using existing R2 parsers, unmarked WAN and marked route (+ oif) verified, policy re-read, repeat postflight after close. Separate Linux amd64/arm64 implementation sets and reads back both options, guards against second socket control invocation, measures connect elapsed from option verification through DialContext return (not pure RTT), 3s dial timeout, 20s cell context, no payload/DNS/retries/unbound fallback. Non-supported platforms refuse. Connected/refused/timeout allow continued diagnostic sequence only if all proof passes; other error/cancel/setup/close/postflight stops. Report cannot be used as a health/down or forwarded-client claim. Fake-runner/dial tests cover all 12 cells, wrong policy/route, WAN with experimental rules, invalid input, cancellation, postflight drift, status behavior, route parser and runner refusal. Actual full CI not yet confirmed; do not assert tests passed until real execution. 
Operator wrapper `tools/r3_physical.sh` (not installed or invoked by CI) accepts pinned artifact binary path/digest, verifies SHA once, chmod, closed sequential 12-cell loop, WAN no rule writes, one target/path pair at a time for each WGC, native mark/priority preflight and guard proof, foreground cell process, exact lookup then guard removal in EXIT trap and baseline verification before next cell. Soft monotonic 180s admission budget checked before each cell, per-cell Go deadline 20s and native read deadlines; not a guaranteed wall-clock cap on shell native commands/cleanup. No concurrent batch/firmware changes; no SIGKILL/power loss guarantee. If interrupted or missing final baseline, inspect exact owned rows before any repeat; no broad deletes. No independent wire capture or production authorization. Physical wrapper requires exact new code CI and artifact admission; no commands sent to ASUS now. R2 pinned artifact remains valid; do not repeat. One coherent technical+documentation commit, one full CI under new filtering policy. New CI policy validation run 46178519451 still in_progress at initial inspection. Prior docs-only commit d608224 had zero workflow runs at observation. 


## 2026-11-28 — R3 exact CI PASS; post-power-loss physical admission
Operator reported power loss/reboot and confirmed normal operation after restoring the R3 candidate in /tmp. Five VPNs, Diversion and amtm reported OK; not independent packet evidence. No repeat F0–R2. CI policy validation run 46178519451 (6f5ea135388555f22e6bbd1d4cd6eef392314aa2) completed success. Exact R3 implementation 17ddb378c1681e0880086770fce820db3709eff2 run 46179369793 completed success, all 13 job steps passed (job 141085218371). Artifact 15277228359 nexus-linux-arm64-offline-preview, unexpired, ZIP 1416861 bytes SHA256 894062eb20f6d3ec985bfb5fc26ecd93aab6d2784c600fc271564d304616aa12. CI verifier log reports binary 3473560 bytes SHA256 a53ec9e395bda0770b222986a19df557908fff031fb1eef629ca785d1a77a7ed and exact vcs.revision. No independent artifact extraction by assistant; verify once at router. Exact wrapper tools/r3_physical.sh blob 4295d64a740478f80d3562a2df8b5ba68126057a reviewed from R3 commit; operator transfers it to /tmp/nexus-r3-17ddb37/r3_physical.sh and runs:
    sh /tmp/nexus-r3-17ddb37/r3_physical.sh /tmp/nexus-r3-17ddb37/nexus a53ec9e395bda0770b222986a19df557908fff031fb1eef629ca785d1a77a7ed
Already authorized. One sequential battery only, up to 12 cells, no parallel settings changes, no retries. Wrapper verifies digest and chmod, baseline before every cell, exact guard+lookup, socket proof and reverse cleanup. Stop on STOP or missing restoration, return actual terminal log without retry. Physical outcome pending; no router access by assistant. No code changes, no production. New workflow validation green, docs-only checkpoint expected not to trigger CI; confirm with API. No older attachments needed.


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
