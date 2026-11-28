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


## 2026-11-28 — R4-C prepared and locally tested; no second full CI yet
Operator explicitly asked to continue while R4-B CI runs, preserving efficient CI. R4-B exact code 4869d1246a897bebccbdd74d2d541651a26339a4, run 46187614249: vet and all normal tests success, race step in_progress at last inspection; no full CI verdict. R4-C candidate Git commit object 14ba8b3c04e2a34dcd33f5eff6edc5e816cd4cef, parent 4869d12, tree 5ca0130030b553b3525a912f3b8debfc5d9bc8c6, created and source read back by exact SHA. Intentionally NOT on main or any branch and no ref update to candidate; this avoids triggering second full CI before base completes. Candidate is retrievable by exact commit SHA now; if unreachable object later becomes unavailable, reconstruct from local workspace if retained or specification, never claim it is merged. Main contains this docs-only checkpoint, not candidate source. When base CI is fully green, retrieve exact two files by candidate SHA, check blob hashes below, then overlay onto actual current main tree in next coherent technical batch (do NOT reset main, do not force push, do not lose docs). If base fails, resolve first. Candidate does not authorize new router traffic or policy changes.
Candidate files internal/measureproof/environment.go blob 71bc9888b5079ec85e0daa10a7b42d1474303885 and environment_test.go blob 2c4536428f173016fdb68bb3b2676385c57295dd, both match locally tested source byte-for-byte. Local isolated Go 1.23.2 package reconstruction used exact R4-B table.go (bde2abb370ee7856c84f755de0d2e7e53837ea3e) and tcp.go (515940ef31bd30d77a0a6fcf7dcc8295bc4070e6); four new top-level tests passed, go vet passed, go test -race passed, CGO_ENABLED=0 GOOS=linux GOARCH=arm64 test executable compiled static AArch64. Existing R4-B test file/full repo not executed locally; existing normal tests verified in CI; local DNS to raw.githubusercontent.com unavailable, exact two dependencies reconstructed and git hash checked. No release binary or router test from this candidate. Workspace /mnt/data/nexus-r4c-work if retained; Git object is canonical source for next turn.
R4-C implements pure EnvironmentInput/CaptureEnvironment, framed versioned SHA256 over boot ID, interface index, exact interface/target/mark, address inventory, main/path IPv6 tables, baseline rules, mangle/filter/raw reads, WireGuard interface and peer PUBLIC keys, peer endpoint and allowed IPs. No private-key/dump read, no shell/socket, raw strings not retained in Environment output. Validates bounded nonempty successful read contract, known interfaces, IPv6 public-range port443 target, target table candidate, WG single-peer-shaped input/allowed destination, WAN no peer and matching main/path. Does not yet parse/authenticate actual native metadata or prove address selection, single peer inventory, actual baseline/rollback, kernel route state or continuous equality. Future native producer must independently verify exact approved baseline, ensure single peer and exact identity, parse only public metadata, capture before temporary rules and after exact rollback, no new active probe until scoped authorization. Opaque BoundTCP constructor refuses caller-provided environment ID and checks same captures, matching cell/table, strictly ordered before/measurement/after timestamps, complete R4-B proof; fresh current environment required before reuse. 30s max capture span, 30s current snapshot age, 300s max TCP sample age (provisional conservative engineering limits, not calibrated production settings). Changed boot/ifindex/address/route/firewall/peer/target invalidate reuse; equal observations do not prove no transient state changes, byte-exact dynamic lifetime/order changes may conservatively invalidate even if effective route unchanged. No shared cache implemented or ranking/transaction changes. Tests cover valid binding/expiry, 13 changed inputs, 9 incomplete input cases, wrong proof/identity/time and duplicate capture. Next design/read-only trusted producer with typed per-source validation and test WAN/peer ambiguity, then publish coherent batch after base CI green. Future service-aware endpoint and cache remain deferred. No old attachments needed.


## 2026-11-28 — R4-D passive producer and native reader candidate prepared
Operator instructed continue. Actual main before checkpoint 63c600d724efec4da96e06a2fe3d9dd0cb518d00; base R4-B exact CI 46187614249 status=in_progress, conclusion=none at inspection; no promotion without full green. R4-C original candidate 14ba8b3c04e2a34dcd33f5eff6edc5e816cd4cef recovered; environment.go and environment_test.go blob hashes verified. R4-D successor candidate commit object 9d5769d14fcbd53606b56b70810a1a4e4d31ff7c, parent R4-C, tree 55381eb44f0c4bee2f84ee4976f83db6472936f0. NOT on main or any branch. All six cumulative files recoverable by exact candidate SHA as observed:
- internal/measureproof/environment.go 6c01fc6484ebfc58e646e6eb4f39f029562cc90c (now includes actual capture start)
- internal/measureproof/environment_test.go 2c4536428f173016fdb68bb3b2676385c57295dd
- internal/measureproof/producer.go b356a929b525f01c91ca6a8d1eb3e281e82676e3
- internal/measureproof/producer_test.go 57687fa8dde66e5d7d46eb4628e2b3332817746f
- internal/systemio/r4.go fd8b9b368f69eaf4332d768f2839e9c74b1d339e
- internal/systemio/r4_test.go 77c3baecee4e06374e430fb02832e15bc0a45166
When base full CI green, recover these files, check hashes and overlay on then-current main in one technical commit, do NOT reset main or publish intermediate candidate. If base fails fix/review first. This supersedes R4-C-only overlay plan. Unreferenced Git objects can eventually be collected; do not rely on indefinite availability. Local workspace /mnt/data/nexus-r4c-work was initially present and exact four file hashes verified, then container returned TransportError and workspace disappeared. An initial go test ./internal/measureproof passed after adding collector and capture-start patch (before new producer tests). Expanded test/vet/race/ARM64 attempt interrupted; no new suite, exact candidate hash or native runner validation claimed. New candidate reconstructed from drafted source and read back; needs full CI (or targeted local validation if feasible). Previous R4-C isolated results apply only to original candidate, not this one.
ReadEnvironment collector accepts only known interfaces, public IPv6 target port443, bounded 10s capture with explicit start/end and no logging of raw data. Reads exact boot ID, IPv6 native two-rule baseline, iface index and one usable global address, main/path table, IPv6 mangle/filter/raw, all five WGC marks off, IPv4 main table and policy and mangle; requires observed exact native mangle shape for both families, one peer whose public key matches endpoints/allowed-ips reads, numeric peer endpoint and destination coverage. Re-reads exact baseline and boot at end. Domain-separated digest additionally includes IPv4 main/policy/mangle and WG marks to improve sensitivity to outer transport changes, not prove actual outer path. BindTCP now rejects observations overlapping the start of post-capture; pure manual captures have start=end, trusted collector records interval. R4Runner exact passive command allowlist, fixed native paths, existing bounded 5s/2MiB command runner, only fixed boot file, no arbitrary file reads, shell, private-key, dump, preshared-keys, active probes or mutations. No CLI wiring or live invocation. Test fixtures cover WAN/WGC1, malformed metadata, baseline drift, missing reads, cancellation, IPv4 transport change, overlapping capture, allowed/denied commands. Still needs physical native format review: strict single global source, five marks off, exact mangle shape, raw order/lifetimes, expiring routes and allowed-ips format may block real measurements conservatively. Filter/raw currently fingerprinted nonempty outputs, not effective verdict analysis; no authenticated or atomic capture, no exhaustive outer route/firewall or transient change detection. No actual selected source proof from this collector, requires route/socket proof separately. No ranking integration or cache yet. Next validate cumulative candidate, design trusted producer-to-dial-to-rollback binding without allowing external JSON or caller booleans to authorize decisions. No new router commands or approval. Older attachments not needed.


## 2026-11-28 — R4-B CI verified; R4-C/D cumulative publication PREPARED
After chat interruption, verified main de9976cd2bd867a23e219254ab9749d6d64f8294: only four Markdown docs differ from R4-B code 4869d1246a897bebccbdd74d2d541651a26339a4. Run 46187614249 completed SUCCESS; verify job all steps passed (vet, normal, race, plan, ARM64 build, archive identity, upload). Artifact 15280209491 present, not expired, 1416859 bytes, GitHub-reported archive digest sha256:133df3eefdd4fe764c4c40a37f556f740ba1797bfea2b590b627bd171ed3e8ce; archive bytes not independently downloaded. Recovered all six candidate blobs at 9d5769d14fcbd53606b56b70810a1a4e4d31ff7c, matching previous exact recorded hashes; comparison against R4-B contains only those six added Go files. This publication overlays those exact blobs on current main, preserves documentation, and triggers one full cumulative CI. No fresh local tests claimed. First incomplete gate: verify actual published HEAD and cumulative CI/artifact; design trusted producer-to-dial-to-exact-rollback binding independently without ranking changes or CLI/live wiring. No physical actions, no new permissions, production remains closed. R4-A passive and R3 physical evidence retained; WAN IPv6 actual reachability remains unresolved. Avoid unnecessary physical repetitions and duplicate CI. Full transcript export was used for recovery; canonical repo is still source of truth.


## 2026-11-28 — R4-C/D publication verified; CI pending
Technical code commit 104f11427d3bb10b5fedc2a8500e192b35be603e confirmed as main after fast-forward; all six exact candidate blob hashes reconfirmed in its tree. Full Go CI run 46191993116 (https://github.com/Allukardh/Merlin-Nexus/actions/runs/46191993116) observed in_progress at exact code SHA; no conclusion or new artifact verified. First incomplete gate: verify that run and artifact, correct failures if necessary. Safe independent next engineering: typed orchestration of native pre-capture, exact route/socket observation, verified rollback, post-capture and admission, rejecting externally manufactured proof. No CLI wiring, rank integration, physical probe or production activation. No further approval required for offline work. This is a documentation-only checkpoint under CI paths-ignore.


## 2026-11-28 — R4-E private cycle coordinator prepared; exact candidate locally verified
Operator requested complete recovery of prior ZIP/repository and then R4-E; prior R4-C/D implementation was already complete, not reimplemented. ZIP CRC verified, all 51 entries read programmatically (108899600 uncompressed bytes), JSON mapping 2165 nodes indexed, user instructions and prior final milestones revisited, 24 logs examined, recovered 123 unique historic Git blobs verified by SHA1. Current full repository tree 352 tracked files (2175499 bytes) enumerated; detailed review of measurement chain and standing architecture/continuity, not a semantic audit of every file or historical tool output. Local direct git DNS unavailable. Reconstructed all seven exact current measureproof files and go.mod from ZIP, then added R4-E files. Local Go 1.23.2 full measureproof package go test -count=1, go vet, go test -race -count=1, CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go test -c static AArch64 all PASS (not full repository or router tests). Candidate commit object 5045a694f6504f24be4dcb010fed0c7a1dfda44f, parent a5c17c622a9920b36c6285b61369b278243517c9, tree 51c87fb24979b0c01067d7d2db04482ff3a13af2. Exact added blobs recovered and verified: internal/measureproof/cycle.go aeaaf7d2d00ecd0a037f264e3f1552ce08eb1328; internal/measureproof/cycle_test.go b18d120eb2d4b9e167cfbcc4ae5be1b970f50444. No other code changes. Local path /mnt/data/nexus-r4e-work if retained, canonical Git object above. R4-C/D CI 46191993116 last observed in_progress; do not publish R4-E until exact base green and artifact verified, then overlay these two blobs onto actual current main with one technical CI. Do not reset docs or duplicate CI.
R4-E internal unexported runCycle accepts only closed R3 12-cell scope, trusted same-package driver; reads native environment via R4-D and derives single global source/interface index from exact fingerprinted address read, no second inventory. Requires baseline mark/route to WAN, exact active two rules plus native dual-family mangle/marks, independent unmarked/marked/oif route source before and after one dial, typed receipt matching cell/source/index/elapsed/status, exact cleanup then recapture and baseline unmarked/reserved mark WAN source. No externally passed report or booleans, no new CLI/socket/writer/worker/rank integration. Cancellation-independent bounded cleanup (5s plus postcapture budget); failed stage invokes ownership-aware restore contract; failure/uncertain rollback distinguished, no evidence on either. Tests use simulated driver only: 12 cells, connected/timeout/refused, partial stage, route/source and postflight drift, wrong socket receipt, elapsed, dial error/cancel, failed rollback, environment drift/residual and baseline change, invalid scope and strict route grammar. Adapter must still implement actual guard-first ownership receipts/prohibit check, native socket explicit source/readback/ifindex and confirmed close, lock and durable rollback, no blind deletion. Cancellation handling is cooperative, not crash/panic recovery; equality of snapshots is not atomicity; strict route grammar/native lifetime changes can conservatively refuse. No hard-down/ranking/production permission. Next safe independent work: concrete adapter design and offline socket/ownership proof components; base gate first before publication. No new router commands. Deferred service-aware discovery/cache still highest future quality research.
