# F1 — temporary RAM transfer and version-only execution (AUTHORIZED 2026-11-28 BRT)

F0 complete: operator confirms MWG6 active, AVP disabled, no other adaptive controller, stable network. Operator selected WinSCP and explicitly authorized F1 RAM-only transfer, SHA-256 and nexus version only. No host-check, rank, install, legacy changes or cleanup authorized. Candidate f6837fc48594013ac6db5788474f4c499f35e749, CI 46105777842 verified full success, artifact 15248445613 present and not expired. Previous actual-byte verification in PHYSICAL_READ_ONLY.md; live metadata reconfirmed. No router action in this turn by assistant.

## F1-A workstation
Download exact artifact from https://github.com/Allukardh/Merlin-Nexus/actions/runs/46105777842/artifacts/15248445613. PowerShell Get-FileHash -Algorithm SHA256 on ZIP, compare 2612274d37c3fcb00d8e037999c4f02239aaae1cae5ce36258da7fb7087e0917. Extract only after match into new workstation folder; expected three files nexus, nexus.sha256, commit.txt. Check binary hash e66660d92a5a8577d72ab62e5d5170ee3ebbc4708dbdbc1313dddd42ef8d5b2e, 3473560 bytes, commit.txt exact SHA above. Stop on mismatch. No execution on workstation.

## F1-B router scratch preflight (operator)
Choose fresh fixed scratch /tmp/nexus-f1-f6837fc. Require actual /tmp tmpfs mount rw, executable permitted, physical path /tmp. Check capacity on newly created directory using df, require exact /tmp mount and >=16384 KiB available; provisional conservative transfer headroom only, not a runtime resource budget. Earlier df /tmp reported /tmp/mnt, so if exact mount/capacity remains ambiguous stop and return evidence; do not substitute USB/JFFS. No reuse, no overwrite, no cleanup. Run:
```sh
(
    set -e
    d=/tmp/nexus-f1-f6837fc
    printf '%s\n' '=== Merlin Nexus F1-B ==='
    [ "$(cd -P /tmp && pwd -P)" = /tmp ] || exit 1
    awk '$2=="/tmp" {n++; print "mountpoint=" $2, "filesystem=" $3, "options=" $4; if ($3=="tmpfs" && $4 ~ /(^|,)rw(,|$)/ && $4 !~ /(^|,)noexec(,|$)/) ok++} END {exit !(n==1 && ok==1)}' /proc/mounts
    [ ! -e "$d" ] && [ ! -L "$d" ] || exit 1
    umask 077
    mkdir "$d"
    ls -ld "$d"
    info=$(df -k "$d")
    printf '%s\n' "$info"
    printf '%s\n' "$info" | awk 'NR>1 && $NF=="/tmp" && $(NF-2) ~ /^[0-9]+$/ && $(NF-2)>=16384 {ok++} END {exit !(ok==1)}'
    [ -x /usr/bin/sha256sum ]
    printf '%s\n' 'F1-B READY'
)
```
Proceed only on F1-B READY and mode drwx------. If failure leaves scratch created, stop; no rerun/reuse/cleanup without review.

## F1-C WinSCP transfer
Use existing authorized SSH connection, SCP mode if SFTP unavailable, do not alter router services. Remote /tmp/nexus-f1-f6837fc. Upload only nexus from verified workstation folder in binary mode, no overwrite, no resume of partial transfer; do not send archive or ancillary files. No changes outside new scratch. Stop on transfer failure. 

## F1-D checksum gate and identity execution (operator)
```sh
(
    set -e
    d=/tmp/nexus-f1-f6837fc
    b="$d/nexus"
    printf '%s\n' '=== Merlin Nexus F1-D ==='
    [ "$(cd -P "$d" && pwd -P)" = "$d" ]
    [ -d "$d" ] && [ ! -L "$d" ]
    ls -ld "$d"
    [ -f "$b" ] && [ ! -L "$b" ]
    info=$(df -k "$b")
    printf '%s\n' "$info"
    printf '%s\n' "$info" | awk 'NR>1 && $NF=="/tmp" {ok++} END {exit !(ok==1)}'
    awk '$2=="/tmp" {n++; if ($3=="tmpfs" && $4 ~ /(^|,)rw(,|$)/ && $4 !~ /(^|,)noexec(,|$)/) ok++} END {exit !(n==1 && ok==1)}' /proc/mounts
    size=$(wc -c < "$b")
    printf 'bytes=%s\n' "$size"
    [ "$size" -eq 3473560 ]
    sum=$(/usr/bin/sha256sum "$b")
    printf '%s\n' "$sum"
    [ "${sum%% *}" = e66660d92a5a8577d72ab62e5d5170ee3ebbc4708dbdbc1313dddd42ef8d5b2e ]
    printf '%s\n' 'F1 checksum PASS'
    chmod 700 "$b"
    rc=0
    "$b" version || rc=$?
    printf 'version_exit=%s\n' "$rc"
    exit "$rc"
)
```
Expected version output JSON version 0.1.0-dev, commit f6837fc48594013ac6db5788474f4c499f35e749, stage offline-preview, exit 0 (field ordering irrelevant). Source cmd/nexus/main.go at exact candidate checked: version branch emits identity only. Return F1-B and F1-D logs plus any transfer issue; do not run host-check or cleanup. F1 not yet performed; production closed.


## 2026-11-28 — F1 transfer observed; df gate false rejection; simplified retry prepared
Operator supplied F1-D log: private scratch /tmp/nexus-f1-f6837fc mode 0700 exists, regular non-symlink nexus present (shell passed path/file checks); df reported tmpfs 509256 KiB total, 7240 used, 502016 available, mounted on /tmp/mnt. The exact df mount-column test stopped the block before SHA-256, chmod or version. This is an admission-script issue, not binary failure; actual mount identity remains to be checked from /proc/self/mountinfo. Do not redownload, recreate scratch, retransfer or clean up. Operator requests less redundant integrity checking; one trusted pinned SHA-256 at router before first execution of each new binary is sufficient for this physical preview workflow; optional workstation checks, no mandatory repeated ZIP/binary hash/size checks. Preserve CI artifact identity, private RAM scope and explicit execution gates. New F1-D2 uses mountinfo exact /tmp tmpfs rw executable and rejects direct scratch/file mounts, then one hash, chmod 700, version only. No execution yet; no code/CI change. Next review F1-D2 result; no F2 until identity verified.

### F1-D2 — retry after df false rejection (supersedes F1-D)
Run only this block on the existing transferred file. The mountinfo check avoids relying on the BusyBox df mount column. It is a scoped preflight, not a concurrency-proof filesystem security mechanism.

~~~sh
(
    d=/tmp/nexus-f1-f6837fc
    b="$d/nexus"

    printf '%s\n' '=== Merlin Nexus F1-D2 ==='

    [ "$(cd -P "$d" && pwd -P)" = "$d" ] &&
    [ -f "$b" ] && [ ! -L "$b" ] || exit 1

    awk -v d="$d" -v b="$b" '
        $5=="/tmp" {
            n++
            for(i=7;i<=NF;i++) {
                if($i=="-") {
                    print "mount=" $5, "fs=" $(i+1), "options=" $6
                    if($(i+1)=="tmpfs" &&
                       $6 ~ /(^|,)rw(,|$)/ &&
                       $6 !~ /(^|,)noexec(,|$)/) ok++
                    break
                }
            }
        }
        $5==d || $5==b {bad++}
        END {exit !(n==1 && ok==1 && !bad)}
    ' /proc/self/mountinfo || {
        echo 'F1: mount check failed'
        exit 1
    }

    sum=$(/usr/bin/sha256sum "$b") || exit 1
    [ "${sum%% *}" = e66660d92a5a8577d72ab62e5d5170ee3ebbc4708dbdbc1313dddd42ef8d5b2e ] || {
        echo 'F1: SHA-256 mismatch'
        exit 1
    }

    echo 'F1 checksum PASS'
    chmod 700 "$b" || exit 1
    "$b" version
    rc=$?
    printf 'version_exit=%s\n' "$rc"
    exit "$rc"
)
~~~


## 2026-11-28 — F1 PASS; first native ASUS execution; F2 prepared, approval pending
Operator supplied F1-D2 console evidence: mount=/tmp fs=tmpfs options=rw,relatime; F1 checksum PASS; actual nexus version JSON commit=f6837fc48594013ac6db5788474f4c499f35e749, stage=offline-preview, version=0.1.0-dev; version_exit=0. The exact SHA-256 gate and chmod 700 succeeded; first native ARM64 execution confirmed, no Entware used. Prior df mount-column rejection resolved by mountinfo. Existing private scratch /tmp/nexus-f1-f6837fc/nexus retained. No transfer, hash repetition, cleanup, install, active probes or legacy changes needed. No code change or new CI; pinned run 46105777842 and artifact 15248445613 unchanged. F1 proves binary identity and launch, not routing, resource acceptance or production. Next F2 only: separately scoped read-only host-check (no native subprocess commands, no file writes per documented contract), use existing verified binary, collect JSON and individual exit code; review before F3 doctor-summary. Operator's prior authorization was version-only; F2 requires explicit operator assent, no repeat F1 approval. Proposed operator command: `/tmp/nexus-f1-f6837fc/nexus host-check; printf 'host_check_exit=%s\n' "$?"`. Stop if network concerns or binary/path changed. Production closed.
