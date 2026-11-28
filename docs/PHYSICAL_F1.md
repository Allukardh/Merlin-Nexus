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
