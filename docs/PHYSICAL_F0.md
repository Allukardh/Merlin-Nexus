# F0 — passive physical admission (technical PASS; operator status pending)
Operator explicitly approved starting the ASUS batteries on 2026-11-28 BRT and requested that physical batteries start in the next chat. This file is the ready-to-use first batch. No repeat approval for F0, no preliminary Nexus transfer and no active connectivity tests.

## Next chat first action
Check current main HEAD, latest relevant code CI and pinned artifact metadata. Read START_HERE.md, AGENTS.md, WORKING_AGREEMENT.md, CHAT_HANDOFF.md and this file. Present the command block below in Portuguese, ask operator to run it in their existing authorized terminal/SSH session and return console output. No need to request the old chat or addon export. Operator, not assistant, runs router commands. Prefer saving console output on the workstation only if useful. Do not write a log or script file on ASUS, ask for credentials, or request full NVRAM, process arguments, raw rules, keys, IP/MAC inventory, serial numbers or backups.

## F0 command batch
Paste the entire block in the existing shell. Each fixed command is read-only; the helper labels results and individual exit statuses. It does not change system configuration, create files, launch Nexus, run ping, disable MWG6/AVP, or restart services. Optional unavailable observations are reported, not repaired. This is a prepared command batch, not yet executed or physically verified.

```sh
(
    f0_read() {
        printf '\n[%s]\n' "$1"
        shift
        "$@"
        f0_rc=$?
        printf 'exit=%s\n' "$f0_rc"
    }
    printf '%s\n' '=== Merlin Nexus F0: passive metadata ==='
    f0_read productid nvram get productid
    f0_read odmpid nvram get odmpid
    f0_read firmver nvram get firmver
    f0_read buildno nvram get buildno
    f0_read extendno nvram get extendno
    f0_read machine uname -m
    f0_read kernel uname -r
    f0_read tmp_space df -k /tmp
    f0_read tmp_fs stat -f -c %T /tmp
    f0_read sha256sum command -v sha256sum
    printf '\n%s\n' '=== F0 complete ==='
)
```

Also ask for a brief current operator statement: network stable? MWG6 installed/enabled? AVP installed/enabled? Other adaptive controller active? The prior report was AVP disabled and MWG6 installed; it is historical, not current evidence. Do not make changes to obtain a clean answer. The initial target is ASUS RT-AX88U Pro, Asuswrt-Merlin, Linux ARM64. Empty optional odmpid may be acceptable; report missing or inconsistent required values. df and stat report only metadata, not write semantics; if stat format unsupported, review a narrow passive alternative later rather than guess. Verify RAM-backed scratch filesystem, available space for exact 3473560-byte candidate plus assessed overhead, SHA-256 utility, model/firmware/architecture and stable network. Stop on unresolved mismatches or operator concerns. Do not infer physical acceptance just because commands return zero.

## Review and next gates
F0 output has not been received. Analyze actual results, document only sanitized coarse evidence, and update STATUS/CHAT_HANDOFF. If F0 is satisfactory, propose F1 specific temporary RAM transfer/version-only execution for operator approval, including the actual transfer method and scratch directory. No persistent installation, no overwrite, no changes to JFFS or native config, no broad cleanup. Transfer only verified nexus from artifact 15248445613; candidate f6837fc48594013ac6db5788474f4c499f35e749, version 0.1.0-dev, stage offline-preview. ZIP SHA256 2612274d37c3fcb00d8e037999c4f02239aaae1cae5ce36258da7fb7087e0917; binary SHA256 e66660d92a5a8577d72ab62e5d5170ee3ebbc4708dbdbc1313dddd42ef8d5b2e. CI 46105777842 SUCCESS; actual archive digest and binary hash reconfirmed in engineering container on 2026-11-28. Do not repeat completed offline development. No host-check until version identity is reviewed; F2/F3/F4 follow separately scoped evidence. No active rank/ping or worker/legacy change authorized. Deferred service-aware target study must not delay the first physical diagnostic batteries. Same working agreement, pace, autonomy, caution and transparent reporting across chats.


## 2026-11-28 — F0 executed, partial evidence; F0-B pending
Operator supplied completed F0 console output. Sanitized facts: productid RT-AX88U_PRO, odmpid RT-AX88U_Pro, firmware 3.0.0.6 build 102.9 extend 0 (banner 3006.102.9_0), aarch64, kernel 4.19.183; all exit 0. df -k /tmp exit 0: tmpfs, mounted on /tmp/mnt, 509256 KiB total, 3872 used, 505384 available. stat missing (127); shell command builtin unavailable (127), not proof sha256sum absent. Capacity appears sufficient for pinned 3473560-byte binary, but exact RAM scratch location and checksum availability remain unresolved. No write semantics, RAM consumption or runtime acceptance established. Operator current network/legacy status not yet supplied. No code/CI changes, transfer or execution. F0-B passive supplemental block in docs/PHYSICAL_F0.md is next; review actual output and operator status before separate F1 approval. No production or legacy changes.

### F0-B supplemental native metadata (performed; all five exit 0)
Run in existing shell, no writes or downloaded execution. Retain exit codes. The BusyBox help response may be useful even if nonzero; do not interpret solely by exit status.

```sh
(
    f0_read() {
        printf '\n[%s]\n' "$1"
        shift
        "$@"
        f0_rc=$?
        printf 'exit=%s\n' "$f0_rc"
    }
    printf '%s\n' '=== Merlin Nexus F0-B ==='
    f0_read tmp_paths ls -ld /tmp /tmp/mnt
    f0_read tmp_mounts awk \
        '$2=="/" || $2=="/tmp" || $2=="/tmp/mnt" {
            print "mountpoint=" $2, "filesystem=" $3
        }' /proc/mounts
    f0_read checksum_type type sha256sum
    f0_read checksum_which which sha256sum
    f0_read busybox_checksum busybox sha256sum --help
    printf '\n%s\n' '=== F0-B complete ==='
)
```

Request current network stability and MWG6/AVP/other controller installed/enabled status. No changes to obtain evidence. Review before F1; frozen candidate and artifact unchanged.


## 2026-11-28 — F0-B native technical checks PASS; operator admission outstanding
F0-B supplied by operator: all five calls exit 0. /tmp and /tmp/mnt exist; /proc/mounts identifies / as squashfs and /tmp as tmpfs, and reports two tmpfs entries for /tmp/mnt. type and which both identify /usr/bin/sha256sum; BusyBox v1.25.1 sha256sum --help succeeded. Initial missing stat/command are native shell utility limitations, not missing kernel functionality or missing checksum support. Use /tmp directly, not /tmp/mnt, for a prospective fresh private scratch directory; verify current free space/mount and checksum operation before transfer/launch. Earlier df associated /tmp with /tmp/mnt, so do not assert exact /tmp capacity without rechecking. No writes or binary execution yet; no filesystem durability or resource acceptance inferred. Operator reports permanently attached USB drive with Entware available and Diversion installed; optional auxiliary tooling permitted if truly needed, no mandatory Entware dependency and no USB/Entware/Diversion changes. No installation needed for F0. Current network stability and MWG6/AVP/other adaptive controller status still need explicit operator statement (Diversion report is not proof of legacy status). F0 technical admission passes; full admission pending that statement. Then obtain separate F1 scope for workstation verification, newly created private RAM directory, transfer of exact pinned binary only, checksum and version-only execution. Transfer method to match operator's actual client. No host-check until version reviewed. Candidate f6837fc48594013ac6db5788474f4c499f35e749, CI 46105777842, artifact 15248445613 unchanged; no new code/CI or active probes. Production closed.
