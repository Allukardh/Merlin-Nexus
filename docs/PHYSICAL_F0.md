# F0 — passive physical admission (AUTHORIZED, not performed)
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
