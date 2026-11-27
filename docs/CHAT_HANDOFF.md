# Merlin Nexus — canonical chat handoff

**PREPARED — 2026-11-26 evening.** No physical action taken. Operator approved single adaptive dual-stack product and profiles from first binary, availability-first intentional WAN, gaming-aware staged transition, native kill switch may be disabled if needed after guard validation, previous MWG6 DNS resolved per operator, both legacy installations to be removed at physical migration. Autonomous offline engineering approved. Do not ask operator to repeat earlier tests unnecessarily.

## Exact refs
- Latest implementation HEAD before this docs-only checkpoint: 483924c544c59fd67a79361487c55006b711f397; verify actual main and run [45864601835](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45864601835), completed SUCCESS.
- Preceding IPv6 adapter commit 51a2a6a84a3bb8790ddfe3e2e29969898e0caa2c; run [45864474341](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45864474341), completed SUCCESS.
- Latest verified CI PASS 332a737261d56067d3922b29071c70a1ceca72bf, [run 45864263053](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45864263053), ARM64 preview artifact ID 15140130949. Do not deploy as controller. Earlier three code runs PASS (STATUS.md).
- Original refs: AVP-Legacy 10fd662b2a2af6467e951f9cf177eba5a9320561; AVP-vNext 0c00a4d5c5c8496425b1ce16c56e94f83e10515e; MWG6 7361daee97d24065c0d75cd2ae8f8aafd6bbe1b3.
- Succession notice commits: AVP-Legacy 85fdaa6b05413ad701d80c0e6540a49a7e174ac3; AVP-vNext 7d7ea83b4b8c71f3b6f0a0b055a2da5818f7269e; MWG6 914ce3c29c62e351eacda3a60b43248bca438b9f. No archives or deletions performed.

## Next atomic action
1. Previous code 483924c passed all CI; actual starting main f8d066a. Next atomic action: implement strict policy-rule ownership, reversible exact mutations and durable transaction lock/journal in offline tests. No CLI mutation. Verify code HEAD and CI. Preserve earlier ports.
2. Then integrate real kernel backend offline: exact ownership ledger / shared control lock and journal; use unified Project to feed IPv4 desired-rule planner and IPv6 staged shadow adapter. Implement verified current dual-family effective path, recheck intent fingerprint and fresh path evidence before commit. Separate detached staging from guarded cutover; keep native/local LAN/DNS paths untouched; add rollback/failure injection, crash recovery and idempotent native rebuild tests. No live apply CLI until gate.
3. Add lifecycle and immutable production bundle with stage gating, migration preflight and safe uninstall; test offline first. Actual router read-only discovery/probe behavior, native kill switch, DNS transitions, WGC1–5, gaming timing and old-controller removal require operator.

## Recovery
Read README → STATUS → CONTINUITY_LOG → this file → ROADMAP and ARCHITECTURE. Compare exact refs and CI; resume first incomplete gate. No secrets or backup in Git. No assumption of deployed Nexus, verified physical dual-stack transitions or zero disconnect. If production has changed, inspect before any action. Retain old MWG6 and AVP known-good release bundles outside router, remove using original verified scoped tools after backup. See MIGRATION.md. No need to reformat ASUS.
