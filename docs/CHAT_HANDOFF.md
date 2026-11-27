# Merlin Nexus — canonical chat handoff

**PREPARED / code committed; verify latest CI — 2026-11-26.** Critical recovery prior runs all SUCCESS. Missing-only native rebuild repair and post-verification repair resume added. Production gate CLOSED. Operator authorized independent offline development and later controlled legacy removal. No router actions. Single adaptive dual-stack destination, availability-first intentional WAN, modern profiles, gaming-aware staging, DNS resolved per operator. Native kill switch only if needed after replacement validation.

## Exact refs
Starting main 85c013fc04e45a4fc50854506fde8ac54133ff56; prior run 45926242092 SUCCESS. Latest implementation before docs checkpoint 9f88dc335117175468c21f668c3ed66441accb72; verify actual main and [45926880391](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45926880391).
- eb54c7c392a6795fc3881c4d7a5a21a205bd8b1e / [45926791325](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45926791325) — SUCCESS: missing-only guarded repair with dedicated journal, exact native state rechecks and no committed-state writes.
- 39ad45a2e6ab39bfc60d4d0467107dd82074bf5e / [45926826480](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45926826480) — in progress at checkpoint: combined full rebuild, detached final, intact no-op, foreign object and interrupted repair refusal; WAN egress drift gate.
- 9f88dc335117175468c21f668c3ed66441accb72 / [45926880391](https://github.com/Allukardh/Merlin-Nexus/actions/runs/45926880391) — in progress at checkpoint: resume post-verification repair release and cleanup, interruption/foreign rule tests.
Previous exact references in STATUS.md. Original frozen refs AVP-Legacy 10fd662b2a2af6467e951f9cf177eba5a9320561; AVP-vNext 0c00a4d5c5c8496425b1ce16c56e94f83e10515e; MWG6 7361daee97d24065c0d75cd2ae8f8aafd6bbe1b3. Succession notices 85fdaa6b05413ad701d80c0e6540a49a7e174ac3 / 7d7ea83b4b8c71f3b6f0a0b055a2da5818f7269e / 914ce3c29c62e351eacda3a60b43248bca438b9f; no archive/deletion.

## Next atomic action
1. Verify pending CI and fix failures before promotion; do not repeat completed work. Repair normal path and post-verification resume implemented, no live CLI. Early repair interruption must not be guessed; implement retry under lock for confirmed staged objects / known missing subset and intact temporary guards, preserving exact committed policy. Refuse ambiguous creation, lost guards or native rebuild during repair. Consider per-device repair guard scope after proving affected dependencies; current all-managed protection is deliberate conservative choice.
2. Provider-side blackhole corroboration independent of ICMP, explicit changed Director/profile/LAN reconciliation and controlled bootstrap/canary. Finish special recovery cases and native conflict checks; preserve original performance-first policy. Then lifecycle, event coalescing, scheduler, production release and installer/migration.
3. Physical preflight, backups and controlled removal of existing MWG6/AVP with operator; no reset. Actual forwarding, DNS, NAT66, kill switch, WGC1–5, gaming delay and session continuity require physical evidence. No ASUS changes to date.

## Recovery
README → STATUS → CONTINUITY_LOG → this file → ROADMAP and ARCHITECTURE. Compare actual HEAD/runs/artifacts, resume first incomplete gate. No secrets/backups in Git. Preserve known-good original bundles. Preview CLI read-only; do not install/enable as controller. No physical acceptance claimed.
